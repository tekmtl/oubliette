use crate::{auth::AppState, error::ApiError};
use axum::{
    extract::{Query, State},
    Json,
};
use oubliette_core::change_pw::{resolve_local, ChangePasswordResolution, ChangePasswordSource};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ResolveQuery {
    pub url: String,
    pub override_url: Option<String>,
}

/// Resolves the best password-change URL for a site.
/// 1. Checks user override or curated directory.
/// 2. If heuristic, probes `https://<domain>/.well-known/change-password` with HEAD/GET redirect check.
pub async fn resolve_change_password(
    State(state): State<AppState>,
    Query(q): Query<ResolveQuery>,
) -> Result<Json<ChangePasswordResolution>, ApiError> {
    let mut res = resolve_local(&q.url, q.override_url.as_deref())
        .ok_or_else(|| ApiError::BadRequest("invalid site url".to_string()))?;

    if res.source == ChangePasswordSource::Heuristic {
        let well_known_url = format!("https://{}/.well-known/change-password", res.domain);
        if let Ok(resp) = state
            .http
            .get(&well_known_url)
            .timeout(std::time::Duration::from_secs(4))
            .send()
            .await
        {
            if resp.status().is_success() || resp.status().is_redirection() {
                res.change_url = resp.url().to_string();
                res.source = ChangePasswordSource::WellKnown;
                res.notes = "Verified via site's /.well-known/change-password endpoint.".to_string();
            }
        }
    }

    Ok(Json(res))
}
