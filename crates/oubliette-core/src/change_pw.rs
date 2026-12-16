use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePasswordResolution {
    pub domain: String,
    pub change_url: String,
    pub source: ChangePasswordSource,
    pub notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangePasswordSource {
    /// Matched user-saved override on the vault item.
    VaultOverride,
    /// Matched Oubliette's curated verified directory of direct password-change URLs.
    CuratedDirectory,
    /// Discovered via W3C `/.well-known/change-password` on the target domain.
    WellKnown,
    /// Fallback heuristic URL based on domain root.
    Heuristic,
}

struct CuratedEntry {
    domain: &'static str,
    url: &'static str,
    notes: &'static str,
}

const CURATED_SITES: &[CuratedEntry] = &[
    CuratedEntry {
        domain: "github.com",
        url: "https://github.com/settings/security",
        notes: "Scroll to 'Change password', enter old password and paste your new Oubliette password.",
    },
    CuratedEntry {
        domain: "google.com",
        url: "https://myaccount.google.com/signinoptions/password",
        notes: "Verify your current password or passkey, then set your new Google Account password.",
    },
    CuratedEntry {
        domain: "accounts.google.com",
        url: "https://myaccount.google.com/signinoptions/password",
        notes: "Verify your current password or passkey, then set your new Google Account password.",
    },
    CuratedEntry {
        domain: "microsoft.com",
        url: "https://account.live.com/password/Change",
        notes: "Sign in to Microsoft Account security and enter your new password.",
    },
    CuratedEntry {
        domain: "live.com",
        url: "https://account.live.com/password/Change",
        notes: "Sign in to Microsoft Account security and enter your new password.",
    },
    CuratedEntry {
        domain: "apple.com",
        url: "https://account.apple.com/account/manage/section/security",
        notes: "Select 'Password' under Sign-In and Security.",
    },
    CuratedEntry {
        domain: "amazon.com",
        url: "https://www.amazon.com/ap/cnep",
        notes: "Click 'Edit' next to Password under Login & Security.",
    },
    CuratedEntry {
        domain: "discord.com",
        url: "https://discord.com/app",
        notes: "Open User Settings (gear icon) -> My Account -> Change Password.",
    },
    CuratedEntry {
        domain: "reddit.com",
        url: "https://www.reddit.com/settings/account",
        notes: "Under Account Authorization, click 'Change' next to Password.",
    },
    CuratedEntry {
        domain: "x.com",
        url: "https://x.com/settings/password",
        notes: "Enter your current password and paste the new password twice.",
    },
    CuratedEntry {
        domain: "twitter.com",
        url: "https://x.com/settings/password",
        notes: "Enter your current password and paste the new password twice.",
    },
    CuratedEntry {
        domain: "linkedin.com",
        url: "https://www.linkedin.com/mypreferences/d/change-password",
        notes: "Direct LinkedIn password change page.",
    },
    CuratedEntry {
        domain: "netflix.com",
        url: "https://www.netflix.com/password",
        notes: "Direct Netflix password change page.",
    },
    CuratedEntry {
        domain: "spotify.com",
        url: "https://www.spotify.com/account/change-password/",
        notes: "Direct Spotify password change page.",
    },
    CuratedEntry {
        domain: "cloudflare.com",
        url: "https://dash.cloudflare.com/profile/authentication",
        notes: "Click 'Change' in the Password section.",
    },
    CuratedEntry {
        domain: "digitalocean.com",
        url: "https://cloud.digitalocean.com/account/security",
        notes: "Scroll to Password and click 'Update'.",
    },
    CuratedEntry {
        domain: "steampowered.com",
        url: "https://help.steampowered.com/en/wizard/HelpChangePassword",
        notes: "Follow the Steam Support password change wizard.",
    },
    CuratedEntry {
        domain: "twitch.tv",
        url: "https://www.twitch.tv/settings/security",
        notes: "Click 'Change Password' under Security.",
    },
    CuratedEntry {
        domain: "paypal.com",
        url: "https://www.paypal.com/myaccount/settings/security",
        notes: "Click 'Update' next to Password.",
    },
    CuratedEntry {
        domain: "dropbox.com",
        url: "https://www.dropbox.com/account/security",
        notes: "Click 'Change password' in the Security tab.",
    },
    CuratedEntry {
        domain: "proton.me",
        url: "https://account.proton.me/u/0/mail/account-password",
        notes: "Click 'Change password' under Passwords.",
    },
    CuratedEntry {
        domain: "bitwarden.com",
        url: "https://vault.bitwarden.com/#/settings/security/security-keys",
        notes: "Open Account Settings -> Security -> Master Password.",
    },
    CuratedEntry {
        domain: "gitlab.com",
        url: "https://gitlab.com/-/user_settings/password/edit",
        notes: "Direct GitLab password change page.",
    },
];

/// Extracts a normalized domain (without leading `www.`) from a URL or bare hostname.
pub fn extract_domain(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };
    let parsed = Url::parse(&with_scheme).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    Some(host.strip_prefix("www.").unwrap_or(&host).to_string())
}

/// Resolves the best known password-change URL locally (vault override -> curated directory -> well-known URL).
pub fn resolve_local(
    site_url: &str,
    explicit_override: Option<&str>,
) -> Option<ChangePasswordResolution> {
    let domain = extract_domain(site_url)?;

    if let Some(ov) = explicit_override.filter(|s| !s.trim().is_empty()) {
        return Some(ChangePasswordResolution {
            domain,
            change_url: ov.trim().to_string(),
            source: ChangePasswordSource::VaultOverride,
            notes: "Using your custom saved change-password URL.".to_string(),
        });
    }

    for entry in CURATED_SITES {
        if domain == entry.domain || domain.ends_with(&format!(".{}", entry.domain)) {
            return Some(ChangePasswordResolution {
                domain,
                change_url: entry.url.to_string(),
                source: ChangePasswordSource::CuratedDirectory,
                notes: entry.notes.to_string(),
            });
        }
    }

    Some(ChangePasswordResolution {
        domain: domain.clone(),
        change_url: format!("https://{}/.well-known/change-password", domain),
        source: ChangePasswordSource::Heuristic,
        notes: "Trying the W3C /.well-known/change-password standard endpoint; if unsupported, navigate to Account/Security settings.".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_curated_domain() {
        let res = resolve_local("https://www.github.com/login", None).unwrap();
        assert_eq!(res.source, ChangePasswordSource::CuratedDirectory);
        assert_eq!(res.change_url, "https://github.com/settings/security");
    }

    #[test]
    fn resolves_well_known_fallback() {
        let res = resolve_local("https://example.org/signin", None).unwrap();
        assert_eq!(res.source, ChangePasswordSource::Heuristic);
        assert_eq!(res.change_url, "https://example.org/.well-known/change-password");
    }
}
