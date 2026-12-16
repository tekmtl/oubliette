use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use serde::{Deserialize, Serialize};

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?";
const AMBIGUOUS: &[u8] = b"0O1lI";

const WORDLIST: &[&str] = &[
    "anchor", "apricot", "aurora", "badger", "bamboo", "beacon", "bison", "blossom",
    "boulder", "breeze", "cactus", "canyon", "cascade", "cedar", "cipher", "citadel",
    "clover", "cobalt", "comet", "compass", "coral", "cosmos", "crimson", "crystal",
    "cypress", "dagger", "dawn", "delta", "desert", "dolphin", "dragon", "drift",
    "eclipse", "emerald", "ember", "falcon", "fern", "fjord", "flint", "forest",
    "forge", "fossil", "frost", "galaxy", "garnet", "geyser", "glacier", "granite",
    "griffin", "harbor", "harvest", "hawk", "hazel", "horizon", "indigo", "island",
    "ivory", "jade", "jasmine", "juniper", "kestrel", "keystone", "lagoon", "lantern",
    "laurel", "legend", "lichen", "lighthouse", "lilac", "lotus", "lunar", "lynx",
    "magnet", "maple", "marble", "meadow", "mercury", "meteor", "mirage", "monarch",
    "monolith", "moonstone", "moss", "mountain", "nebula", "nectar", "nimbus", "north",
    "obsidian", "ocean", "olive", "onyx", "opal", "oracle", "orbit", "orchid",
    "osprey", "otter", "paladin", "panther", "paradox", "pebble", "pelican", "pendulum",
    "pepper", "peregrine", "phoenix", "pine", "pioneer", "planet", "prism", "pulsar",
    "quartz", "quasar", "quiver", "raven", "redwood", "reef", "relic", "ridge",
    "river", "robin", "rocket", "ruby", "saffron", "sage", "sapphire", "saturn",
    "scarlet", "scepter", "sequoia", "shadow", "shield", "shimmer", "sierra", "silver",
    "skyline", "slate", "solstice", "sonic", "sparrow", "spectrum", "sphinx", "spire",
    "spruce", "starlight", "stone", "storm", "summit", "sunbeam", "sunset", "tempest",
    "thistle", "thunder", "tiger", "timber", "topaz", "torch", "torrent", "trident",
    "tundra", "turquoise", "twilight", "umbra", "unicorn", "valley", "vanguard", "velvet",
    "venture", "vermilion", "vertex", "voyager", "walnut", "warden", "cascade", "willow",
    "winter", "wolf", "zenith", "zephyr", "zircon", "zodiac",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordOptions {
    pub length: usize,
    #[serde(default)]
    pub min_length: Option<usize>,
    #[serde(default)]
    pub max_length: Option<usize>,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            min_length: None,
            max_length: None,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseOptions {
    pub word_count: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            word_count: 5,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
}

pub fn generate_password(opts: &PasswordOptions) -> GeneratedSecret {
    let mut rng = OsRng;
    let length = match (opts.min_length, opts.max_length) {
        (Some(min_l), Some(max_l)) => {
            let lo = min_l.clamp(8, 128);
            let hi = max_l.clamp(lo, 128);
            rng.gen_range(lo..=hi)
        }
        _ => opts.length.clamp(8, 128),
    };
    let mut pools: Vec<Vec<u8>> = Vec::new();

    let filter = |bytes: &[u8]| -> Vec<u8> {
        bytes
            .iter()
            .copied()
            .filter(|b| !opts.exclude_ambiguous || !AMBIGUOUS.contains(b))
            .collect()
    };

    if opts.lowercase {
        pools.push(filter(LOWER));
    }
    if opts.uppercase {
        pools.push(filter(UPPER));
    }
    if opts.digits {
        pools.push(filter(DIGITS));
    }
    if opts.symbols {
        pools.push(filter(SYMBOLS));
    }
    if pools.is_empty() {
        pools.push(filter(LOWER));
    }

    let combined: Vec<u8> = pools.iter().flatten().copied().collect();
    let mut chars: Vec<u8> = Vec::with_capacity(length);

    // Guarantee at least one character from each selected pool
    for pool in &pools {
        if chars.len() < length && !pool.is_empty() {
            let idx = rng.gen_range(0..pool.len());
            chars.push(pool[idx]);
        }
    }

    while chars.len() < length {
        let idx = rng.gen_range(0..combined.len());
        chars.push(combined[idx]);
    }

    chars.shuffle(&mut rng);
    let value = String::from_utf8(chars).unwrap_or_default();
    let entropy_bits = (length as f64) * (combined.len() as f64).log2();

    GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
    }
}

pub fn generate_passphrase(opts: &PassphraseOptions) -> GeneratedSecret {
    let count = opts.word_count.clamp(3, 12);
    let mut rng = OsRng;
    let mut words: Vec<String> = Vec::with_capacity(count);

    for _ in 0..count {
        let idx = rng.gen_range(0..WORDLIST.len());
        let mut word = WORDLIST[idx].to_string();
        if opts.capitalize {
            if let Some(first) = word.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
        }
        words.push(word);
    }

    if opts.include_number && !words.is_empty() {
        let target = rng.gen_range(0..words.len());
        let num = rng.gen_range(10..100);
        words[target].push_str(&num.to_string());
    }

    let value = words.join(&opts.separator);
    let mut entropy_bits = (count as f64) * (WORDLIST.len() as f64).log2();
    if opts.include_number {
        entropy_bits += (90.0f64).log2();
    }

    GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_requested_length_and_entropy() {
        let res = generate_password(&PasswordOptions::default());
        assert_eq!(res.value.len(), 20);
        assert!(res.entropy_bits > 100.0);
    }

    #[test]
    fn generates_passphrase() {
        let res = generate_passphrase(&PassphraseOptions::default());
        assert_eq!(res.value.split('-').count(), 5);
        assert!(res.entropy_bits > 35.0);
    }
}
