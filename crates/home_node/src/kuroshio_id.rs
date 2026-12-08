//! Kuroshio ID — account root with Google + Discord social anchors.
//!
//! Pearl / `did:atlantis:…` is the protocol identity when Atlantis crypto is in play.
//! Google (GIS) is the human sign-in handshake; Discord snowflake is the free guild
//! ops handle. Do not treat Discord snowflake as the Atlantis DID, and never require
//! Nitro, Server Boosts, or paid Discord apps.

use serde::{Deserialize, Serialize};

/// Stable social provider keys stored under a Kuroshio ID / Pearl principal.
pub const PROVIDER_GOOGLE: &str = "google";
pub const PROVIDER_DISCORD: &str = "discord";

/// Public Kuroshio ID profile returned by `/api/auth/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KuroshioIdProfile {
    /// Account root — Pearl principal (`did:atlantis:…`) when Atlantis is wired.
    pub kuroshio_id: String,
    pub principal_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub google_sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discord_snowflake: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linked_solana_wallet: Option<String>,
    /// Product invariant: Kuroshio never requires paid Discord products.
    pub paid_discord_required: bool,
}

impl KuroshioIdProfile {
    pub fn from_bindings(
        principal_did: impl Into<String>,
        google_sub: Option<String>,
        discord_snowflake: Option<String>,
        linked_solana_wallet: Option<String>,
    ) -> Self {
        let principal_did = principal_did.into();
        Self {
            kuroshio_id: principal_did.clone(),
            principal_did,
            google_sub,
            discord_snowflake,
            linked_solana_wallet,
            paid_discord_required: false,
        }
    }
}

/// Discord user ids are decimal snowflakes (uint64 as ASCII digits).
pub fn validate_discord_snowflake(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 17 || trimmed.len() > 20 {
        return Err("Discord snowflake must be 17–20 decimal digits".into());
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Discord snowflake must be decimal digits only".into());
    }
    // Reject leading zeros / all-zero (not a real user id).
    if trimmed.bytes().all(|b| b == b'0') {
        return Err("Discord snowflake cannot be zero".into());
    }
    Ok(trimmed.to_string())
}

/// Google `sub` is an opaque OIDC subject; keep printable ASCII without spaces.
pub fn validate_google_sub(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("Google sub must be 1–255 characters".into());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Google sub must be a single opaque token".into());
    }
    Ok(trimmed.to_string())
}

pub fn validate_social_provider(provider: &str) -> Result<&'static str, String> {
    match provider.trim().to_ascii_lowercase().as_str() {
        PROVIDER_GOOGLE => Ok(PROVIDER_GOOGLE),
        PROVIDER_DISCORD => Ok(PROVIDER_DISCORD),
        other => Err(format!(
            "Unsupported social provider '{other}' (expected google|discord)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_snowflake_accepts_live_shape() {
        let id = validate_discord_snowflake("686741576042414080").unwrap();
        assert_eq!(id, "686741576042414080");
    }

    #[test]
    fn discord_snowflake_rejects_junk() {
        assert!(validate_discord_snowflake("not-a-snowflake").is_err());
        assert!(validate_discord_snowflake("123").is_err());
        assert!(validate_discord_snowflake("000000000000000000").is_err());
    }

    #[test]
    fn profile_never_requires_paid_discord() {
        let profile = KuroshioIdProfile::from_bindings(
            "did:atlantis:abc",
            Some("google-sub".into()),
            Some("686741576042414080".into()),
            None,
        );
        assert!(!profile.paid_discord_required);
        assert_eq!(profile.kuroshio_id, profile.principal_did);
    }
}
