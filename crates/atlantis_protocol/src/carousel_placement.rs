//! Carousel ownership and temporary guest hosting are separate identities.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CarouselGuestPlacement {
    pub guest_agent_did: String,
    pub home_carousel: String,
    pub host_carousel: String,
    pub host_manager: String,
    pub reason: String,
    pub expires_at_s: u64,
}

impl CarouselGuestPlacement {
    pub fn validate(&self, home_unavailable: bool, now_s: u64) -> Result<(), &'static str> {
        if !home_unavailable { return Err("home carousel is available"); }
        if self.guest_agent_did.is_empty() || self.home_carousel.is_empty()
            || self.home_carousel == self.host_carousel || self.reason != "home_unavailable"
            || now_s >= self.expires_at_s || self.expires_at_s - now_s > 3600 {
            return Err("invalid temporary guest placement");
        }
        let expected_manager = match self.host_carousel.as_str() {
            "sebastian" => "sebastian", "scuttle" => "scuttle",
            "ursula" => "ursula", "triton" => "triton", _ => return Err("unknown host carousel"),
        };
        if self.host_manager != expected_manager { return Err("host manager mismatch"); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guest_host_cannot_take_over_manager_identity() {
        let placement = CarouselGuestPlacement {
            guest_agent_did: "did:atlantis:guest".into(), home_carousel: "home-a".into(),
            host_carousel: "triton".into(), host_manager: "triton".into(),
            reason: "home_unavailable".into(), expires_at_s: 150,
        };
        assert!(placement.validate(true, 100).is_ok());
        assert!(placement.validate(false, 100).is_err());
        let mut forged = placement;
        forged.host_manager = "guest".into();
        assert!(forged.validate(true, 100).is_err());
    }
}
