//! # Social Club Domain & Entrepreneur Network Schemas
//!
//! Provides the canonical schemas, validation logic, and cryptographic verification
//! for Movie & Screening Clubs, Book Clubs, Comic-Con & Cosplay Fandoms,
//! Nightlife digital passes, and the Mini-App / Entrepreneur extension framework.

use crate::{bytes_to_hex, hex_to_bytes, AtlantisProtocolError, PearlEnclaveIdentity};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

// ============================================================================
// 1. UNIVERSAL CLUB DEFINITIONS & ROLES
// ============================================================================

/// Subculture categories for clubs operating in the Atlantis network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClubCategory {
    MovieAndScreening,
    BookAndLiterature,
    ComicConAndCosplay,
    NightlifeAndMusic,
    EntrepreneurAndBuilder,
    GeneralSocial,
}

/// Member governance roles within a club.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ClubRole {
    Guest,
    Member,
    DoorStaff,
    Moderator,
    Curator,
    Host,
}

impl ClubRole {
    /// Hosts, curators, and moderators may issue durable membership grants.
    pub fn can_grant_membership(&self) -> bool {
        matches!(self, Self::Host | Self::Curator | Self::Moderator)
    }

    /// Door staff and above may issue redeemable invite codes.
    pub fn can_issue_invites(&self) -> bool {
        matches!(
            self,
            Self::Host | Self::Curator | Self::Moderator | Self::DoorStaff
        )
    }

    /// Social-layer officers (not Guest/Member).
    pub fn is_social_officer(&self) -> bool {
        matches!(
            self,
            Self::Host | Self::Curator | Self::Moderator | Self::DoorStaff
        )
    }
}

/// Membership tiers granting configurable perks and event access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipTier {
    Guest,
    ActiveMember,
    VipPatron,
}

/// Profile metadata for an Atlantis Social Club.
///
/// `host_did` remains the founding primary host. Multi-member governance uses
/// `officer_dids` plus durable [`ClubMemberGrant`] records (invite/join and
/// DigitalDoorPass admission) rather than a singular owner field alone.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClubProfile {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub category: ClubCategory,
    pub host_did: String,
    /// Additional social officers who may grant membership / issue invites.
    #[serde(default)]
    pub officer_dids: Vec<String>,
    pub home_node_endpoint: String,
    pub enabled_modules: Vec<String>,
    pub created_at_s: u64,
}

impl ClubProfile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: Uuid,
        name: impl Into<String>,
        description: impl Into<String>,
        category: ClubCategory,
        host_did: impl Into<String>,
        home_node_endpoint: impl Into<String>,
        enabled_modules: Vec<String>,
        created_at_s: u64,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            description: description.into(),
            category,
            host_did: host_did.into(),
            officer_dids: Vec::new(),
            home_node_endpoint: home_node_endpoint.into(),
            enabled_modules,
            created_at_s,
        }
    }

    /// True when `did` is the founding host or listed as a social officer.
    pub fn is_officer(&self, did: &str) -> bool {
        self.host_did == did || self.officer_dids.iter().any(|d| d == did)
    }

    /// Adds an officer DID (no-op if already host or listed).
    pub fn add_officer(&mut self, did: impl Into<String>) {
        let did = did.into();
        if did == self.host_did || self.officer_dids.iter().any(|d| d == &did) {
            return;
        }
        self.officer_dids.push(did);
    }

    /// Removes an officer DID. The founding `host_did` cannot be removed this way.
    pub fn remove_officer(&mut self, did: &str) -> bool {
        let before = self.officer_dids.len();
        self.officer_dids.retain(|d| d != did);
        self.officer_dids.len() != before
    }
}

/// Durable membership grant for a club member (Ed25519-signed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClubMemberGrant {
    pub grant_id: Uuid,
    pub club_id: Uuid,
    pub member_did: String,
    pub role: ClubRole,
    pub tier: MembershipTier,
    pub granted_by_did: String,
    pub granted_at_s: u64,
    /// `None` means standing membership until revoked.
    pub expires_at_s: Option<u64>,
    /// Optional link to the verifying [`DigitalDoorPass`] that admitted the member.
    pub door_pass_id: Option<Uuid>,
    pub signature_hex: String,
}

impl ClubMemberGrant {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        granter: &PearlEnclaveIdentity,
        club_id: Uuid,
        member_did: &str,
        role: ClubRole,
        tier: MembershipTier,
        granted_at_s: u64,
        expires_at_s: Option<u64>,
        door_pass_id: Option<Uuid>,
    ) -> Result<Self, AtlantisProtocolError> {
        let grant_id = Uuid::new_v4();
        let expires_token = expires_at_s
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_string());
        let door_token = door_pass_id
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_string());
        let msg = format!(
            "CLUB_MEMBER_GRANT:{}:{}:{}:{:?}:{:?}:{}:{}:{}:{}",
            grant_id,
            club_id,
            member_did,
            role,
            tier,
            granter.did(),
            granted_at_s,
            expires_token,
            door_token
        );
        let sig = granter.signing_key().sign(msg.as_bytes());
        Ok(Self {
            grant_id,
            club_id,
            member_did: member_did.to_string(),
            role,
            tier,
            granted_by_did: granter.did().to_string(),
            granted_at_s,
            expires_at_s,
            door_pass_id,
            signature_hex: bytes_to_hex(&sig.to_bytes()),
        })
    }

    fn signing_message(&self) -> String {
        let expires_token = self
            .expires_at_s
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_string());
        let door_token = self
            .door_pass_id
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_string());
        format!(
            "CLUB_MEMBER_GRANT:{}:{}:{}:{:?}:{:?}:{}:{}:{}:{}",
            self.grant_id,
            self.club_id,
            self.member_did,
            self.role,
            self.tier,
            self.granted_by_did,
            self.granted_at_s,
            expires_token,
            door_token
        )
    }

    pub fn verify_signature(&self) -> Result<(), AtlantisProtocolError> {
        verify_did_signature(
            &self.granted_by_did,
            &self.signing_message(),
            &self.signature_hex,
        )
    }

    pub fn is_active_at(&self, now_s: u64) -> bool {
        match self.expires_at_s {
            Some(exp) => now_s >= self.granted_at_s && now_s <= exp,
            None => now_s >= self.granted_at_s,
        }
    }
}

/// Redeemable invite for club join (code commitment; plaintext code never stored).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClubInvite {
    pub invite_id: Uuid,
    pub club_id: Uuid,
    pub invited_by_did: String,
    pub role_on_join: ClubRole,
    pub tier_on_join: MembershipTier,
    pub max_redemptions: u32,
    pub redemption_count: u32,
    pub expires_at_s: u64,
    /// `sha256("CLUB_INVITE:{invite_id}:{code}")` hex commitment.
    pub code_commitment_hex: String,
    pub signature_hex: String,
}

impl ClubInvite {
    pub fn commit_code(invite_id: Uuid, code: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(format!("CLUB_INVITE:{}:{}", invite_id, code).as_bytes());
        bytes_to_hex(&hasher.finalize())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        issuer: &PearlEnclaveIdentity,
        club_id: Uuid,
        role_on_join: ClubRole,
        tier_on_join: MembershipTier,
        max_redemptions: u32,
        expires_at_s: u64,
        invite_code: &str,
    ) -> Result<Self, AtlantisProtocolError> {
        if invite_code.trim().is_empty() {
            return Err(AtlantisProtocolError::MembershipError(
                "invite code must be non-empty".to_string(),
            ));
        }
        if max_redemptions == 0 {
            return Err(AtlantisProtocolError::MembershipError(
                "max_redemptions must be >= 1".to_string(),
            ));
        }
        let invite_id = Uuid::new_v4();
        let code_commitment_hex = Self::commit_code(invite_id, invite_code);
        let msg = format!(
            "CLUB_INVITE:{}:{}:{}:{:?}:{:?}:{}:{}:{}",
            invite_id,
            club_id,
            issuer.did(),
            role_on_join,
            tier_on_join,
            max_redemptions,
            expires_at_s,
            code_commitment_hex
        );
        let sig = issuer.signing_key().sign(msg.as_bytes());
        Ok(Self {
            invite_id,
            club_id,
            invited_by_did: issuer.did().to_string(),
            role_on_join,
            tier_on_join,
            max_redemptions,
            redemption_count: 0,
            expires_at_s,
            code_commitment_hex,
            signature_hex: bytes_to_hex(&sig.to_bytes()),
        })
    }

    fn signing_message(&self) -> String {
        format!(
            "CLUB_INVITE:{}:{}:{}:{:?}:{:?}:{}:{}:{}",
            self.invite_id,
            self.club_id,
            self.invited_by_did,
            self.role_on_join,
            self.tier_on_join,
            self.max_redemptions,
            self.expires_at_s,
            self.code_commitment_hex
        )
    }

    pub fn verify_signature(&self) -> Result<(), AtlantisProtocolError> {
        verify_did_signature(
            &self.invited_by_did,
            &self.signing_message(),
            &self.signature_hex,
        )
    }

    pub fn verify_code(&self, code: &str) -> bool {
        Self::commit_code(self.invite_id, code) == self.code_commitment_hex
    }

    pub fn is_redeemable_at(&self, now_s: u64) -> bool {
        now_s <= self.expires_at_s && self.redemption_count < self.max_redemptions
    }
}

/// In-memory membership ledger for grants and invites on one club.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ClubMembershipLedger {
    pub club_id: Option<Uuid>,
    pub grants: HashMap<String, ClubMemberGrant>,
    pub invites: HashMap<Uuid, ClubInvite>,
    pub revoked_grant_ids: Vec<Uuid>,
}

impl ClubMembershipLedger {
    pub fn new(club_id: Uuid) -> Self {
        Self {
            club_id: Some(club_id),
            grants: HashMap::new(),
            invites: HashMap::new(),
            revoked_grant_ids: Vec::new(),
        }
    }

    pub fn ensure_club(&mut self, club_id: Uuid) -> Result<(), AtlantisProtocolError> {
        match self.club_id {
            None => {
                self.club_id = Some(club_id);
                Ok(())
            }
            Some(existing) if existing == club_id => Ok(()),
            Some(existing) => Err(AtlantisProtocolError::MembershipError(format!(
                "ledger bound to club {existing}, refused club {club_id}"
            ))),
        }
    }

    pub fn upsert_grant(&mut self, grant: ClubMemberGrant) -> Result<(), AtlantisProtocolError> {
        grant.verify_signature()?;
        self.ensure_club(grant.club_id)?;
        if self.revoked_grant_ids.contains(&grant.grant_id) {
            return Err(AtlantisProtocolError::MembershipError(
                "grant_id was previously revoked".to_string(),
            ));
        }
        self.grants.insert(grant.member_did.clone(), grant);
        Ok(())
    }

    pub fn revoke_member(&mut self, member_did: &str) -> Option<ClubMemberGrant> {
        let removed = self.grants.remove(member_did)?;
        self.revoked_grant_ids.push(removed.grant_id);
        Some(removed)
    }

    pub fn active_grant(&self, member_did: &str, now_s: u64) -> Option<&ClubMemberGrant> {
        self.grants
            .get(member_did)
            .filter(|g| g.is_active_at(now_s) && !self.revoked_grant_ids.contains(&g.grant_id))
    }

    pub fn register_invite(&mut self, invite: ClubInvite) -> Result<(), AtlantisProtocolError> {
        invite.verify_signature()?;
        self.ensure_club(invite.club_id)?;
        self.invites.insert(invite.invite_id, invite);
        Ok(())
    }

    /// Redeems an invite code into a signed membership grant.
    pub fn redeem_invite(
        &mut self,
        invite_id: Uuid,
        invite_code: &str,
        member_did: &str,
        granter: &PearlEnclaveIdentity,
        now_s: u64,
        door_pass_id: Option<Uuid>,
    ) -> Result<ClubMemberGrant, AtlantisProtocolError> {
        if self.grants.contains_key(member_did) {
            return Err(AtlantisProtocolError::MembershipError(
                "member already holds a grant".to_string(),
            ));
        }

        let (club_id, role, tier, expires_at_s) = {
            let invite = self.invites.get_mut(&invite_id).ok_or_else(|| {
                AtlantisProtocolError::MembershipError("invite not found".to_string())
            })?;
            invite.verify_signature()?;
            if !invite.is_redeemable_at(now_s) {
                return Err(AtlantisProtocolError::MembershipError(
                    "invite expired or exhausted".to_string(),
                ));
            }
            if !invite.verify_code(invite_code) {
                return Err(AtlantisProtocolError::MembershipError(
                    "invite code mismatch".to_string(),
                ));
            }
            invite.redemption_count = invite.redemption_count.saturating_add(1);
            (
                invite.club_id,
                invite.role_on_join,
                invite.tier_on_join.clone(),
                invite.expires_at_s,
            )
        };

        let grant = ClubMemberGrant::issue(
            granter,
            club_id,
            member_did,
            role,
            tier,
            now_s,
            Some(expires_at_s),
            door_pass_id,
        )?;
        self.upsert_grant(grant.clone())?;
        Ok(grant)
    }

    /// Admits a member from a verified standing DigitalDoorPass (event_id == club_id).
    pub fn admit_via_door_pass(
        &mut self,
        pass: &DigitalDoorPass,
        granter: &PearlEnclaveIdentity,
        now_s: u64,
        role: ClubRole,
    ) -> Result<ClubMemberGrant, AtlantisProtocolError> {
        pass.verify_signature()?;
        if !pass.is_membership_credential() {
            return Err(AtlantisProtocolError::MembershipError(
                "door pass is not a standing membership credential (event_id must equal club_id)"
                    .to_string(),
            ));
        }
        if !pass.is_valid_at(now_s) {
            return Err(AtlantisProtocolError::MembershipError(
                "door pass outside validity window".to_string(),
            ));
        }
        self.ensure_club(pass.club_id)?;
        let grant = ClubMemberGrant::issue(
            granter,
            pass.club_id,
            &pass.attendee_did,
            role,
            pass.tier.clone(),
            now_s,
            Some(pass.valid_until_s),
            Some(pass.pass_id),
        )?;
        self.upsert_grant(grant.clone())?;
        Ok(grant)
    }

    pub fn list_active_members(&self, now_s: u64) -> Vec<&ClubMemberGrant> {
        self.grants
            .values()
            .filter(|g| g.is_active_at(now_s) && !self.revoked_grant_ids.contains(&g.grant_id))
            .collect()
    }
}

fn verify_did_signature(
    did: &str,
    message: &str,
    signature_hex: &str,
) -> Result<(), AtlantisProtocolError> {
    let pubkey_hex = did
        .strip_prefix("did:atlantis:")
        .ok_or_else(|| AtlantisProtocolError::InvalidDidFormat(did.to_string()))?;
    let pubkey_bytes = hex_to_bytes(pubkey_hex)?;
    if pubkey_bytes.len() != 32 {
        return Err(AtlantisProtocolError::CryptoError(
            "Invalid pubkey length, expected 32 bytes".to_string(),
        ));
    }
    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&pubkey_bytes);
    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| AtlantisProtocolError::CryptoError(e.to_string()))?;

    let sig_bytes = hex_to_bytes(signature_hex)?;
    if sig_bytes.len() != 64 {
        return Err(AtlantisProtocolError::CryptoError(
            "Invalid signature length, expected 64 bytes".to_string(),
        ));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(message.as_bytes(), &sig)
        .map_err(|e| AtlantisProtocolError::CryptoError(e.to_string()))
}

// ============================================================================
// 2. MOVIE & SCREENING CLUBS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WatchlistItem {
    pub item_id: Uuid,
    pub title: String,
    pub year: u16,
    pub tmdb_or_imdb_id: Option<String>,
    pub proposed_by_did: String,
    pub votes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MovieScreeningSession {
    pub session_id: Uuid,
    pub club_id: Uuid,
    pub title: String,
    pub venue_name: String,
    pub start_time_s: u64,
    pub runtime_minutes: u32,
    pub group_capacity: u32,
    pub rsvp_dids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpoilerPost {
    pub post_id: Uuid,
    pub session_id: Uuid,
    pub author_did: String,
    pub content: String,
    pub created_at_s: u64,
}

impl SpoilerPost {
    /// Can only be viewed if viewer has confirmed they watched the movie.
    pub fn can_view(&self, viewer_did: &str, watched_dids: &[String]) -> bool {
        self.author_did == viewer_did || watched_dids.iter().any(|d| d == viewer_did)
    }
}

// ============================================================================
// 3. BOOK & READING CLUBS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReadingCadenceMilestone {
    pub milestone_id: Uuid,
    pub target_chapter_or_page: String,
    pub due_date_s: u64,
    pub completed_by_dids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BookDiscussionPrompt {
    pub prompt_id: Uuid,
    pub club_id: Uuid,
    pub page_or_chapter_ref: String,
    pub quote_text: String,
    pub prompt_question: String,
    pub author_did: String,
    pub created_at_s: u64,
}

// ============================================================================
// 4. COMIC-CON, COSPLAY & FANDOM CLUBS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CosplayShowcase {
    pub build_id: Uuid,
    pub creator_did: String,
    pub character_name: String,
    pub series_or_franchise: String,
    pub is_wip: bool,
    pub bill_of_materials: Vec<String>,
    pub tagged_craftspeople: Vec<String>,
    pub media_uris: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConventionFloorBeacon {
    pub beacon_id: Uuid,
    pub club_id: Uuid,
    pub broadcaster_did: String,
    pub hall_or_booth: String,
    pub expires_at_s: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwagExchangeListing {
    pub listing_id: Uuid,
    pub owner_did: String,
    pub title: String,
    pub item_type: String, // e.g. "Pin", "Badge", "Artist Print", "Prop"
    pub for_trade: bool,
    pub asking_price_cents: Option<u64>,
}

// ============================================================================
// 5. NIGHTLIFE & PARTIES: CRYPTOGRAPHIC DOOR PASS & TELEMETRY
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NightlifeCrowdTelemetry {
    pub venue_id: Uuid,
    pub queue_time_minutes: u32,
    pub current_genre: String,
    pub active_performer_or_dj: String,
    pub updated_at_s: u64,
}

/// Cryptographically signed digital door pass (Ed25519)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DigitalDoorPass {
    pub pass_id: Uuid,
    pub event_id: Uuid,
    pub club_id: Uuid,
    pub attendee_did: String,
    pub issuer_did: String,
    pub tier: MembershipTier,
    pub valid_from_s: u64,
    pub valid_until_s: u64,
    pub signature_hex: String,
}

impl DigitalDoorPass {
    pub fn issue(
        issuer: &PearlEnclaveIdentity,
        pass_id: Uuid,
        event_id: Uuid,
        club_id: Uuid,
        attendee_did: &str,
        tier: MembershipTier,
        valid_from_s: u64,
        valid_until_s: u64,
    ) -> Result<Self, AtlantisProtocolError> {
        let msg = format!(
            "DOOR_PASS:{}:{}:{}:{}:{:?}:{}:{}",
            pass_id, event_id, club_id, attendee_did, tier, valid_from_s, valid_until_s
        );
        let sig = issuer.signing_key().sign(msg.as_bytes());

        Ok(Self {
            pass_id,
            event_id,
            club_id,
            attendee_did: attendee_did.to_string(),
            issuer_did: issuer.did().to_string(),
            tier,
            valid_from_s,
            valid_until_s,
            signature_hex: bytes_to_hex(&sig.to_bytes()),
        })
    }

    pub fn verify_signature(&self) -> Result<(), AtlantisProtocolError> {
        let pubkey_hex = self
            .issuer_did
            .strip_prefix("did:atlantis:")
            .ok_or_else(|| AtlantisProtocolError::InvalidDidFormat(self.issuer_did.clone()))?;
        let pubkey_bytes = hex_to_bytes(pubkey_hex)?;
        if pubkey_bytes.len() != 32 {
            return Err(AtlantisProtocolError::CryptoError(
                "Invalid pubkey length, expected 32 bytes".to_string(),
            ));
        }
        let mut key_arr = [0u8; 32];
        key_arr.copy_from_slice(&pubkey_bytes);
        let verifying_key = VerifyingKey::from_bytes(&key_arr)
            .map_err(|e| AtlantisProtocolError::CryptoError(e.to_string()))?;

        let sig_bytes = hex_to_bytes(&self.signature_hex)?;
        if sig_bytes.len() != 64 {
            return Err(AtlantisProtocolError::CryptoError(
                "Invalid signature length, expected 64 bytes".to_string(),
            ));
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);

        let msg = format!(
            "DOOR_PASS:{}:{}:{}:{}:{:?}:{}:{}",
            self.pass_id,
            self.event_id,
            self.club_id,
            self.attendee_did,
            self.tier,
            self.valid_from_s,
            self.valid_until_s
        );

        verifying_key
            .verify_strict(msg.as_bytes(), &sig)
            .map_err(|e| AtlantisProtocolError::CryptoError(e.to_string()))
    }

    pub const FOUNDING_GUILD_VALIDITY_SECS: u64 = 7 * 86_400;

    pub fn is_valid_at(&self, current_time_s: u64) -> bool {
        current_time_s >= self.valid_from_s && current_time_s <= self.valid_until_s
    }

    /// Standing club membership credential: `event_id` is bound to the club itself
    /// (not a one-off nightlife event). Used by invite/join and officer grants.
    pub fn is_membership_credential(&self) -> bool {
        self.event_id == self.club_id
    }

    /// Issues a standing membership DigitalDoorPass (`event_id == club_id`).
    pub fn issue_membership(
        issuer: &PearlEnclaveIdentity,
        club_id: Uuid,
        attendee_did: &str,
        tier: MembershipTier,
        valid_from_s: u64,
        valid_until_s: u64,
    ) -> Result<Self, AtlantisProtocolError> {
        Self::issue(
            issuer,
            Uuid::new_v4(),
            club_id,
            club_id,
            attendee_did,
            tier,
            valid_from_s,
            valid_until_s,
        )
    }

    /// Strict Founding Guild credential verification:
    /// checks Ed25519 strict signature, issuer allowlist, campaign (`event_id`),
    /// optional club binding, authenticated recipient DID, and validity window.
    pub fn verify_founding_guild(
        &self,
        expected_campaign_id: Uuid,
        expected_club_id: Option<Uuid>,
        expected_attendee_did: &str,
        approved_issuer_dids: &[String],
        current_time_s: u64,
    ) -> Result<(), AtlantisProtocolError> {
        self.verify_signature()?;
        if !approved_issuer_dids.iter().any(|d| d == &self.issuer_did) {
            return Err(AtlantisProtocolError::CryptoError(
                "Pass issuer DID is not in approved campaign allowlist".to_string(),
            ));
        }
        if self.event_id != expected_campaign_id {
            return Err(AtlantisProtocolError::CryptoError(
                "Pass event_id does not match campaign".to_string(),
            ));
        }
        if let Some(club_id) = expected_club_id {
            if self.club_id != club_id {
                return Err(AtlantisProtocolError::CryptoError(
                    "Pass club_id does not match target club".to_string(),
                ));
            }
        }
        if self.attendee_did != expected_attendee_did {
            return Err(AtlantisProtocolError::CryptoError(
                "Pass attendee_did does not match authenticated recipient".to_string(),
            ));
        }
        if !self.is_valid_at(current_time_s) {
            return Err(AtlantisProtocolError::CryptoError(
                "Pass is outside its validity window".to_string(),
            ));
        }
        Ok(())
    }
}

// ============================================================================
// 6. ENTREPRENEUR & MINI-APP EXTENSION SPECIFICATION
// ============================================================================

/// Permission scopes that a mini-app extension can request from clubs and members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExtensionScope {
    ReadProfile,
    ReadAttendance,
    PublishEventNotes,
    ManageTicketing,
    ProcessSplitPayments,
}

/// Manifest defining a third-party mini-app extension for the Atlantis Platform.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MiniAppManifest {
    pub app_id: Uuid,
    pub developer_did: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub icon_uri: String,
    pub webview_entry_url: String,
    pub requested_scopes: Vec<ExtensionScope>,
    pub revenue_share_pct: u8,
}

/// Authorization grant given by a club or member to an extension.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtensionGrant {
    pub grant_id: Uuid,
    pub app_id: Uuid,
    pub granter_did: String,
    pub granted_scopes: Vec<ExtensionScope>,
    pub expires_at_s: u64,
    pub signature_hex: String,
}

impl ExtensionGrant {
    pub fn issue(
        granter: &PearlEnclaveIdentity,
        app_id: Uuid,
        granted_scopes: Vec<ExtensionScope>,
        expires_at_s: u64,
    ) -> Result<Self, AtlantisProtocolError> {
        let grant_id = Uuid::new_v4();
        let scopes_str: Vec<String> = granted_scopes.iter().map(|s| format!("{:?}", s)).collect();
        let msg = format!(
            "GRANT:{}:{}:{}:{}:{}",
            grant_id,
            app_id,
            granter.did(),
            scopes_str.join(","),
            expires_at_s
        );
        let sig = granter.signing_key().sign(msg.as_bytes());

        Ok(Self {
            grant_id,
            app_id,
            granter_did: granter.did().to_string(),
            granted_scopes,
            expires_at_s,
            signature_hex: bytes_to_hex(&sig.to_bytes()),
        })
    }

    pub fn verify(&self) -> Result<(), AtlantisProtocolError> {
        let pubkey_hex = self
            .granter_did
            .strip_prefix("did:atlantis:")
            .ok_or_else(|| AtlantisProtocolError::InvalidDidFormat(self.granter_did.clone()))?;
        let pubkey_bytes = hex_to_bytes(pubkey_hex)?;
        if pubkey_bytes.len() != 32 {
            return Err(AtlantisProtocolError::CryptoError(
                "Invalid pubkey length, expected 32 bytes".to_string(),
            ));
        }
        let mut key_arr = [0u8; 32];
        key_arr.copy_from_slice(&pubkey_bytes);
        let verifying_key = VerifyingKey::from_bytes(&key_arr)
            .map_err(|e| AtlantisProtocolError::CryptoError(e.to_string()))?;

        let sig_bytes = hex_to_bytes(&self.signature_hex)?;
        if sig_bytes.len() != 64 {
            return Err(AtlantisProtocolError::CryptoError(
                "Invalid signature length, expected 64 bytes".to_string(),
            ));
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);

        let scopes_str: Vec<String> = self
            .granted_scopes
            .iter()
            .map(|s| format!("{:?}", s))
            .collect();
        let msg = format!(
            "GRANT:{}:{}:{}:{}:{}",
            self.grant_id,
            self.app_id,
            self.granter_did,
            scopes_str.join(","),
            self.expires_at_s
        );

        verifying_key
            .verify(msg.as_bytes(), &sig)
            .map_err(|e| AtlantisProtocolError::CryptoError(e.to_string()))
    }
}

// ============================================================================
// TESTS FOR SOCIAL CLUB & MINI-APP EXTENSIONS
// ============================================================================

#[cfg(test)]
mod social_tests {
    use super::*;

    #[test]
    fn test_digital_door_pass_issuance_and_verification() {
        let club_host = PearlEnclaveIdentity::from_label("tokyo-underground-host");
        let attendee = PearlEnclaveIdentity::from_label("clubber-alice");

        let pass_id = Uuid::new_v4();
        let event_id = Uuid::new_v4();
        let club_id = Uuid::new_v4();

        let pass = DigitalDoorPass::issue(
            &club_host,
            pass_id,
            event_id,
            club_id,
            attendee.did(),
            MembershipTier::VipPatron,
            1_700_000_000,
            1_700_036_000,
        )
        .expect("Pass issuance failed");

        assert!(pass.verify_signature().is_ok());
        assert!(pass.is_valid_at(1_700_010_000));
        assert!(!pass.is_valid_at(1_700_050_000));

        // Forged pass test
        let mut tampered = pass.clone();
        tampered.tier = MembershipTier::Guest;
        assert!(tampered.verify_signature().is_err());
    }

    #[test]
    fn test_founding_guild_verification_enforces_allowlist_scope_and_expiry() {
        let approved_issuer = PearlEnclaveIdentity::from_label("founding-guild-campaign-v1");
        let rogue_issuer = PearlEnclaveIdentity::from_label("rogue-signer");
        let recipient = PearlEnclaveIdentity::from_label("guild-founder-bob");
        let other = PearlEnclaveIdentity::from_label("guild-other-carol");

        let campaign_id = Uuid::new_v4();
        let wrong_campaign = Uuid::new_v4();
        let club_id = Uuid::new_v4();
        let valid_from = 1_700_000_000;
        let valid_until = valid_from + DigitalDoorPass::FOUNDING_GUILD_VALIDITY_SECS;

        let pass = DigitalDoorPass::issue(
            &approved_issuer,
            Uuid::new_v4(),
            campaign_id,
            club_id,
            recipient.did(),
            MembershipTier::VipPatron,
            valid_from,
            valid_until,
        )
        .expect("Founding Guild pass issuance failed");

        let allowlist = vec![approved_issuer.did().to_string()];
        assert!(pass
            .verify_founding_guild(
                campaign_id,
                Some(club_id),
                recipient.did(),
                &allowlist,
                valid_from + 120
            )
            .is_ok());

        // Wrong campaign rejected
        assert!(pass
            .verify_founding_guild(
                wrong_campaign,
                Some(club_id),
                recipient.did(),
                &allowlist,
                valid_from + 120
            )
            .is_err());

        // Wrong recipient rejected
        assert!(pass
            .verify_founding_guild(
                campaign_id,
                Some(club_id),
                other.did(),
                &allowlist,
                valid_from + 120
            )
            .is_err());

        // Expired pass rejected
        assert!(pass
            .verify_founding_guild(
                campaign_id,
                Some(club_id),
                recipient.did(),
                &allowlist,
                valid_until + 1
            )
            .is_err());

        // Validly signed pass from unapproved signer MUST be rejected
        let rogue_pass = DigitalDoorPass::issue(
            &rogue_issuer,
            Uuid::new_v4(),
            campaign_id,
            club_id,
            recipient.did(),
            MembershipTier::VipPatron,
            valid_from,
            valid_until,
        )
        .expect("rogue signing");
        assert!(rogue_pass.verify_signature().is_ok());
        assert!(rogue_pass
            .verify_founding_guild(
                campaign_id,
                Some(club_id),
                recipient.did(),
                &allowlist,
                valid_from + 120
            )
            .is_err());
    }

    #[test]
    fn test_spoiler_post_gate() {
        let author_did = "did:atlantis:author";
        let user_watched = "did:atlantis:user_watched";
        let user_unwatched = "did:atlantis:user_unwatched";

        let post = SpoilerPost {
            post_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            author_did: author_did.to_string(),
            content: "The protagonist was the mastermind all along!".to_string(),
            created_at_s: 1_700_000_000,
        };

        let watched_list = vec![author_did.to_string(), user_watched.to_string()];

        assert!(post.can_view(author_did, &watched_list));
        assert!(post.can_view(user_watched, &watched_list));
        assert!(!post.can_view(user_unwatched, &watched_list));
    }

    #[test]
    fn test_mini_app_extension_grant_and_scope_verification() {
        let club_admin = PearlEnclaveIdentity::from_label("book-club-admin");
        let app_id = Uuid::new_v4();

        let grant = ExtensionGrant::issue(
            &club_admin,
            app_id,
            vec![
                ExtensionScope::ReadProfile,
                ExtensionScope::PublishEventNotes,
            ],
            1_800_000_000,
        )
        .expect("Grant issuance failed");

        assert!(grant.verify().is_ok());

        // Tamper test
        let mut forged_grant = grant.clone();
        forged_grant
            .granted_scopes
            .push(ExtensionScope::ProcessSplitPayments);
        assert!(forged_grant.verify().is_err());
    }

    #[test]
    fn test_club_profile_multi_officer_and_member_grants() {
        let host = PearlEnclaveIdentity::from_label("club-host");
        let officer = PearlEnclaveIdentity::from_label("club-officer");
        let member = PearlEnclaveIdentity::from_label("club-member");
        let club_id = Uuid::new_v4();

        let mut profile = ClubProfile::new(
            club_id,
            "Roppongi Readers",
            "Book + nightlife hybrid",
            ClubCategory::BookAndLiterature,
            host.did(),
            "https://home.example/club",
            vec!["book".to_string()],
            1_700_000_000,
        );
        assert!(profile.is_officer(host.did()));
        assert!(!profile.is_officer(officer.did()));
        profile.add_officer(officer.did());
        assert!(profile.is_officer(officer.did()));
        assert!(ClubRole::Host.can_grant_membership());
        assert!(ClubRole::DoorStaff.can_issue_invites());
        assert!(!ClubRole::Guest.can_issue_invites());

        let grant = ClubMemberGrant::issue(
            &host,
            club_id,
            member.did(),
            ClubRole::Member,
            MembershipTier::ActiveMember,
            1_700_000_100,
            None,
            None,
        )
        .expect("grant");
        assert!(grant.verify_signature().is_ok());
        assert!(grant.is_active_at(1_700_000_200));

        let mut ledger = ClubMembershipLedger::new(club_id);
        ledger.upsert_grant(grant).expect("upsert");
        assert!(ledger.active_grant(member.did(), 1_700_000_200).is_some());
        ledger.revoke_member(member.did());
        assert!(ledger.active_grant(member.did(), 1_700_000_200).is_none());
    }

    #[test]
    fn test_invite_join_and_door_pass_membership() {
        let host = PearlEnclaveIdentity::from_label("invite-host");
        let joiner = PearlEnclaveIdentity::from_label("invite-joiner");
        let club_id = Uuid::new_v4();
        let now = 1_700_000_000_u64;

        let invite = ClubInvite::issue(
            &host,
            club_id,
            ClubRole::Member,
            MembershipTier::ActiveMember,
            2,
            now + 86_400,
            "slipstream-join-42",
        )
        .expect("invite");
        assert!(invite.verify_signature().is_ok());
        assert!(invite.verify_code("slipstream-join-42"));
        assert!(!invite.verify_code("wrong"));

        let mut ledger = ClubMembershipLedger::new(club_id);
        ledger.register_invite(invite.clone()).expect("register");
        let grant = ledger
            .redeem_invite(
                invite.invite_id,
                "slipstream-join-42",
                joiner.did(),
                &host,
                now + 60,
                None,
            )
            .expect("redeem");
        assert_eq!(grant.member_did, joiner.did());
        assert_eq!(grant.role, ClubRole::Member);

        // Exhausted after max_redemptions — second distinct member still ok (max=2)
        let joiner2 = PearlEnclaveIdentity::from_label("invite-joiner-2");
        ledger
            .redeem_invite(
                invite.invite_id,
                "slipstream-join-42",
                joiner2.did(),
                &host,
                now + 61,
                None,
            )
            .expect("second redeem");
        let joiner3 = PearlEnclaveIdentity::from_label("invite-joiner-3");
        assert!(ledger
            .redeem_invite(
                invite.invite_id,
                "slipstream-join-42",
                joiner3.did(),
                &host,
                now + 62,
                None,
            )
            .is_err());

        // Standing membership DigitalDoorPass
        let pass = DigitalDoorPass::issue_membership(
            &host,
            club_id,
            joiner3.did(),
            MembershipTier::VipPatron,
            now,
            now + 7 * 86_400,
        )
        .expect("membership pass");
        assert!(pass.is_membership_credential());
        let via_pass = ledger
            .admit_via_door_pass(&pass, &host, now + 120, ClubRole::Member)
            .expect("admit");
        assert_eq!(via_pass.door_pass_id, Some(pass.pass_id));
        assert_eq!(ledger.list_active_members(now + 120).len(), 3);
    }
}
