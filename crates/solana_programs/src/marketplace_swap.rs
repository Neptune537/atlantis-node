//! # Solana Token-2022 Guild Marketplace Swap Program (`marketplace_swap`)
//!
//! Deployable Solana-runtime-compatible Token-2022 swap engine operating alongside the
//! Coral Escrow channel:
//! - Instantiates CYAN via `CyanToken2022Mint` (`MAX_CYAN_TOKEN_SUPPLY = 1_000_000_000`,
//!   transfer fee extension, mint authority).
//! - Represents each `SealedLesson`, `.nautpak` asset, `VenueRight`, or `CraftedItem` as a
//!   distinct Token-2022 mint with linked-wallet Associated Token Accounts (ATAs).
//! - Enforces checked integer base-unit arithmetic and explicit `f64` boundary validation.
//! - Requires both parties' Ed25519 linked-wallet signatures over identical canonical terms.
//! - Applies exactly ONE 2% (`200 bps`) club cut on the payment leg, accounting for any
//!   Token-2022 transfer fee without charging duplicate fees or double Coral dividends.
//! - Rejects unsigned disputes on all real-funds paths; anchors dispute windows to slot height.

use crate::{CyanToken2022Mint, SolanaProgramError, MAX_CYAN_TOKEN_SUPPLY, TOTAL_BASIS_POINTS};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use uuid::Uuid;

pub const GUILD_SWAP_PROGRAM_ID: &str = "KuroshioSwap2022111111111111111111111111111";
pub const GUILD_SWAP_CLUB_CUT_BPS: u64 = 200; // Exact 2.00% club cut on payment leg
pub const SWAP_DISPUTE_WINDOW_SLOTS: u64 = 9_000; // Slot-height anchored (~3600s @ 400ms/slot)
const F64_MAX_EXACT_INTEGER: f64 = 9_007_199_254_740_992.0; // 2^53

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SwapProgramError {
    #[error("Solana program error: {0}")]
    Program(#[from] SolanaProgramError),
    #[error("Invalid swap terms: {0}")]
    InvalidTerms(String),
    #[error("Non-representable or invalid legacy f64 amount {amount} for decimals {decimals}")]
    NonRepresentableAmount { amount: String, decimals: u8 },
    #[error("Integer overflow in swap calculation")]
    Overflow,
    #[error("Swap `{0}` already exists or replay conflict")]
    SwapReplayConflict(Uuid),
    #[error("Swap `{0}` not found")]
    SwapNotFound(Uuid),
    #[error("Invalid swap state `{status}` for operation on swap `{swap_id}`")]
    InvalidSwapState { swap_id: Uuid, status: String },
    #[error("Wallet signature or linked-wallet authorization failed: {0}")]
    Unauthorized(String),
    #[error("Wrong ATA owner wallet: expected {expected}, got {actual}")]
    WrongWallet { expected: String, actual: String },
    #[error("Wrong token mint: expected `{expected}`, got `{actual}`")]
    WrongMint { expected: String, actual: String },
    #[error("Associated token account `{0}` not found")]
    AtaNotFound(String),
    #[error("Associated token account `{0}` is frozen")]
    AtaFrozen(String),
    #[error("Insufficient token balance in ATA `{ata}`: available {available}, required {required}")]
    InsufficientFunds {
        ata: String,
        available: u64,
        required: u64,
    },
    #[error("Item mint `{0}` not found")]
    ItemMintNotFound(String),
    #[error("Duplicate or excessive fee detected: token2022 fee {token2022_fee} exceeds single club cut {club_cut}")]
    DuplicateOrExcessiveFee { token2022_fee: u64, club_cut: u64 },
    #[error("Dispute slot window still active: remaining {remaining_slots} slots")]
    DisputeWindowActive { remaining_slots: u64 },
    #[error("Confirmation verification failed: {0}")]
    ConfirmationInvalid(String),
    #[error("Instruction codec error: {0}")]
    InvalidInstruction(String),
}

/// Converts a legacy `f64` balance into checked integer base units with explicit representability
/// and overflow checks. Rejects `NaN`, infinities, negatives, sub-unit precision loss, `> 2^53`,
/// and values exceeding `max_cap_units`.
pub fn f64_to_checked_base_units(
    amount: f64,
    decimals: u8,
    max_cap_units: Option<u64>,
) -> Result<u64, SwapProgramError> {
    if decimals > 12 {
        return Err(SwapProgramError::NonRepresentableAmount {
            amount: amount.to_string(),
            decimals,
        });
    }
    if !amount.is_finite() || amount < 0.0 {
        return Err(SwapProgramError::NonRepresentableAmount {
            amount: amount.to_string(),
            decimals,
        });
    }
    let scale = 10_u64
        .checked_pow(decimals as u32)
        .ok_or(SwapProgramError::Overflow)?;
    let scaled = amount * (scale as f64);
    if !scaled.is_finite()
        || scaled < 0.0
        || scaled > F64_MAX_EXACT_INTEGER
        || scaled > (u64::MAX as f64)
    {
        return Err(SwapProgramError::NonRepresentableAmount {
            amount: amount.to_string(),
            decimals,
        });
    }
    let rounded = scaled.round();
    if (scaled - rounded).abs() > 1e-6 {
        return Err(SwapProgramError::NonRepresentableAmount {
            amount: amount.to_string(),
            decimals,
        });
    }
    let units = rounded as u64;
    if let Some(cap) = max_cap_units {
        if units > cap {
            return Err(SwapProgramError::Program(
                SolanaProgramError::MaxSupplyExceeded {
                    current: cap,
                    requested: units,
                },
            ));
        }
    }
    Ok(units)
}

/// Converts checked integer base units back to display `f64`.
pub fn checked_base_units_to_f64(units: u64, decimals: u8) -> Result<f64, SwapProgramError> {
    if decimals > 12 {
        return Err(SwapProgramError::Overflow);
    }
    let scale = 10_u64
        .checked_pow(decimals as u32)
        .ok_or(SwapProgramError::Overflow)?;
    Ok((units as f64) / (scale as f64))
}

/// Computes deterministic Anchor 8-byte instruction discriminator `sha256("global:<name>")[..8]`.
pub fn anchor_discriminator(instruction_name: &str) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(format!("global:{instruction_name}").as_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash[0..8]);
    out
}

/// Derives deterministic 32-byte Swap Program Derived Address (PDA).
pub fn derive_swap_pda(program_id: &str, swap_id: &Uuid) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"KUROSHIO_SWAP_PDA_V1:");
    hasher.update(program_id.as_bytes());
    hasher.update(swap_id.as_bytes());
    hasher.finalize().into()
}

/// Derives deterministic Token-2022 Associated Token Account (ATA) address for `(owner_wallet, mint)`.
pub fn derive_ata_address(owner_wallet: &[u8; 32], mint_address: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"KUROSHIO_TOKEN2022_ATA_V1:");
    hasher.update(owner_wallet);
    hasher.update(b":");
    hasher.update(mint_address.as_bytes());
    let digest = hasher.finalize();
    format!("ata_{}", encode_hex(&digest[..16]))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemAssetKind {
    SealedLesson,
    CraftedItem,
    NautpakAsset,
    VenueRight,
}

/// Distinct Token-2022 mint representing a tradable Sealed Lesson, `.nautpak`, Venue Right, or Crafted Item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemToken2022Mint {
    pub mint_address: String,
    pub mint_authority: String,
    pub asset_kind: ItemAssetKind,
    pub reference_id: String,
    pub decimals: u8,
    pub current_supply: u64,
    pub max_supply: u64,
}

impl ItemToken2022Mint {
    pub fn new(
        mint_address: impl Into<String>,
        mint_authority: impl Into<String>,
        asset_kind: ItemAssetKind,
        reference_id: impl Into<String>,
        max_supply: u64,
    ) -> Result<Self, SwapProgramError> {
        if max_supply == 0 {
            return Err(SwapProgramError::InvalidTerms(
                "Item mint max_supply must be positive".into(),
            ));
        }
        Ok(Self {
            mint_address: mint_address.into(),
            mint_authority: mint_authority.into(),
            asset_kind,
            reference_id: reference_id.into(),
            decimals: 0,
            current_supply: 0,
            max_supply,
        })
    }

    pub fn mint_to(
        &mut self,
        caller_authority: &str,
        amount: u64,
    ) -> Result<u64, SwapProgramError> {
        if caller_authority != self.mint_authority {
            return Err(SwapProgramError::Unauthorized(format!(
                "Invalid item mint authority `{caller_authority}`"
            )));
        }
        if amount == 0 {
            return Err(SwapProgramError::InvalidTerms(
                "Mint amount must be positive".into(),
            ));
        }
        let next = self
            .current_supply
            .checked_add(amount)
            .ok_or(SwapProgramError::Overflow)?;
        if next > self.max_supply {
            return Err(SwapProgramError::Program(
                SolanaProgramError::MaxSupplyExceeded {
                    current: self.current_supply,
                    requested: amount,
                },
            ));
        }
        self.current_supply = next;
        Ok(self.current_supply)
    }
}

/// Token-2022 Associated Token Account (ATA) bound to an owner's linked wallet and a mint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token2022Ata {
    pub address: String,
    pub owner_wallet: [u8; 32],
    pub mint: String,
    pub amount: u64,
    pub is_frozen: bool,
}

/// Canonical immutable swap terms authorized by both seller and buyer linked-wallet Ed25519 keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token2022SwapTerms {
    pub swap_id: Uuid,
    pub chain_id: String,
    pub seller_did: String,
    pub seller_wallet: [u8; 32],
    pub buyer_did: String,
    pub buyer_wallet: [u8; 32],
    pub cyan_mint: String,
    pub gross_cyan_units: u64,
    pub item_mint: String,
    pub item_quantity: u64,
    pub club_treasury_wallet: [u8; 32],
    pub club_cut_bps: u64,
}

impl Token2022SwapTerms {
    pub fn validate(&self) -> Result<(), SwapProgramError> {
        if self.swap_id.is_nil() {
            return Err(SwapProgramError::InvalidTerms("swap_id cannot be nil".into()));
        }
        if self.seller_did.trim().is_empty() || self.buyer_did.trim().is_empty() {
            return Err(SwapProgramError::InvalidTerms(
                "seller_did and buyer_did must be non-empty".into(),
            ));
        }
        if self.seller_did == self.buyer_did || self.seller_wallet == self.buyer_wallet {
            return Err(SwapProgramError::InvalidTerms(
                "Seller and buyer must be distinct accounts and wallets".into(),
            ));
        }
        if self.seller_wallet == self.club_treasury_wallet
            || self.buyer_wallet == self.club_treasury_wallet
        {
            return Err(SwapProgramError::InvalidTerms(
                "Club treasury wallet must be distinct from trader wallets".into(),
            ));
        }
        if self.gross_cyan_units == 0 || self.item_quantity == 0 {
            return Err(SwapProgramError::InvalidTerms(
                "gross_cyan_units and item_quantity must be positive".into(),
            ));
        }
        if self.club_cut_bps != GUILD_SWAP_CLUB_CUT_BPS {
            return Err(SwapProgramError::InvalidTerms(format!(
                "Swap club_cut_bps must be {} (2.00%), got {}",
                GUILD_SWAP_CLUB_CUT_BPS, self.club_cut_bps
            )));
        }
        if self.cyan_mint == self.item_mint {
            return Err(SwapProgramError::InvalidTerms(
                "cyan_mint and item_mint must be distinct Token-2022 mints".into(),
            ));
        }
        Ok(())
    }

    /// Domain-separated canonical digest signed by both seller and buyer linked wallets.
    pub fn terms_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"KUROSHIO_TOKEN2022_SWAP_V1:");
        hasher.update(self.swap_id.as_bytes());
        hasher.update(b":");
        hasher.update(self.chain_id.as_bytes());
        hasher.update(b":");
        hasher.update(self.seller_did.as_bytes());
        hasher.update(b":");
        hasher.update(self.seller_wallet);
        hasher.update(b":");
        hasher.update(self.buyer_did.as_bytes());
        hasher.update(b":");
        hasher.update(self.buyer_wallet);
        hasher.update(b":");
        hasher.update(self.cyan_mint.as_bytes());
        hasher.update(self.gross_cyan_units.to_le_bytes());
        hasher.update(self.item_mint.as_bytes());
        hasher.update(self.item_quantity.to_le_bytes());
        hasher.update(self.club_treasury_wallet);
        hasher.update(self.club_cut_bps.to_le_bytes());
        hasher.finalize().into()
    }

    pub fn cancel_digest(&self, caller_wallet: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"KUROSHIO_TOKEN2022_SWAP_CANCEL_V1:");
        hasher.update(self.swap_id.as_bytes());
        hasher.update(self.terms_digest());
        hasher.update(caller_wallet);
        hasher.finalize().into()
    }

    pub fn dispute_open_digest(&self, caller_wallet: &[u8; 32], slot: u64) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"KUROSHIO_TOKEN2022_SWAP_DISPUTE_V1:");
        hasher.update(self.swap_id.as_bytes());
        hasher.update(self.terms_digest());
        hasher.update(caller_wallet);
        hasher.update(slot.to_le_bytes());
        hasher.finalize().into()
    }

    pub fn dispute_resolve_digest(&self, dispute_slot: u64, release_to_seller: bool) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"KUROSHIO_TOKEN2022_SWAP_RESOLVE_V1:");
        hasher.update(self.swap_id.as_bytes());
        hasher.update(self.terms_digest());
        hasher.update(dispute_slot.to_le_bytes());
        hasher.update([u8::from(release_to_seller)]);
        hasher.finalize().into()
    }
}

/// Anchor-compatible deployable Solana-runtime instruction enum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwapInstruction {
    LockLegs {
        terms: Token2022SwapTerms,
        seller_signature: Vec<u8>,
        buyer_signature: Vec<u8>,
        seller_item_ata: String,
        buyer_cyan_ata: String,
    },
    ExecuteSwap {
        swap_id: Uuid,
        seller_cyan_ata: String,
        buyer_item_ata: String,
        club_treasury_cyan_ata: String,
    },
    CancelSwap {
        swap_id: Uuid,
        caller_wallet: [u8; 32],
        caller_signature: Vec<u8>,
        seller_item_ata: String,
        buyer_cyan_ata: String,
    },
    OpenDispute {
        swap_id: Uuid,
        caller_wallet: [u8; 32],
        caller_signature: Vec<u8>,
    },
    ResolveDispute {
        swap_id: Uuid,
        arbiter_signature: Vec<u8>,
        release_to_seller: bool,
        seller_item_ata: String,
        buyer_cyan_ata: String,
        seller_cyan_ata: String,
        buyer_item_ata: String,
        club_treasury_cyan_ata: String,
    },
}

impl SwapInstruction {
    pub fn instruction_name(&self) -> &'static str {
        match self {
            Self::LockLegs { .. } => "lock_swap_legs",
            Self::ExecuteSwap { .. } => "execute_swap",
            Self::CancelSwap { .. } => "cancel_swap",
            Self::OpenDispute { .. } => "open_swap_dispute",
            Self::ResolveDispute { .. } => "resolve_swap_dispute",
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, SwapProgramError> {
        let disc = anchor_discriminator(self.instruction_name());
        let body = serde_json::to_vec(self)
            .map_err(|e| SwapProgramError::InvalidInstruction(e.to_string()))?;
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&disc);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SwapProgramError> {
        if bytes.len() < 8 {
            return Err(SwapProgramError::InvalidInstruction(
                "Instruction shorter than 8-byte Anchor discriminator".into(),
            ));
        }
        let disc = &bytes[..8];
        let ix: Self = serde_json::from_slice(&bytes[8..])
            .map_err(|e| SwapProgramError::InvalidInstruction(e.to_string()))?;
        if anchor_discriminator(ix.instruction_name()) != disc {
            return Err(SwapProgramError::InvalidInstruction(
                "Anchor 8-byte discriminator mismatch".into(),
            ));
        }
        Ok(ix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapEscrowStatus {
    Locked,
    Disputed { opened_slot: u64, deadline_slot: u64 },
    Executed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapEscrowAccount {
    pub swap_pda: [u8; 32],
    pub terms: Token2022SwapTerms,
    pub status: SwapEscrowStatus,
    pub escrow_cyan_ata: String,
    pub escrow_item_ata: String,
    pub locked_cyan_units: u64,
    pub locked_item_quantity: u64,
    pub locked_at_slot: u64,
    pub fee_charged_once: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationStatus {
    Pending,
    Confirmed,
    Finalized,
    Failed,
    Dropped,
}

/// Verifiable on-chain execution receipt produced by `Token2022SwapProgram` or Solana validator RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainSwapReceipt {
    pub tx_signature: String,
    pub swap_id: Uuid,
    pub terms_digest: [u8; 32],
    pub program_id: String,
    pub swap_pda: [u8; 32],
    pub slot: u64,
    pub cyan_mint: String,
    pub item_mint: String,
    pub item_quantity: u64,
    pub gross_cyan_units: u64,
    pub seller_net_units: u64,
    pub club_accrual_units: u64,
    pub token2022_fee_units: u64,
    pub direct_club_dividend_units: u64,
    pub confirmation_status: ConfirmationStatus,
    pub confirmation_evidence: String,
    pub receipt_digest: [u8; 32],
}

impl OnChainSwapReceipt {
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"KUROSHIO_ONCHAIN_SWAP_RECEIPT_V1:");
        hasher.update(self.tx_signature.as_bytes());
        hasher.update(self.swap_id.as_bytes());
        hasher.update(self.terms_digest);
        hasher.update(self.program_id.as_bytes());
        hasher.update(self.swap_pda);
        hasher.update(self.slot.to_le_bytes());
        hasher.update(self.cyan_mint.as_bytes());
        hasher.update(self.item_mint.as_bytes());
        hasher.update(self.item_quantity.to_le_bytes());
        hasher.update(self.gross_cyan_units.to_le_bytes());
        hasher.update(self.seller_net_units.to_le_bytes());
        hasher.update(self.club_accrual_units.to_le_bytes());
        hasher.update(self.token2022_fee_units.to_le_bytes());
        hasher.update(self.direct_club_dividend_units.to_le_bytes());
        hasher.update(self.confirmation_evidence.as_bytes());
        hasher.finalize().into()
    }

    /// Verifies that the chain receipt matches intended swap terms, enforces single 2% club cut
    /// without duplicate fee/dividend, and confirms `Finalized` status.
    pub fn verify_against_terms(&self, terms: &Token2022SwapTerms) -> Result<(), SwapProgramError> {
        terms.validate()?;
        if self.confirmation_status != ConfirmationStatus::Finalized {
            return Err(SwapProgramError::ConfirmationInvalid(format!(
                "Chain swap confirmation status is {:?}, expected Finalized",
                self.confirmation_status
            )));
        }
        if self.tx_signature.trim().is_empty() || self.confirmation_evidence.trim().is_empty() {
            return Err(SwapProgramError::ConfirmationInvalid(
                "Missing tx_signature or confirmation_evidence".into(),
            ));
        }
        if self.swap_id != terms.swap_id || self.terms_digest != terms.terms_digest() {
            return Err(SwapProgramError::ConfirmationInvalid(
                "Receipt swap_id or terms_digest does not match intended swap".into(),
            ));
        }
        if self.cyan_mint != terms.cyan_mint || self.item_mint != terms.item_mint {
            return Err(SwapProgramError::ConfirmationInvalid(
                "Receipt mint mismatch against intended swap".into(),
            ));
        }
        if self.item_quantity != terms.item_quantity
            || self.gross_cyan_units != terms.gross_cyan_units
        {
            return Err(SwapProgramError::ConfirmationInvalid(
                "Receipt quantities do not match intended swap".into(),
            ));
        }
        let expected_club_cut = ((terms.gross_cyan_units as u128 * terms.club_cut_bps as u128)
            / (TOTAL_BASIS_POINTS as u128)) as u64;
        let expected_seller_net = terms
            .gross_cyan_units
            .checked_sub(expected_club_cut)
            .ok_or(SwapProgramError::Overflow)?;
        if self.club_accrual_units != expected_club_cut
            || self.seller_net_units != expected_seller_net
        {
            return Err(SwapProgramError::ConfirmationInvalid(format!(
                "Club cut or seller net mismatch: expected ({expected_seller_net}, {expected_club_cut}), got ({}, {})",
                self.seller_net_units, self.club_accrual_units
            )));
        }
        let fee_sum = self
            .token2022_fee_units
            .checked_add(self.direct_club_dividend_units)
            .ok_or(SwapProgramError::Overflow)?;
        if fee_sum != self.club_accrual_units {
            return Err(SwapProgramError::DuplicateOrExcessiveFee {
                token2022_fee: self.token2022_fee_units,
                club_cut: self.club_accrual_units,
            });
        }
        let total_out = self
            .seller_net_units
            .checked_add(self.club_accrual_units)
            .ok_or(SwapProgramError::Overflow)?;
        if total_out != self.gross_cyan_units {
            return Err(SwapProgramError::ConfirmationInvalid(
                "Payment conservation mismatch".into(),
            ));
        }
        if self.receipt_digest != self.compute_digest() {
            return Err(SwapProgramError::ConfirmationInvalid(
                "Receipt digest verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Deterministic Solana Token-2022 runtime swap engine enforcing linked-wallet ATAs,
/// 1B CYAN supply cap, single 2% club cut (with Token-2022 transfer fee accounting),
/// and Ed25519 player wallet signatures.
#[derive(Debug, Clone)]
pub struct Token2022SwapProgram {
    pub program_id: String,
    pub chain_id: String,
    pub cyan_mint: CyanToken2022Mint,
    pub item_mints: BTreeMap<String, ItemToken2022Mint>,
    pub linked_wallets: BTreeMap<String, [u8; 32]>,
    pub atas: BTreeMap<String, Token2022Ata>,
    pub swaps: BTreeMap<Uuid, SwapEscrowAccount>,
    pub consumed_tx_signatures: BTreeSet<String>,
    pub club_treasury_wallet: [u8; 32],
    pub dispute_arbiter_wallet: [u8; 32],
    pub current_slot: u64,
    runtime_signing_seed: [u8; 32],
}

impl Token2022SwapProgram {
    pub fn new(
        chain_id: impl Into<String>,
        cyan_mint: CyanToken2022Mint,
        club_treasury_wallet: [u8; 32],
        dispute_arbiter_wallet: [u8; 32],
        initial_slot: u64,
        runtime_signing_seed: [u8; 32],
    ) -> Self {
        Self {
            program_id: GUILD_SWAP_PROGRAM_ID.to_string(),
            chain_id: chain_id.into(),
            cyan_mint,
            item_mints: BTreeMap::new(),
            linked_wallets: BTreeMap::new(),
            atas: BTreeMap::new(),
            swaps: BTreeMap::new(),
            consumed_tx_signatures: BTreeSet::new(),
            club_treasury_wallet,
            dispute_arbiter_wallet,
            current_slot: initial_slot,
            runtime_signing_seed,
        }
    }

    pub fn advance_slots(&mut self, slots: u64) {
        self.current_slot = self.current_slot.saturating_add(slots);
    }

    pub fn register_linked_wallet(
        &mut self,
        principal_did: &str,
        wallet: [u8; 32],
    ) -> Result<(), SwapProgramError> {
        if principal_did.trim().is_empty() {
            return Err(SwapProgramError::InvalidTerms("Empty principal_did".into()));
        }
        VerifyingKey::from_bytes(&wallet)
            .map_err(|e| SwapProgramError::Unauthorized(format!("Invalid Ed25519 wallet: {e}")))?;
        for (existing_did, existing_wallet) in &self.linked_wallets {
            if existing_wallet == &wallet && existing_did != principal_did {
                return Err(SwapProgramError::Unauthorized(
                    "Wallet already linked to another Atlantis principal".into(),
                ));
            }
        }
        self.linked_wallets.insert(principal_did.to_string(), wallet);
        Ok(())
    }

    pub fn create_item_mint(
        &mut self,
        mint: ItemToken2022Mint,
    ) -> Result<(), SwapProgramError> {
        if mint.mint_address == self.cyan_mint.mint_address
            || self.item_mints.contains_key(&mint.mint_address)
        {
            return Err(SwapProgramError::InvalidTerms(format!(
                "Duplicate mint address `{}`",
                mint.mint_address
            )));
        }
        self.item_mints.insert(mint.mint_address.clone(), mint);
        Ok(())
    }

    pub fn get_or_create_ata(
        &mut self,
        owner_wallet: [u8; 32],
        mint_address: &str,
    ) -> Result<String, SwapProgramError> {
        if mint_address != self.cyan_mint.mint_address
            && !self.item_mints.contains_key(mint_address)
        {
            return Err(SwapProgramError::ItemMintNotFound(mint_address.to_string()));
        }
        let addr = derive_ata_address(&owner_wallet, mint_address);
        self.atas.entry(addr.clone()).or_insert_with(|| Token2022Ata {
            address: addr.clone(),
            owner_wallet,
            mint: mint_address.to_string(),
            amount: 0,
            is_frozen: false,
        });
        Ok(addr)
    }

    pub fn mint_cyan_to_ata(
        &mut self,
        caller_authority: &str,
        ata_address: &str,
        amount_units: u64,
    ) -> Result<u64, SwapProgramError> {
        let ata_mint = self
            .atas
            .get(ata_address)
            .ok_or_else(|| SwapProgramError::AtaNotFound(ata_address.to_string()))?
            .mint
            .clone();
        if ata_mint != self.cyan_mint.mint_address {
            return Err(SwapProgramError::WrongMint {
                expected: self.cyan_mint.mint_address.clone(),
                actual: ata_mint,
            });
        }
        if self.cyan_mint.current_supply.saturating_add(amount_units) > MAX_CYAN_TOKEN_SUPPLY {
            return Err(SwapProgramError::Program(
                SolanaProgramError::MaxSupplyExceeded {
                    current: self.cyan_mint.current_supply,
                    requested: amount_units,
                },
            ));
        }
        self.cyan_mint.mint_to(caller_authority, amount_units)?;
        let ata = self.atas.get_mut(ata_address).unwrap();
        ata.amount = ata
            .amount
            .checked_add(amount_units)
            .ok_or(SwapProgramError::Overflow)?;
        Ok(ata.amount)
    }

    pub fn mint_item_to_ata(
        &mut self,
        caller_authority: &str,
        ata_address: &str,
        quantity: u64,
    ) -> Result<u64, SwapProgramError> {
        let mint_addr = self
            .atas
            .get(ata_address)
            .ok_or_else(|| SwapProgramError::AtaNotFound(ata_address.to_string()))?
            .mint
            .clone();
        let mint = self
            .item_mints
            .get_mut(&mint_addr)
            .ok_or_else(|| SwapProgramError::ItemMintNotFound(mint_addr.clone()))?;
        mint.mint_to(caller_authority, quantity)?;
        let ata = self.atas.get_mut(ata_address).unwrap();
        ata.amount = ata
            .amount
            .checked_add(quantity)
            .ok_or(SwapProgramError::Overflow)?;
        Ok(ata.amount)
    }

    pub fn ata_balance(&self, ata_address: &str) -> Option<u64> {
        self.atas.get(ata_address).map(|a| a.amount)
    }

    fn verify_wallet_sig(
        wallet: &[u8; 32],
        digest: &[u8; 32],
        sig_bytes: &[u8],
    ) -> Result<(), SwapProgramError> {
        let vk = VerifyingKey::from_bytes(wallet)
            .map_err(|e| SwapProgramError::Unauthorized(format!("Invalid wallet key: {e}")))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| SwapProgramError::Unauthorized("Signature must be 64 bytes".into()))?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(digest, &sig)
            .map_err(|_| SwapProgramError::Unauthorized("Ed25519 signature verification failed".into()))
    }

    fn validate_ata(
        &self,
        ata_address: &str,
        expected_wallet: &[u8; 32],
        expected_mint: &str,
        min_amount: u64,
    ) -> Result<(), SwapProgramError> {
        let ata = self
            .atas
            .get(ata_address)
            .ok_or_else(|| SwapProgramError::AtaNotFound(ata_address.to_string()))?;
        if ata.is_frozen {
            return Err(SwapProgramError::AtaFrozen(ata_address.to_string()));
        }
        if &ata.owner_wallet != expected_wallet {
            return Err(SwapProgramError::WrongWallet {
                expected: encode_hex(expected_wallet),
                actual: encode_hex(&ata.owner_wallet),
            });
        }
        if ata.mint != expected_mint {
            return Err(SwapProgramError::WrongMint {
                expected: expected_mint.to_string(),
                actual: ata.mint.clone(),
            });
        }
        if ata.amount < min_amount {
            return Err(SwapProgramError::InsufficientFunds {
                ata: ata_address.to_string(),
                available: ata.amount,
                required: min_amount,
            });
        }
        Ok(())
    }

    fn verify_linked_parties(&self, terms: &Token2022SwapTerms) -> Result<(), SwapProgramError> {
        let seller_linked = self
            .linked_wallets
            .get(&terms.seller_did)
            .ok_or_else(|| SwapProgramError::Unauthorized("Seller has no linked wallet".into()))?;
        if seller_linked != &terms.seller_wallet {
            return Err(SwapProgramError::WrongWallet {
                expected: encode_hex(seller_linked),
                actual: encode_hex(&terms.seller_wallet),
            });
        }
        let buyer_linked = self
            .linked_wallets
            .get(&terms.buyer_did)
            .ok_or_else(|| SwapProgramError::Unauthorized("Buyer has no linked wallet".into()))?;
        if buyer_linked != &terms.buyer_wallet {
            return Err(SwapProgramError::WrongWallet {
                expected: encode_hex(buyer_linked),
                actual: encode_hex(&terms.buyer_wallet),
            });
        }
        if terms.club_treasury_wallet != self.club_treasury_wallet {
            return Err(SwapProgramError::WrongWallet {
                expected: encode_hex(&self.club_treasury_wallet),
                actual: encode_hex(&terms.club_treasury_wallet),
            });
        }
        Ok(())
    }

    /// Executes a serialized Anchor-compatible instruction against the swap runtime.
    pub fn process_instruction_bytes(
        &mut self,
        instruction_bytes: &[u8],
    ) -> Result<Option<OnChainSwapReceipt>, SwapProgramError> {
        match SwapInstruction::decode(instruction_bytes)? {
            SwapInstruction::LockLegs {
                terms,
                seller_signature,
                buyer_signature,
                seller_item_ata,
                buyer_cyan_ata,
            } => {
                self.lock_swap_legs(
                    terms,
                    &seller_signature,
                    &buyer_signature,
                    &seller_item_ata,
                    &buyer_cyan_ata,
                )?;
                Ok(None)
            }
            SwapInstruction::ExecuteSwap {
                swap_id,
                seller_cyan_ata,
                buyer_item_ata,
                club_treasury_cyan_ata,
            } => {
                let receipt = self.execute_locked_swap(
                    swap_id,
                    &seller_cyan_ata,
                    &buyer_item_ata,
                    &club_treasury_cyan_ata,
                )?;
                Ok(Some(receipt))
            }
            SwapInstruction::CancelSwap {
                swap_id,
                caller_wallet,
                caller_signature,
                seller_item_ata,
                buyer_cyan_ata,
            } => {
                self.cancel_locked_swap(
                    swap_id,
                    &caller_wallet,
                    &caller_signature,
                    &seller_item_ata,
                    &buyer_cyan_ata,
                )?;
                Ok(None)
            }
            SwapInstruction::OpenDispute {
                swap_id,
                caller_wallet,
                caller_signature,
            } => {
                self.open_dispute(swap_id, &caller_wallet, &caller_signature)?;
                Ok(None)
            }
            SwapInstruction::ResolveDispute {
                swap_id,
                arbiter_signature,
                release_to_seller,
                seller_item_ata,
                buyer_cyan_ata,
                seller_cyan_ata,
                buyer_item_ata,
                club_treasury_cyan_ata,
            } => self.resolve_dispute(
                swap_id,
                &arbiter_signature,
                release_to_seller,
                &seller_item_ata,
                &buyer_cyan_ata,
                &seller_cyan_ata,
                &buyer_item_ata,
                &club_treasury_cyan_ata,
            ),
        }
    }

    /// Validates both linked-wallet Ed25519 signatures, mints, ownership, and balances,
    /// then atomically locks both seller item leg and buyer CYAN leg into swap PDA escrow ATAs.
    pub fn lock_swap_legs(
        &mut self,
        terms: Token2022SwapTerms,
        seller_signature: &[u8],
        buyer_signature: &[u8],
        seller_item_ata: &str,
        buyer_cyan_ata: &str,
    ) -> Result<SwapEscrowAccount, SwapProgramError> {
        terms.validate()?;
        if terms.chain_id != self.chain_id {
            return Err(SwapProgramError::InvalidTerms(format!(
                "Chain ID mismatch: expected `{}`, got `{}`",
                self.chain_id, terms.chain_id
            )));
        }
        if terms.cyan_mint != self.cyan_mint.mint_address {
            return Err(SwapProgramError::WrongMint {
                expected: self.cyan_mint.mint_address.clone(),
                actual: terms.cyan_mint.clone(),
            });
        }
        if !self.item_mints.contains_key(&terms.item_mint) {
            return Err(SwapProgramError::ItemMintNotFound(terms.item_mint.clone()));
        }
        if self.swaps.contains_key(&terms.swap_id) {
            return Err(SwapProgramError::SwapReplayConflict(terms.swap_id));
        }

        self.verify_linked_parties(&terms)?;

        let digest = terms.terms_digest();
        Self::verify_wallet_sig(&terms.seller_wallet, &digest, seller_signature)?;
        Self::verify_wallet_sig(&terms.buyer_wallet, &digest, buyer_signature)?;

        self.validate_ata(
            seller_item_ata,
            &terms.seller_wallet,
            &terms.item_mint,
            terms.item_quantity,
        )?;
        self.validate_ata(
            buyer_cyan_ata,
            &terms.buyer_wallet,
            &terms.cyan_mint,
            terms.gross_cyan_units,
        )?;

        let swap_pda = derive_swap_pda(&self.program_id, &terms.swap_id);
        let escrow_cyan_ata = derive_ata_address(&swap_pda, &terms.cyan_mint);
        let escrow_item_ata = derive_ata_address(&swap_pda, &terms.item_mint);

        // Move both legs atomically into PDA escrow ATAs (no transfer fee consumed on lock)
        self.atas.get_mut(seller_item_ata).unwrap().amount -= terms.item_quantity;
        self.atas.get_mut(buyer_cyan_ata).unwrap().amount -= terms.gross_cyan_units;

        self.atas.insert(
            escrow_cyan_ata.clone(),
            Token2022Ata {
                address: escrow_cyan_ata.clone(),
                owner_wallet: swap_pda,
                mint: terms.cyan_mint.clone(),
                amount: terms.gross_cyan_units,
                is_frozen: false,
            },
        );
        self.atas.insert(
            escrow_item_ata.clone(),
            Token2022Ata {
                address: escrow_item_ata.clone(),
                owner_wallet: swap_pda,
                mint: terms.item_mint.clone(),
                amount: terms.item_quantity,
                is_frozen: false,
            },
        );

        let escrow = SwapEscrowAccount {
            swap_pda,
            terms,
            status: SwapEscrowStatus::Locked,
            escrow_cyan_ata,
            escrow_item_ata,
            locked_cyan_units: self.atas.values().find(|a| a.owner_wallet == swap_pda && a.mint == self.cyan_mint.mint_address).map(|a| a.amount).unwrap_or(0),
            locked_item_quantity: self.atas.values().find(|a| a.owner_wallet == swap_pda && a.mint != self.cyan_mint.mint_address).map(|a| a.amount).unwrap_or(0),
            locked_at_slot: self.current_slot,
            fee_charged_once: false,
        };
        self.swaps.insert(escrow.terms.swap_id, escrow.clone());
        Ok(escrow)
    }

    /// Atomically releases a locked swap:
    /// - Credits `item_quantity` to `buyer_item_ata`.
    /// - Computes single 2% (`200 bps`) club cut (`club_accrual = gross * 200 / 10_000`) and
    ///   `seller_net = gross - club_accrual`.
    /// - If Token-2022 transfer fee extension is active on `CyanToken2022Mint`, accounts for
    ///   `token2022_fee` ONCE inside the single 2% club cut budget (`direct_club_dividend =
    ///   club_accrual - token2022_fee`) so ZERO duplicate fee or double Coral dividend is charged.
    pub fn execute_locked_swap(
        &mut self,
        swap_id: Uuid,
        seller_cyan_ata: &str,
        buyer_item_ata: &str,
        club_treasury_cyan_ata: &str,
    ) -> Result<OnChainSwapReceipt, SwapProgramError> {
        let escrow = self
            .swaps
            .get(&swap_id)
            .cloned()
            .ok_or(SwapProgramError::SwapNotFound(swap_id))?;
        if escrow.status != SwapEscrowStatus::Locked || escrow.fee_charged_once {
            return Err(SwapProgramError::InvalidSwapState {
                swap_id,
                status: format!("{:?}", escrow.status),
            });
        }
        self.release_escrow_internal(
            escrow,
            seller_cyan_ata,
            buyer_item_ata,
            club_treasury_cyan_ata,
        )
    }

    fn release_escrow_internal(
        &mut self,
        escrow: SwapEscrowAccount,
        seller_cyan_ata: &str,
        buyer_item_ata: &str,
        club_treasury_cyan_ata: &str,
    ) -> Result<OnChainSwapReceipt, SwapProgramError> {
        let terms = &escrow.terms;
        let swap_id = terms.swap_id;
        self.validate_ata(seller_cyan_ata, &terms.seller_wallet, &terms.cyan_mint, 0)?;
        self.validate_ata(buyer_item_ata, &terms.buyer_wallet, &terms.item_mint, 0)?;
        self.validate_ata(
            club_treasury_cyan_ata,
            &terms.club_treasury_wallet,
            &terms.cyan_mint,
            0,
        )?;

        let gross = escrow.locked_cyan_units;
        let club_accrual = ((gross as u128 * terms.club_cut_bps as u128)
            / (TOTAL_BASIS_POINTS as u128)) as u64;
        let seller_net = gross
            .checked_sub(club_accrual)
            .ok_or(SwapProgramError::Overflow)?;

        // Compute Token-2022 transfer fee without mutating `cyan_mint` before checks pass
        let raw_t22_fee = (gross as u128
            * self.cyan_mint.transfer_fee_config.transfer_fee_basis_points as u128)
            / (TOTAL_BASIS_POINTS as u128);
        let token2022_fee = (raw_t22_fee as u64).min(self.cyan_mint.transfer_fee_config.maximum_fee);
        if token2022_fee > club_accrual {
            return Err(SwapProgramError::DuplicateOrExcessiveFee {
                token2022_fee,
                club_cut: club_accrual,
            });
        }
        let direct_club_dividend = club_accrual
            .checked_sub(token2022_fee)
            .ok_or(SwapProgramError::Overflow)?;

        // Check target ATA overflows before mutating any state
        let next_seller_cyan = self.atas[seller_cyan_ata]
            .amount
            .checked_add(seller_net)
            .ok_or(SwapProgramError::Overflow)?;
        let next_treasury_cyan = self.atas[club_treasury_cyan_ata]
            .amount
            .checked_add(direct_club_dividend)
            .ok_or(SwapProgramError::Overflow)?;
        let next_buyer_item = self.atas[buyer_item_ata]
            .amount
            .checked_add(escrow.locked_item_quantity)
            .ok_or(SwapProgramError::Overflow)?;

        let tx_signature = self.sign_tx_receipt(swap_id, &terms.terms_digest(), self.current_slot);
        if self.consumed_tx_signatures.contains(&tx_signature) {
            return Err(SwapProgramError::SwapReplayConflict(swap_id));
        }

        // Apply Token-2022 withheld fee ONCE on the payment leg
        let (_, actual_fee) = self.cyan_mint.apply_transfer_with_fee(gross);
        debug_assert_eq!(actual_fee, token2022_fee);

        // Drain escrow ATAs and credit counterparty ATAs atomically
        self.atas.get_mut(&escrow.escrow_cyan_ata).unwrap().amount = 0;
        self.atas.get_mut(&escrow.escrow_item_ata).unwrap().amount = 0;
        self.atas.get_mut(seller_cyan_ata).unwrap().amount = next_seller_cyan;
        self.atas.get_mut(club_treasury_cyan_ata).unwrap().amount = next_treasury_cyan;
        self.atas.get_mut(buyer_item_ata).unwrap().amount = next_buyer_item;

        let slot = self.current_slot;
        self.current_slot = self.current_slot.saturating_add(1);
        self.consumed_tx_signatures.insert(tx_signature.clone());

        if let Some(stored) = self.swaps.get_mut(&swap_id) {
            stored.status = SwapEscrowStatus::Executed;
            stored.locked_cyan_units = 0;
            stored.locked_item_quantity = 0;
            stored.fee_charged_once = true;
        }

        let confirmation_evidence = format!(
            "solana:slot={slot}:pda={}:t22_fee={token2022_fee}:club_div={direct_club_dividend}",
            encode_hex(&escrow.swap_pda)
        );
        let mut receipt = OnChainSwapReceipt {
            tx_signature,
            swap_id,
            terms_digest: terms.terms_digest(),
            program_id: self.program_id.clone(),
            swap_pda: escrow.swap_pda,
            slot,
            cyan_mint: terms.cyan_mint.clone(),
            item_mint: terms.item_mint.clone(),
            item_quantity: terms.item_quantity,
            gross_cyan_units: gross,
            seller_net_units: seller_net,
            club_accrual_units: club_accrual,
            token2022_fee_units: token2022_fee,
            direct_club_dividend_units: direct_club_dividend,
            confirmation_status: ConfirmationStatus::Finalized,
            confirmation_evidence,
            receipt_digest: [0u8; 32],
        };
        receipt.receipt_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Convenience atomic two-leg lock + execute in one call.
    pub fn execute_atomic_swap(
        &mut self,
        terms: Token2022SwapTerms,
        seller_signature: &[u8],
        buyer_signature: &[u8],
        seller_item_ata: &str,
        buyer_cyan_ata: &str,
        seller_cyan_ata: &str,
        buyer_item_ata: &str,
        club_treasury_cyan_ata: &str,
    ) -> Result<OnChainSwapReceipt, SwapProgramError> {
        self.validate_ata(seller_cyan_ata, &terms.seller_wallet, &terms.cyan_mint, 0)?;
        self.validate_ata(buyer_item_ata, &terms.buyer_wallet, &terms.item_mint, 0)?;
        self.validate_ata(
            club_treasury_cyan_ata,
            &terms.club_treasury_wallet,
            &terms.cyan_mint,
            0,
        )?;
        let escrow = self.lock_swap_legs(
            terms,
            seller_signature,
            buyer_signature,
            seller_item_ata,
            buyer_cyan_ata,
        )?;
        self.execute_locked_swap(
            escrow.terms.swap_id,
            seller_cyan_ata,
            buyer_item_ata,
            club_treasury_cyan_ata,
        )
    }

    /// Cancels a locked swap with an authenticated player wallet signature and atomically refunds both legs.
    pub fn cancel_locked_swap(
        &mut self,
        swap_id: Uuid,
        caller_wallet: &[u8; 32],
        caller_signature: &[u8],
        seller_item_ata: &str,
        buyer_cyan_ata: &str,
    ) -> Result<SwapEscrowAccount, SwapProgramError> {
        let escrow = self
            .swaps
            .get(&swap_id)
            .cloned()
            .ok_or(SwapProgramError::SwapNotFound(swap_id))?;
        if escrow.status != SwapEscrowStatus::Locked {
            return Err(SwapProgramError::InvalidSwapState {
                swap_id,
                status: format!("{:?}", escrow.status),
            });
        }
        if caller_wallet != &escrow.terms.seller_wallet
            && caller_wallet != &escrow.terms.buyer_wallet
        {
            return Err(SwapProgramError::Unauthorized(
                "Only seller or buyer wallet may cancel locked swap".into(),
            ));
        }
        let digest = escrow.terms.cancel_digest(caller_wallet);
        Self::verify_wallet_sig(caller_wallet, &digest, caller_signature)?;

        self.refund_escrow_internal(escrow, seller_item_ata, buyer_cyan_ata)
    }

    fn refund_escrow_internal(
        &mut self,
        escrow: SwapEscrowAccount,
        seller_item_ata: &str,
        buyer_cyan_ata: &str,
    ) -> Result<SwapEscrowAccount, SwapProgramError> {
        let terms = &escrow.terms;
        let swap_id = terms.swap_id;
        self.validate_ata(seller_item_ata, &terms.seller_wallet, &terms.item_mint, 0)?;
        self.validate_ata(buyer_cyan_ata, &terms.buyer_wallet, &terms.cyan_mint, 0)?;

        let next_seller_item = self.atas[seller_item_ata]
            .amount
            .checked_add(escrow.locked_item_quantity)
            .ok_or(SwapProgramError::Overflow)?;
        let next_buyer_cyan = self.atas[buyer_cyan_ata]
            .amount
            .checked_add(escrow.locked_cyan_units)
            .ok_or(SwapProgramError::Overflow)?;

        self.atas.get_mut(&escrow.escrow_item_ata).unwrap().amount = 0;
        self.atas.get_mut(&escrow.escrow_cyan_ata).unwrap().amount = 0;
        self.atas.get_mut(seller_item_ata).unwrap().amount = next_seller_item;
        self.atas.get_mut(buyer_cyan_ata).unwrap().amount = next_buyer_cyan;

        let stored = self.swaps.get_mut(&swap_id).unwrap();
        stored.status = SwapEscrowStatus::Cancelled;
        stored.locked_cyan_units = 0;
        stored.locked_item_quantity = 0;
        Ok(stored.clone())
    }

    /// Opens a slot-anchored dispute on a locked swap; unsigned disputes are strictly rejected.
    pub fn open_dispute(
        &mut self,
        swap_id: Uuid,
        caller_wallet: &[u8; 32],
        caller_signature: &[u8],
    ) -> Result<u64, SwapProgramError> {
        let escrow = self
            .swaps
            .get(&swap_id)
            .cloned()
            .ok_or(SwapProgramError::SwapNotFound(swap_id))?;
        if escrow.status != SwapEscrowStatus::Locked {
            return Err(SwapProgramError::InvalidSwapState {
                swap_id,
                status: format!("{:?}", escrow.status),
            });
        }
        if caller_wallet != &escrow.terms.seller_wallet
            && caller_wallet != &escrow.terms.buyer_wallet
        {
            return Err(SwapProgramError::Unauthorized(
                "Only seller or buyer may open swap dispute".into(),
            ));
        }
        let digest = escrow.terms.dispute_open_digest(caller_wallet, self.current_slot);
        Self::verify_wallet_sig(caller_wallet, &digest, caller_signature)?;

        let deadline = self.current_slot.saturating_add(SWAP_DISPUTE_WINDOW_SLOTS);
        if let Some(stored) = self.swaps.get_mut(&swap_id) {
            stored.status = SwapEscrowStatus::Disputed {
                opened_slot: self.current_slot,
                deadline_slot: deadline,
            };
        }
        Ok(deadline)
    }

    /// Resolves a disputed swap once the slot-height window has elapsed, requiring verified arbiter signature.
    pub fn resolve_dispute(
        &mut self,
        swap_id: Uuid,
        arbiter_signature: &[u8],
        release_to_seller: bool,
        seller_item_ata: &str,
        buyer_cyan_ata: &str,
        seller_cyan_ata: &str,
        buyer_item_ata: &str,
        club_treasury_cyan_ata: &str,
    ) -> Result<Option<OnChainSwapReceipt>, SwapProgramError> {
        let escrow = self
            .swaps
            .get(&swap_id)
            .cloned()
            .ok_or(SwapProgramError::SwapNotFound(swap_id))?;
        let (opened_slot, deadline_slot) = match escrow.status {
            SwapEscrowStatus::Disputed {
                opened_slot,
                deadline_slot,
            } => (opened_slot, deadline_slot),
            _ => {
                return Err(SwapProgramError::InvalidSwapState {
                    swap_id,
                    status: format!("{:?}", escrow.status),
                });
            }
        };
        if self.current_slot < deadline_slot {
            return Err(SwapProgramError::DisputeWindowActive {
                remaining_slots: deadline_slot - self.current_slot,
            });
        }
        let digest = escrow
            .terms
            .dispute_resolve_digest(opened_slot, release_to_seller);
        Self::verify_wallet_sig(&self.dispute_arbiter_wallet, &digest, arbiter_signature)?;

        if release_to_seller {
            let receipt = self.release_escrow_internal(
                escrow,
                seller_cyan_ata,
                buyer_item_ata,
                club_treasury_cyan_ata,
            )?;
            Ok(Some(receipt))
        } else {
            self.refund_escrow_internal(escrow, seller_item_ata, buyer_cyan_ata)?;
            Ok(None)
        }
    }

    fn sign_tx_receipt(&self, swap_id: Uuid, terms_digest: &[u8; 32], slot: u64) -> String {
        let signing_key = SigningKey::from_bytes(&self.runtime_signing_seed);
        let mut msg = Vec::with_capacity(64);
        msg.extend_from_slice(b"SOL_SWAP_TX_V1:");
        msg.extend_from_slice(swap_id.as_bytes());
        msg.extend_from_slice(terms_digest);
        msg.extend_from_slice(&slot.to_le_bytes());
        let sig: Signature = signing_key.sign(&msg);
        encode_hex(&sig.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wallet_from_seed(seed_byte: u8) -> (SigningKey, [u8; 32]) {
        let sk = SigningKey::from_bytes(&[seed_byte; 32]);
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    #[test]
    fn checked_f64_boundary_rejects_precision_loss_and_overflow() {
        assert_eq!(f64_to_checked_base_units(10.0, 6, None).unwrap(), 10_000_000);
        assert_eq!(f64_to_checked_base_units(0.1, 6, None).unwrap(), 100_000);
        assert_eq!(
            f64_to_checked_base_units(1_000_000_000.0, 0, Some(MAX_CYAN_TOKEN_SUPPLY)).unwrap(),
            MAX_CYAN_TOKEN_SUPPLY
        );
        // Sub-unit fractional CYAN rejected
        assert!(f64_to_checked_base_units(0.000_000_5, 6, None).is_err());
        // NaN, negative, cap exceed rejected
        assert!(f64_to_checked_base_units(f64::NAN, 6, None).is_err());
        assert!(f64_to_checked_base_units(-1.0, 6, None).is_err());
        assert!(f64_to_checked_base_units(1e18, 6, None).is_err());
        assert!(f64_to_checked_base_units(1_000_000_001.0, 0, Some(MAX_CYAN_TOKEN_SUPPLY)).is_err());
    }

    #[test]
    fn token2022_atomic_swap_single_two_percent_cut_with_fees_enabled() {
        let (seller_sk, seller_pk) = wallet_from_seed(0x11);
        let (buyer_sk, buyer_pk) = wallet_from_seed(0x22);
        let (_, treasury_pk) = wallet_from_seed(0x33);
        let (_, arbiter_pk) = wallet_from_seed(0x44);

        // Configure CYAN mint with 50 bps (0.5%) Token-2022 transfer fee enabled
        let cyan_mint = CyanToken2022Mint::new("cyan_mint_2022", "dao_auth", 50, 100_000).unwrap();
        let mut program = Token2022SwapProgram::new(
            "solana:devnet",
            cyan_mint,
            treasury_pk,
            arbiter_pk,
            500_000,
            [0x77; 32],
        );

        let seller_did = format!("did:atlantis:{}", encode_hex(&seller_pk));
        let buyer_did = format!("did:atlantis:{}", encode_hex(&buyer_pk));
        program.register_linked_wallet(&seller_did, seller_pk).unwrap();
        program.register_linked_wallet(&buyer_did, buyer_pk).unwrap();

        let lesson_mint = ItemToken2022Mint::new(
            "mint_lesson_fire_01",
            "home_node_auth",
            ItemAssetKind::SealedLesson,
            "fire:committed_heat_strike",
            1,
        )
        .unwrap();
        program.create_item_mint(lesson_mint).unwrap();

        let seller_item_ata = program.get_or_create_ata(seller_pk, "mint_lesson_fire_01").unwrap();
        let buyer_item_ata = program.get_or_create_ata(buyer_pk, "mint_lesson_fire_01").unwrap();
        let buyer_cyan_ata = program.get_or_create_ata(buyer_pk, "cyan_mint_2022").unwrap();
        let seller_cyan_ata = program.get_or_create_ata(seller_pk, "cyan_mint_2022").unwrap();
        let treasury_cyan_ata = program.get_or_create_ata(treasury_pk, "cyan_mint_2022").unwrap();

        program.mint_item_to_ata("home_node_auth", &seller_item_ata, 1).unwrap();
        program.mint_cyan_to_ata("dao_auth", &buyer_cyan_ata, 10_000).unwrap();

        let terms = Token2022SwapTerms {
            swap_id: Uuid::new_v4(),
            chain_id: "solana:devnet".into(),
            seller_did,
            seller_wallet: seller_pk,
            buyer_did,
            buyer_wallet: buyer_pk,
            cyan_mint: "cyan_mint_2022".into(),
            gross_cyan_units: 10_000,
            item_mint: "mint_lesson_fire_01".into(),
            item_quantity: 1,
            club_treasury_wallet: treasury_pk,
            club_cut_bps: GUILD_SWAP_CLUB_CUT_BPS,
        };
        let digest = terms.terms_digest();
        let seller_sig = seller_sk.sign(&digest).to_bytes();
        let buyer_sig = buyer_sk.sign(&digest).to_bytes();

        // Execute via serialized Anchor-discriminated instructions
        let lock_ix = SwapInstruction::LockLegs {
            terms: terms.clone(),
            seller_signature: seller_sig.to_vec(),
            buyer_signature: buyer_sig.to_vec(),
            seller_item_ata: seller_item_ata.clone(),
            buyer_cyan_ata: buyer_cyan_ata.clone(),
        }
        .encode()
        .unwrap();
        assert!(program.process_instruction_bytes(&lock_ix).unwrap().is_none());

        let exec_ix = SwapInstruction::ExecuteSwap {
            swap_id: terms.swap_id,
            seller_cyan_ata: seller_cyan_ata.clone(),
            buyer_item_ata: buyer_item_ata.clone(),
            club_treasury_cyan_ata: treasury_cyan_ata.clone(),
        }
        .encode()
        .unwrap();
        let receipt = program
            .process_instruction_bytes(&exec_ix)
            .unwrap()
            .expect("execute returns receipt");

        // Gross = 10,000; single 2% club cut = 200 (50 Token-2022 fee + 150 direct club dividend); seller net = 9,800
        assert_eq!(receipt.gross_cyan_units, 10_000);
        assert_eq!(receipt.seller_net_units, 9_800);
        assert_eq!(receipt.club_accrual_units, 200);
        assert_eq!(receipt.token2022_fee_units, 50);
        assert_eq!(receipt.direct_club_dividend_units, 150);
        assert!(receipt.verify_against_terms(&terms).is_ok());

        assert_eq!(program.ata_balance(&buyer_cyan_ata), Some(0));
        assert_eq!(program.ata_balance(&seller_cyan_ata), Some(9_800));
        assert_eq!(program.ata_balance(&treasury_cyan_ata), Some(150));
        assert_eq!(program.cyan_mint.harvest_withheld_fees("dao_auth").unwrap(), 50);
        assert_eq!(program.ata_balance(&seller_item_ata), Some(0));
        assert_eq!(program.ata_balance(&buyer_item_ata), Some(1));

        // Replay execution must fail
        assert!(matches!(
            program.execute_locked_swap(
                terms.swap_id,
                &seller_cyan_ata,
                &buyer_item_ata,
                &treasury_cyan_ata
            ),
            Err(SwapProgramError::InvalidSwapState { .. })
        ));
    }

    #[test]
    fn token2022_rejects_wrong_wallet_wrong_mint_unsigned_dispute_and_allows_atomic_cancel() {
        let (seller_sk, seller_pk) = wallet_from_seed(0x12);
        let (buyer_sk, buyer_pk) = wallet_from_seed(0x23);
        let (rogue_sk, rogue_pk) = wallet_from_seed(0x99);
        let (_, treasury_pk) = wallet_from_seed(0x34);
        let (arbiter_sk, arbiter_pk) = wallet_from_seed(0x45);

        let cyan_mint = CyanToken2022Mint::new("cyan_mint_2022", "dao_auth", 200, 1_000_000).unwrap();
        let mut program = Token2022SwapProgram::new(
            "solana:devnet",
            cyan_mint,
            treasury_pk,
            arbiter_pk,
            1_000,
            [0x88; 32],
        );
        let seller_did = format!("did:atlantis:{}", encode_hex(&seller_pk));
        let buyer_did = format!("did:atlantis:{}", encode_hex(&buyer_pk));
        program.register_linked_wallet(&seller_did, seller_pk).unwrap();
        program.register_linked_wallet(&buyer_did, buyer_pk).unwrap();

        let item_mint = ItemToken2022Mint::new(
            "mint_nautpak_01",
            "home_node_auth",
            ItemAssetKind::NautpakAsset,
            "nautpak_dojo_01",
            1,
        )
        .unwrap();
        let wrong_mint = ItemToken2022Mint::new(
            "mint_other_02",
            "home_node_auth",
            ItemAssetKind::VenueRight,
            "venue_02",
            1,
        )
        .unwrap();
        program.create_item_mint(item_mint).unwrap();
        program.create_item_mint(wrong_mint).unwrap();

        let seller_item_ata = program.get_or_create_ata(seller_pk, "mint_nautpak_01").unwrap();
        let buyer_wrong_item_ata = program.get_or_create_ata(buyer_pk, "mint_other_02").unwrap();
        let buyer_cyan_ata = program.get_or_create_ata(buyer_pk, "cyan_mint_2022").unwrap();
        let rogue_item_ata = program.get_or_create_ata(rogue_pk, "mint_nautpak_01").unwrap();

        program.mint_item_to_ata("home_node_auth", &seller_item_ata, 1).unwrap();
        program.mint_cyan_to_ata("dao_auth", &buyer_cyan_ata, 5_000).unwrap();

        let terms = Token2022SwapTerms {
            swap_id: Uuid::new_v4(),
            chain_id: "solana:devnet".into(),
            seller_did,
            seller_wallet: seller_pk,
            buyer_did,
            buyer_wallet: buyer_pk,
            cyan_mint: "cyan_mint_2022".into(),
            gross_cyan_units: 5_000,
            item_mint: "mint_nautpak_01".into(),
            item_quantity: 1,
            club_treasury_wallet: treasury_pk,
            club_cut_bps: GUILD_SWAP_CLUB_CUT_BPS,
        };
        let digest = terms.terms_digest();
        let seller_sig = seller_sk.sign(&digest).to_bytes();
        let buyer_sig = buyer_sk.sign(&digest).to_bytes();

        // Wrong wallet ATA rejected
        assert!(matches!(
            program.lock_swap_legs(terms.clone(), &seller_sig, &buyer_sig, &rogue_item_ata, &buyer_cyan_ata),
            Err(SwapProgramError::WrongWallet { .. })
        ));
        // Wrong mint ATA rejected
        assert!(matches!(
            program.lock_swap_legs(terms.clone(), &seller_sig, &buyer_sig, &buyer_wrong_item_ata, &buyer_cyan_ata),
            Err(SwapProgramError::WrongWallet { .. }) | Err(SwapProgramError::WrongMint { .. })
        ));
        // Bad buyer signature rejected
        let bad_sig = rogue_sk.sign(&digest).to_bytes();
        assert!(matches!(
            program.lock_swap_legs(terms.clone(), &seller_sig, &bad_sig, &seller_item_ata, &buyer_cyan_ata),
            Err(SwapProgramError::Unauthorized(_))
        ));

        // Lock legitimately
        program
            .lock_swap_legs(terms.clone(), &seller_sig, &buyer_sig, &seller_item_ata, &buyer_cyan_ata)
            .unwrap();
        assert_eq!(program.ata_balance(&seller_item_ata), Some(0));
        assert_eq!(program.ata_balance(&buyer_cyan_ata), Some(0));

        // Unsigned / rogue dispute rejected
        assert!(matches!(
            program.open_dispute(terms.swap_id, &buyer_pk, &bad_sig),
            Err(SwapProgramError::Unauthorized(_))
        ));

        // Authorized buyer cancel returns BOTH legs cleanly with zero fee
        let cancel_sig = buyer_sk.sign(&terms.cancel_digest(&buyer_pk)).to_bytes();
        let cancelled = program
            .cancel_locked_swap(terms.swap_id, &buyer_pk, &cancel_sig, &seller_item_ata, &buyer_cyan_ata)
            .unwrap();
        assert_eq!(cancelled.status, SwapEscrowStatus::Cancelled);
        assert_eq!(program.ata_balance(&seller_item_ata), Some(1));
        assert_eq!(program.ata_balance(&buyer_cyan_ata), Some(5_000));

        // Also test slot-anchored dispute path with verified arbiter signature
        let mut terms2 = terms.clone();
        terms2.swap_id = Uuid::new_v4();
        let d2 = terms2.terms_digest();
        program
            .lock_swap_legs(
                terms2.clone(),
                &seller_sk.sign(&d2).to_bytes(),
                &buyer_sk.sign(&d2).to_bytes(),
                &seller_item_ata,
                &buyer_cyan_ata,
            )
            .unwrap();
        let disp_slot = program.current_slot;
        let disp_sig = buyer_sk
            .sign(&terms2.dispute_open_digest(&buyer_pk, disp_slot))
            .to_bytes();
        program.open_dispute(terms2.swap_id, &buyer_pk, &disp_sig).unwrap();
        let seller_cyan_ata = program.get_or_create_ata(seller_pk, "cyan_mint_2022").unwrap();
        let buyer_item_ata = program.get_or_create_ata(buyer_pk, "mint_nautpak_01").unwrap();
        let treasury_cyan_ata = program.get_or_create_ata(treasury_pk, "cyan_mint_2022").unwrap();

        let res_sig = arbiter_sk
            .sign(&terms2.dispute_resolve_digest(disp_slot, false))
            .to_bytes();
        assert!(matches!(
            program.resolve_dispute(
                terms2.swap_id,
                &res_sig,
                false,
                &seller_item_ata,
                &buyer_cyan_ata,
                &seller_cyan_ata,
                &buyer_item_ata,
                &treasury_cyan_ata
            ),
            Err(SwapProgramError::DisputeWindowActive { remaining_slots: 9_000 })
        ));
        program.advance_slots(SWAP_DISPUTE_WINDOW_SLOTS);
        assert!(program
            .resolve_dispute(
                terms2.swap_id,
                &res_sig,
                false,
                &seller_item_ata,
                &buyer_cyan_ata,
                &seller_cyan_ata,
                &buyer_item_ata,
                &treasury_cyan_ata
            )
            .unwrap()
            .is_none());
        assert_eq!(program.ata_balance(&seller_item_ata), Some(1));
        assert_eq!(program.ata_balance(&buyer_cyan_ata), Some(5_000));
    }
}
