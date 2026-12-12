//! # Charter Cyan Pure-Rust Quantitative & Paper-Trading Engine (:8787)
//!
//! Sovereign paper-trading and market telemetry daemon for Team 7 (Kuroshio Gyre):
//! - Polls live public Kraken spot/VWAP/spread feeds (`SOL/USDC`, `BTC/USDC`, `ETH/USDC`)
//!   with Coinbase spot fallback using `tokio::process::Command("curl")` (zero OpenSSL).
//! - Computes rolling RSI-14, 24h VWAP delta, short/long SMA trend, and conviction score.
//! - Enforces `TradeDecisionAudit` risk guardrails (<= 1.5% fee ratio, >= 6.0 conviction).
//! - Applies `StrategyRiskConfig` (env-tunable): wider stop, stop-flatten, smaller size,
//!   longer cooldown, and fee-vs-stop edge filter to avoid drip-fee churn.
//! - Defaults to `dry_run: true` (`execution_mode: "paper"`, `real_value_locked: true`).
//! - Persists durable paper portfolio state atomically to `CHARTER_STATE_PATH`.

use atlantis_pi_services::trade_audit_agent::{AgentVerdict, TradeDecisionAudit};
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tide_ledger::privacy_pool::PRIVACY_WITHDRAWALS_ENABLED;
use tokio::process::Command;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tracing::{info, warn};
use uuid::Uuid;

const DEFAULT_BIND: &str = "127.0.0.1:8787";
const DEFAULT_STATE_PATH: &str = "/home/zero/projects/Kuroshio Gyre/data/charter_cyan_state.json";
const MAX_TICKS_PER_PAIR: usize = 240;
const MAX_TRADES_HISTORY: usize = 100;
/// Floor for executable paper size. Kept low so ~$3 notionals (~0.05 SOL) can clear.
const MIN_ORDER_SOL: f64 = 0.01;
const MAX_SPREAD_BPS: f64 = 35.0;
const INITIAL_USDC: f64 = 10_000.0;
const INITIAL_SOL: f64 = 25.0;

/// Paper/live risk knobs for `strat_cyan_momentum_alpha`.
/// Tunable via `CYAN_*` / `KUROSHIO_TRADER_*` env without rewriting signal logic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyRiskConfig {
    pub auto_trade_cooldown_secs: u64,
    pub stop_loss_pct: f64,
    pub take_profit_pct: f64,
    pub buy_usdc_frac: f64,
    pub buy_max_sol: f64,
    pub sell_frac: f64,
    /// Cap momentum sells (non-stop) so paper clips stay near target notional.
    pub sell_max_sol: f64,
    /// Soft USD notional target for buy + momentum-sell clips (0 disables).
    pub target_notional_usd: f64,
    /// On stop-loss, flatten this fraction of SOL (1.0 = full exit; prevents drip-fee churn).
    pub sell_frac_on_stop: f64,
    pub buy_rsi_max: f64,
    pub buy_vwap_delta_max: f64,
    pub sell_rsi_min: f64,
    pub sell_vwap_delta_min: f64,
    /// Reject when estimated one-way fee bps ≥ this share of stop distance (edge budget).
    pub max_fee_share_of_stop: f64,
}

impl Default for StrategyRiskConfig {
    fn default() -> Self {
        Self {
            // Prior live bleed used 300s cooldown + 2.5% stop drip-sells + 10%/5 SOL buys.
            // Triton paper posture (2026-12-08): ~$3 notional clips + tighter fee-edge gate.
            auto_trade_cooldown_secs: 900,
            stop_loss_pct: 5.0,
            take_profit_pct: 6.0,
            buy_usdc_frac: 0.03,
            buy_max_sol: 0.05,
            sell_frac: 0.15,
            sell_max_sol: 0.05,
            target_notional_usd: 3.0,
            sell_frac_on_stop: 1.0,
            buy_rsi_max: 32.0,
            buy_vwap_delta_max: -2.0,
            sell_rsi_min: 70.0,
            sell_vwap_delta_min: 2.0,
            // 0.08 → edge budget 40bps at 5% stop: asymptotic 25bps model fee clears,
            // but fixed-fee inflation on sub-$3 clips is rejected (fee consumes edge).
            max_fee_share_of_stop: 0.08,
        }
    }
}

impl StrategyRiskConfig {
    fn from_env() -> Self {
        let d = Self::default();
        Self {
            auto_trade_cooldown_secs: parse_env_u64(
                &[
                    "CYAN_AUTO_TRADE_COOLDOWN_SECS",
                    "KUROSHIO_TRADER_COOLDOWN_SECS",
                ],
                d.auto_trade_cooldown_secs,
            )
            .clamp(60, 7_200),
            stop_loss_pct: parse_env_f64(
                &["CYAN_STOP_LOSS_PCT", "KUROSHIO_TRADER_STOP_LOSS_PCT"],
                d.stop_loss_pct,
            )
            .clamp(1.0, 25.0),
            take_profit_pct: parse_env_f64(
                &["CYAN_TAKE_PROFIT_PCT", "KUROSHIO_TRADER_TAKE_PROFIT_PCT"],
                d.take_profit_pct,
            )
            .clamp(1.0, 40.0),
            buy_usdc_frac: parse_env_f64(
                &["CYAN_BUY_USDC_FRAC", "KUROSHIO_TRADER_BUY_USDC_FRAC"],
                d.buy_usdc_frac,
            )
            .clamp(0.0001, 0.25),
            buy_max_sol: parse_env_f64(
                &["CYAN_BUY_MAX_SOL", "KUROSHIO_TRADER_BUY_MAX_SOL"],
                d.buy_max_sol,
            )
            .clamp(0.01, 25.0),
            sell_frac: parse_env_f64(
                &["CYAN_SELL_FRAC", "KUROSHIO_TRADER_SELL_FRAC"],
                d.sell_frac,
            )
            .clamp(0.05, 1.0),
            sell_max_sol: parse_env_f64(
                &["CYAN_SELL_MAX_SOL", "KUROSHIO_TRADER_SELL_MAX_SOL"],
                d.sell_max_sol,
            )
            .clamp(0.01, 25.0),
            target_notional_usd: parse_env_f64(
                &[
                    "CYAN_TARGET_NOTIONAL_USD",
                    "KUROSHIO_TRADER_TARGET_NOTIONAL_USD",
                ],
                d.target_notional_usd,
            )
            .clamp(0.0, 10_000.0),
            sell_frac_on_stop: parse_env_f64(
                &[
                    "CYAN_SELL_FRAC_ON_STOP",
                    "KUROSHIO_TRADER_SELL_FRAC_ON_STOP",
                ],
                d.sell_frac_on_stop,
            )
            .clamp(0.25, 1.0),
            buy_rsi_max: parse_env_f64(&["CYAN_BUY_RSI_MAX"], d.buy_rsi_max).clamp(10.0, 45.0),
            buy_vwap_delta_max: parse_env_f64(&["CYAN_BUY_VWAP_DELTA_MAX"], d.buy_vwap_delta_max)
                .clamp(-10.0, -0.2),
            sell_rsi_min: parse_env_f64(&["CYAN_SELL_RSI_MIN"], d.sell_rsi_min).clamp(55.0, 90.0),
            sell_vwap_delta_min: parse_env_f64(
                &["CYAN_SELL_VWAP_DELTA_MIN"],
                d.sell_vwap_delta_min,
            )
            .clamp(0.2, 10.0),
            max_fee_share_of_stop: parse_env_f64(
                &[
                    "CYAN_MAX_FEE_SHARE_OF_STOP",
                    "KUROSHIO_TRADER_MAX_FEE_SHARE_OF_STOP",
                ],
                d.max_fee_share_of_stop,
            )
            .clamp(0.02, 1.0),
        }
    }

    fn notional_cap_sol(&self, price_usd: f64) -> Option<f64> {
        if self.target_notional_usd > 0.0 && price_usd > 0.0 {
            Some(self.target_notional_usd / price_usd)
        } else {
            None
        }
    }
}

const VALID_MANAGERS: &[&str] = &[
    "ursula",
    "herdr_arb",
    "aegis",
    "kraken",
    "triton",
    "sebastian",
    "scuttle",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeodeticAnchor {
    pub room_id: String,
    pub location_disclosure: String,
    pub ecef_f64: [f64; 3],
}

impl Default for GeodeticAnchor {
    fn default() -> Self {
        Self {
            room_id: "room_team7_office".to_string(),
            location_disclosure: "ObfuscatedSector".to_string(),
            ecef_f64: [1_335_000.0, -4_650_000.0, 4_130_000.0],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketQuote {
    pub pair: String,
    pub source: String,
    pub bid: f64,
    pub ask: f64,
    pub last: f64,
    pub vwap_24h: f64,
    pub high_24h: f64,
    pub low_24h: f64,
    pub open_24h: f64,
    pub volume_24h: f64,
    pub spread_bps: f64,
    pub timestamp_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriceTick {
    pub timestamp_unix: u64,
    pub price: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndicatorsSnapshot {
    pub pair: String,
    pub vwap_delta_pct: f64,
    pub rsi_14: f64,
    pub sma_short: f64,
    pub sma_long: f64,
    pub trend_direction: i32,
    pub spread_bps: f64,
    pub unrealized_pnl_pct: f64,
    pub conviction_score: f64,
    pub proposed_action: String,
    pub signal_reason: String,
    pub ticks_recorded: usize,
}

impl Default for IndicatorsSnapshot {
    fn default() -> Self {
        Self {
            pair: "SOL/USDC".to_string(),
            vwap_delta_pct: 0.0,
            rsi_14: 50.0,
            sma_short: 0.0,
            sma_long: 0.0,
            trend_direction: 0,
            spread_bps: 0.0,
            unrealized_pnl_pct: 0.0,
            conviction_score: 5.0,
            proposed_action: "Hold".to_string(),
            signal_reason: "Awaiting initial market quote".to_string(),
            ticks_recorded: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaperTradeRecord {
    pub trade_id: String,
    pub timestamp_unix: u64,
    pub actor: String,
    pub side: String,
    pub pair: String,
    pub size_sol: f64,
    pub price_usd: f64,
    pub fee_usd: f64,
    pub realized_pnl_usd: f64,
    pub verdict: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedPortfolioState {
    pub usdc_balance: f64,
    pub sol_balance: f64,
    pub avg_entry_price_usd: f64,
    pub initial_equity_usd: f64,
    pub realized_pnl_usd: f64,
    pub total_fees_usd: f64,
    pub trades: Vec<PaperTradeRecord>,
    pub assigned_manager: String,
    pub support_squad: Vec<String>,
    pub auto_paper_trade: bool,
    pub last_auto_trade_unix: u64,
}

impl PersistedPortfolioState {
    fn new(manager: String, auto_paper_trade: bool) -> Self {
        Self {
            usdc_balance: INITIAL_USDC,
            sol_balance: INITIAL_SOL,
            avg_entry_price_usd: 0.0,
            initial_equity_usd: 0.0,
            realized_pnl_usd: 0.0,
            total_fees_usd: 0.0,
            trades: Vec::new(),
            assigned_manager: manager,
            support_squad: vec![
                "herdr_arb".to_string(),
                "aegis".to_string(),
                "kraken".to_string(),
            ],
            auto_paper_trade,
            last_auto_trade_unix: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioSummary {
    pub usdc_balance: f64,
    pub sol_balance: f64,
    pub avg_entry_price_usd: f64,
    pub initial_equity_usd: f64,
    pub equity_usd: f64,
    pub unrealized_pnl_usd: f64,
    pub realized_pnl_usd: f64,
    pub total_pnl_usd: f64,
    pub total_pnl_pct: f64,
    pub total_fees_usd: f64,
    pub trade_count: usize,
    pub win_count: usize,
}

pub struct EngineState {
    pub service_name: String,
    pub display_name: String,
    pub dry_run: bool,
    pub state_path: PathBuf,
    pub poll_secs: u64,
    pub risk: StrategyRiskConfig,
    pub geodetic_anchor: GeodeticAnchor,
    pub portfolio: PersistedPortfolioState,
    pub quotes: HashMap<String, MarketQuote>,
    pub history: HashMap<String, VecDeque<PriceTick>>,
    pub indicators: IndicatorsSnapshot,
    pub latest_audit: TradeDecisionAudit,
    pub market_feed_ok: bool,
    pub last_tick_unix: u64,
    pub last_feed_error: Option<String>,
}

impl EngineState {
    fn new(
        service_name: String,
        display_name: String,
        dry_run: bool,
        state_path: PathBuf,
        manager: String,
        auto_paper_trade: bool,
        poll_secs: u64,
    ) -> Self {
        let portfolio = load_persisted_state(&state_path)
            .unwrap_or_else(|| PersistedPortfolioState::new(manager, auto_paper_trade));
        let latest_audit = TradeDecisionAudit::review_with_market(
            "strat_cyan_momentum_alpha",
            "SOL/USDC",
            0.0,
            "Hold",
            5.0,
            0.0,
            0.0,
            "Engine initialized; awaiting first live market tick.",
        );
        Self {
            service_name,
            display_name,
            dry_run,
            state_path,
            poll_secs,
            risk: StrategyRiskConfig::from_env(),
            geodetic_anchor: GeodeticAnchor::default(),
            portfolio,
            quotes: HashMap::new(),
            history: HashMap::new(),
            indicators: IndicatorsSnapshot::default(),
            latest_audit,
            market_feed_ok: false,
            last_tick_unix: 0,
            last_feed_error: None,
        }
    }

    pub fn portfolio_summary(&self) -> PortfolioSummary {
        let mark_price = self
            .quotes
            .get("SOL/USDC")
            .map(|q| q.last)
            .unwrap_or(self.portfolio.avg_entry_price_usd);
        let equity_usd = self.portfolio.usdc_balance + self.portfolio.sol_balance * mark_price;
        let unrealized_pnl_usd = if self.portfolio.sol_balance > 0.0
            && self.portfolio.avg_entry_price_usd > 0.0
            && mark_price > 0.0
        {
            (mark_price - self.portfolio.avg_entry_price_usd) * self.portfolio.sol_balance
        } else {
            0.0
        };
        let total_pnl_usd = self.portfolio.realized_pnl_usd + unrealized_pnl_usd;
        let base_equity = if self.portfolio.initial_equity_usd > 0.0 {
            self.portfolio.initial_equity_usd
        } else {
            equity_usd.max(1.0)
        };
        let total_pnl_pct = (total_pnl_usd / base_equity) * 100.0;
        let win_count = self
            .portfolio
            .trades
            .iter()
            .filter(|t| t.side == "Sell" && t.realized_pnl_usd > 0.0)
            .count();

        PortfolioSummary {
            usdc_balance: round4(self.portfolio.usdc_balance),
            sol_balance: round4(self.portfolio.sol_balance),
            avg_entry_price_usd: round4(self.portfolio.avg_entry_price_usd),
            initial_equity_usd: round4(self.portfolio.initial_equity_usd),
            equity_usd: round4(equity_usd),
            unrealized_pnl_usd: round4(unrealized_pnl_usd),
            realized_pnl_usd: round4(self.portfolio.realized_pnl_usd),
            total_pnl_usd: round4(total_pnl_usd),
            total_pnl_pct: round4(total_pnl_pct),
            total_fees_usd: round4(self.portfolio.total_fees_usd),
            trade_count: self.portfolio.trades.len(),
            win_count,
        }
    }

    pub fn ingest_quotes(&mut self, quotes: Vec<MarketQuote>, now_unix: u64) -> Result<(), String> {
        if quotes.is_empty() {
            return Err("No quotes provided".to_string());
        }
        for q in quotes {
            let pair = q.pair.clone();
            let ring = self.history.entry(pair.clone()).or_default();
            if ring.len() >= MAX_TICKS_PER_PAIR {
                ring.pop_front();
            }
            ring.push_back(PriceTick {
                timestamp_unix: q.timestamp_unix,
                price: q.last,
            });
            self.quotes.insert(pair, q);
        }

        if let Some(sol_quote) = self.quotes.get("SOL/USDC").cloned() {
            let mut seeded_now = false;
            if self.portfolio.sol_balance > 0.0 && self.portfolio.avg_entry_price_usd <= 0.0 {
                self.portfolio.avg_entry_price_usd = sol_quote.last;
                seeded_now = true;
            }
            if self.portfolio.initial_equity_usd <= 0.0 {
                self.portfolio.initial_equity_usd =
                    self.portfolio.usdc_balance + self.portfolio.sol_balance * sol_quote.last;
                seeded_now = true;
            }
            if seeded_now {
                let _ = save_persisted_state(&self.state_path, &self.portfolio);
            }
            self.recompute_sol_signal(&sol_quote);
        }

        self.market_feed_ok = true;
        self.last_tick_unix = now_unix;
        self.last_feed_error = None;
        Ok(())
    }

    pub fn recompute_sol_signal(&mut self, quote: &MarketQuote) {
        let prices: Vec<f64> = self
            .history
            .get("SOL/USDC")
            .map(|ring| ring.iter().map(|t| t.price).collect())
            .unwrap_or_else(|| vec![quote.last]);

        let vwap_delta_pct = if quote.vwap_24h > 0.0 {
            ((quote.last - quote.vwap_24h) / quote.vwap_24h) * 100.0
        } else {
            0.0
        };
        let rsi_14 = compute_rsi_14(&prices);
        let sma_short = compute_sma(&prices, 5);
        let sma_long = compute_sma(&prices, 20);
        let trend_direction: i32 = if sma_long > 0.0 && sma_short > sma_long * 1.0005 {
            1
        } else if sma_long > 0.0 && sma_short < sma_long * 0.9995 {
            -1
        } else {
            0
        };

        let unrealized_pnl_pct = if self.portfolio.sol_balance > 0.0
            && self.portfolio.avg_entry_price_usd > 0.0
        {
            ((quote.last - self.portfolio.avg_entry_price_usd) / self.portfolio.avg_entry_price_usd)
                * 100.0
        } else {
            0.0
        };

        let risk = &self.risk;
        let spread_ok = quote.spread_bps <= MAX_SPREAD_BPS;
        let stop_hit = unrealized_pnl_pct <= -risk.stop_loss_pct;
        let take_profit_hit = unrealized_pnl_pct >= risk.take_profit_pct;
        let buy_trigger =
            (rsi_14 <= risk.buy_rsi_max || vwap_delta_pct <= risk.buy_vwap_delta_max) && spread_ok;
        let sell_trigger = self.portfolio.sol_balance >= MIN_ORDER_SOL
            && (rsi_14 >= risk.sell_rsi_min
                || vwap_delta_pct >= risk.sell_vwap_delta_min
                || take_profit_hit
                || stop_hit)
            && spread_ok;

        let (mut proposed_action, mut conviction_score, mut signal_reason) = if sell_trigger
            && (!buy_trigger || stop_hit || take_profit_hit)
        {
            let conv = (6.5
                + (rsi_14 - risk.sell_rsi_min).max(0.0) * 0.08
                + (vwap_delta_pct - risk.sell_vwap_delta_min).max(0.0) * 0.45
                + if take_profit_hit || stop_hit {
                    1.2
                } else {
                    0.0
                })
            .clamp(6.5, 9.0);
            let reason = format!(
                "Sell signal: RSI-14={:.2}, VWAP delta={:+.2}%, unrealized={:+.2}%, spread={:.2}bps",
                rsi_14, vwap_delta_pct, unrealized_pnl_pct, quote.spread_bps
            );
            ("Sell".to_string(), conv, reason)
        } else if buy_trigger {
            let conv = (6.5
                + (risk.buy_rsi_max - rsi_14).max(0.0) * 0.06
                + (risk.buy_vwap_delta_max - vwap_delta_pct).max(0.0) * 0.5)
                .clamp(6.5, 8.8);
            let reason = format!(
                "Buy signal: RSI-14={:.2}, VWAP delta={:+.2}%, spread={:.2}bps",
                rsi_14, vwap_delta_pct, quote.spread_bps
            );
            ("Buy".to_string(), conv, reason)
        } else {
            let conv = (5.0
                + (trend_direction.abs() as f64) * 0.35
                + ((50.0 - rsi_14).abs() / 50.0) * 0.5)
                .clamp(5.0, 5.9);
            let reason = if !spread_ok {
                format!(
                    "Hold: spread {:.2}bps exceeds {:.1}bps ceiling",
                    quote.spread_bps, MAX_SPREAD_BPS
                )
            } else {
                format!(
                    "Hold: equilibrium consolidation (RSI-14={:.2}, VWAP delta={:+.2}%, spread={:.2}bps)",
                    rsi_14, vwap_delta_pct, quote.spread_bps
                )
            };
            ("Hold".to_string(), conv, reason)
        };

        let notional_cap = risk.notional_cap_sol(quote.last);
        let recommended_size = match proposed_action.as_str() {
            "Buy" => {
                let mut size =
                    ((self.portfolio.usdc_balance * risk.buy_usdc_frac) / quote.last.max(1e-9))
                        .min(risk.buy_max_sol)
                        .max(0.0);
                if let Some(cap) = notional_cap {
                    size = size.min(cap);
                }
                size
            }
            "Sell" => {
                if stop_hit {
                    (self.portfolio.sol_balance * risk.sell_frac_on_stop)
                        .min(self.portfolio.sol_balance)
                        .max(0.0)
                } else {
                    let mut size = (self.portfolio.sol_balance * risk.sell_frac)
                        .min(self.portfolio.sol_balance)
                        .min(risk.sell_max_sol)
                        .max(0.0);
                    if let Some(cap) = notional_cap {
                        size = size.min(cap);
                    }
                    size
                }
            }
            _ => 0.0,
        };
        let estimated_fee_sol = if recommended_size > 0.0 {
            simulate_swap_fee_sol(recommended_size)
        } else {
            0.0
        };

        // Fee/edge gate: reject when estimated fee ≥ expected edge budget
        // (edge budget = stop distance × max_fee_share_of_stop). Uses >= so fee==edge is blocked.
        if proposed_action != "Hold" && recommended_size > 0.0 && risk.stop_loss_pct > 0.0 {
            let fee_bps = (estimated_fee_sol / recommended_size.max(1e-9)) * 10_000.0;
            let stop_bps = risk.stop_loss_pct * 100.0;
            let edge_bps = stop_bps * risk.max_fee_share_of_stop;
            if fee_bps >= edge_bps {
                proposed_action = "Hold".to_string();
                conviction_score = conviction_score.min(5.9);
                signal_reason = format!(
                    "Hold: fee {:.1}bps >= edge {:.1}bps ({:.0}% of stop {:.1}bps; fee consumes trade)",
                    fee_bps,
                    edge_bps,
                    risk.max_fee_share_of_stop * 100.0,
                    stop_bps
                );
            }
        }

        let mut audit = TradeDecisionAudit::review_with_market(
            "strat_cyan_momentum_alpha",
            "SOL/USDC",
            round4(quote.last),
            &proposed_action,
            round4(conviction_score),
            round4(recommended_size),
            round6(estimated_fee_sol),
            &signal_reason,
        );
        audit.stop_loss_pct = risk.stop_loss_pct;
        audit.take_profit_pct = risk.take_profit_pct;
        self.latest_audit = audit;

        self.indicators = IndicatorsSnapshot {
            pair: "SOL/USDC".to_string(),
            vwap_delta_pct: round4(vwap_delta_pct),
            rsi_14: round4(rsi_14),
            sma_short: round4(sma_short),
            sma_long: round4(sma_long),
            trend_direction,
            spread_bps: round4(quote.spread_bps),
            unrealized_pnl_pct: round4(unrealized_pnl_pct),
            conviction_score: round4(conviction_score),
            proposed_action,
            signal_reason,
            ticks_recorded: prices.len(),
        };
    }

    pub fn evaluate_and_maybe_execute(
        &mut self,
        allow_execute: bool,
        now_unix: u64,
    ) -> PaperEvaluationResult {
        let Some(quote) = self.quotes.get("SOL/USDC").cloned() else {
            return PaperEvaluationResult {
                executed: false,
                audit: self.latest_audit.clone(),
                trade: None,
                note: "Market feed unavailable; no paper evaluation performed.".to_string(),
            };
        };

        self.recompute_sol_signal(&quote);
        let audit = self.latest_audit.clone();

        if !allow_execute {
            return PaperEvaluationResult {
                executed: false,
                audit,
                trade: None,
                note: "Signal evaluated (auto_paper_trade disabled).".to_string(),
            };
        }

        if audit.agent_review_verdict != AgentVerdict::ApprovedForExecution {
            return PaperEvaluationResult {
                executed: false,
                audit,
                trade: None,
                note: "No execution: audit verdict is not ApprovedForExecution.".to_string(),
            };
        }

        let cooldown = self.risk.auto_trade_cooldown_secs;
        if self.portfolio.last_auto_trade_unix > 0
            && now_unix.saturating_sub(self.portfolio.last_auto_trade_unix) < cooldown
        {
            return PaperEvaluationResult {
                executed: false,
                audit,
                trade: None,
                note: format!(
                    "Signal approved, waiting for {}s auto-trade cooldown.",
                    cooldown
                ),
            };
        }

        let actor = self.portfolio.assigned_manager.clone();
        let req = PaperOrderInput {
            side: audit.proposed_action.clone(),
            size_sol: audit.recommended_size_sol,
            private_settlement: false,
            reason: Some(self.indicators.signal_reason.clone()),
            actor: Some(actor),
            conviction: Some(audit.conviction_score),
        };
        let res = self.execute_paper_order(&req, now_unix);
        if res.executed {
            self.portfolio.last_auto_trade_unix = now_unix;
            let _ = save_persisted_state(&self.state_path, &self.portfolio);
        }
        res
    }

    pub fn execute_paper_order(
        &mut self,
        req: &PaperOrderInput,
        now_unix: u64,
    ) -> PaperEvaluationResult {
        if req.private_settlement {
            return PaperEvaluationResult {
                executed: false,
                audit: self.latest_audit.clone(),
                trade: None,
                note:
                    "Private settlement unavailable: Tide Ledger privacy withdrawals are disabled."
                        .to_string(),
            };
        }
        let side_norm = match req.side.trim().to_ascii_lowercase().as_str() {
            "buy" => "Buy",
            "sell" => "Sell",
            "hold" => "Hold",
            other => {
                return PaperEvaluationResult {
                    executed: false,
                    audit: self.latest_audit.clone(),
                    trade: None,
                    note: format!("Invalid order side '{}'; expected Buy or Sell.", other),
                };
            }
        };

        let Some(quote) = self.quotes.get("SOL/USDC").cloned() else {
            return PaperEvaluationResult {
                executed: false,
                audit: self.latest_audit.clone(),
                trade: None,
                note: "No live SOL/USDC quote available yet.".to_string(),
            };
        };

        let price_usd = quote.last;
        if !price_usd.is_finite() || price_usd <= 0.0 {
            return PaperEvaluationResult {
                executed: false,
                audit: self.latest_audit.clone(),
                trade: None,
                note: "Invalid live SOL/USDC price.".to_string(),
            };
        }

        if side_norm == "Hold" {
            let audit = TradeDecisionAudit::review_with_market(
                "strat_cyan_momentum_alpha",
                "SOL/USDC",
                round4(price_usd),
                "Hold",
                req.conviction.unwrap_or(self.indicators.conviction_score),
                0.0,
                0.0,
                req.reason.as_deref().unwrap_or("Manual Hold check"),
            );
            self.latest_audit = audit.clone();
            return PaperEvaluationResult {
                executed: false,
                audit,
                trade: None,
                note: "Hold position recorded.".to_string(),
            };
        }

        if !req.size_sol.is_finite() || req.size_sol <= 0.0 {
            return PaperEvaluationResult {
                executed: false,
                audit: self.latest_audit.clone(),
                trade: None,
                note: "Order size_sol must be positive.".to_string(),
            };
        }

        let stop_hit = self.portfolio.avg_entry_price_usd > 0.0
            && self.portfolio.sol_balance > 0.0
            && ((price_usd - self.portfolio.avg_entry_price_usd)
                / self.portfolio.avg_entry_price_usd)
                * 100.0
                <= -self.risk.stop_loss_pct;
        let notional_cap = self.risk.notional_cap_sol(price_usd);
        let max_allowed_sol = if side_norm == "Buy" {
            let mut max_sol = ((self.portfolio.usdc_balance * self.risk.buy_usdc_frac) / price_usd)
                .min(self.risk.buy_max_sol);
            if let Some(cap) = notional_cap {
                max_sol = max_sol.min(cap);
            }
            max_sol
        } else if stop_hit {
            self.portfolio.sol_balance * self.risk.sell_frac_on_stop
        } else {
            let mut max_sol = (self.portfolio.sol_balance * self.risk.sell_frac)
                .min(self.risk.sell_max_sol);
            if let Some(cap) = notional_cap {
                max_sol = max_sol.min(cap);
            }
            max_sol
        };
        let effective_size = req.size_sol.min(max_allowed_sol);
        let fee_sol = simulate_swap_fee_sol(req.size_sol.min(effective_size.max(req.size_sol)));
        let audit_size = if effective_size > 0.0 {
            effective_size
        } else {
            req.size_sol
        };
        let audit_fee = simulate_swap_fee_sol(audit_size);
        let conviction = req
            .conviction
            .unwrap_or(self.indicators.conviction_score)
            .clamp(0.0, 10.0);
        let reason = req.reason.clone().unwrap_or_else(|| {
            format!(
                "Paper {} via {}",
                side_norm, self.portfolio.assigned_manager
            )
        });

        let mut audit = TradeDecisionAudit::review_with_market(
            "strat_cyan_momentum_alpha",
            "SOL/USDC",
            round4(price_usd),
            side_norm,
            conviction,
            round4(audit_size),
            round6(audit_fee),
            &reason,
        );
        audit.stop_loss_pct = self.risk.stop_loss_pct;
        audit.take_profit_pct = self.risk.take_profit_pct;
        self.latest_audit = audit.clone();

        if audit.agent_review_verdict != AgentVerdict::ApprovedForExecution {
            return PaperEvaluationResult {
                executed: false,
                audit,
                trade: None,
                note: "Order vetoed by TradeDecisionAudit guardrails.".to_string(),
            };
        }

        if effective_size < MIN_ORDER_SOL {
            let cap_note = format!(
                "Order size {:.4} SOL after position cap ({:.4} SOL max) is below minimum {:.2} SOL.",
                effective_size, max_allowed_sol, MIN_ORDER_SOL
            );
            return PaperEvaluationResult {
                executed: false,
                audit,
                trade: None,
                note: cap_note,
            };
        }

        let _ = fee_sol;
        let fee_usd = audit_fee * price_usd;
        let notional_usd = effective_size * price_usd;
        let actor = req
            .actor
            .clone()
            .unwrap_or_else(|| self.portfolio.assigned_manager.clone());

        let realized_pnl_delta = if side_norm == "Buy" {
            let total_cost = notional_usd + fee_usd;
            if self.portfolio.usdc_balance < total_cost {
                return PaperEvaluationResult {
                    executed: false,
                    audit,
                    trade: None,
                    note: "Insufficient paper USDC balance for buy notional + fee.".to_string(),
                };
            }
            let prev_cost = self.portfolio.sol_balance * self.portfolio.avg_entry_price_usd;
            let new_sol = self.portfolio.sol_balance + effective_size;
            self.portfolio.avg_entry_price_usd =
                (prev_cost + notional_usd + fee_usd) / new_sol.max(1e-9);
            self.portfolio.usdc_balance -= total_cost;
            self.portfolio.sol_balance = new_sol;
            self.portfolio.total_fees_usd += fee_usd;
            0.0
        } else {
            if self.portfolio.sol_balance < effective_size {
                return PaperEvaluationResult {
                    executed: false,
                    audit,
                    trade: None,
                    note: "Insufficient paper SOL balance for sell size.".to_string(),
                };
            }
            let pnl = (price_usd - self.portfolio.avg_entry_price_usd) * effective_size - fee_usd;
            self.portfolio.sol_balance -= effective_size;
            self.portfolio.usdc_balance += (notional_usd - fee_usd).max(0.0);
            self.portfolio.realized_pnl_usd += pnl;
            self.portfolio.total_fees_usd += fee_usd;
            if self.portfolio.sol_balance <= 1e-9 {
                self.portfolio.sol_balance = 0.0;
                self.portfolio.avg_entry_price_usd = 0.0;
            }
            pnl
        };

        let record = PaperTradeRecord {
            trade_id: format!("paper_{}", Uuid::new_v4().simple()),
            timestamp_unix: now_unix,
            actor,
            side: side_norm.to_string(),
            pair: "SOL/USDC".to_string(),
            size_sol: round4(effective_size),
            price_usd: round4(price_usd),
            fee_usd: round4(fee_usd),
            realized_pnl_usd: round4(realized_pnl_delta),
            verdict: format!("{:?}", audit.agent_review_verdict),
            reason,
        };

        self.portfolio.trades.push(record.clone());
        if self.portfolio.trades.len() > MAX_TRADES_HISTORY {
            let drain = self.portfolio.trades.len() - MAX_TRADES_HISTORY;
            self.portfolio.trades.drain(0..drain);
        }

        if let Err(err) = save_persisted_state(&self.state_path, &self.portfolio) {
            warn!("Failed to persist paper state: {}", err);
        }

        PaperEvaluationResult {
            executed: true,
            audit,
            trade: Some(record),
            note: format!("Paper {} executed in dry-run mode.", side_norm),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PaperOrderInput {
    pub side: String,
    pub size_sol: f64,
    #[serde(default)]
    pub private_settlement: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub conviction: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PaperEvaluationResult {
    pub executed: bool,
    pub audit: TradeDecisionAudit,
    pub trade: Option<PaperTradeRecord>,
    pub note: String,
}

#[derive(Debug, Default, Deserialize)]
struct EvaluateRequest {
    #[serde(default)]
    execute: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct AssignManagerRequest {
    agent_id: String,
    #[serde(default)]
    auto_paper_trade: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct ResetRequest {
    #[serde(default)]
    preserve_manager: Option<bool>,
}

type SharedEngine = Arc<RwLock<EngineState>>;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

fn simulate_swap_fee_sol(size_sol: f64) -> f64 {
    size_sol * 0.0025 + 0.00005
}

fn compute_sma(prices: &[f64], window: usize) -> f64 {
    if prices.is_empty() || window == 0 {
        return 0.0;
    }
    let slice = if prices.len() > window {
        &prices[prices.len() - window..]
    } else {
        prices
    };
    slice.iter().sum::<f64>() / slice.len() as f64
}

pub fn compute_rsi_14(prices: &[f64]) -> f64 {
    if prices.len() < 2 {
        return 50.0;
    }
    let start = prices.len().saturating_sub(15);
    let window = &prices[start..];
    let mut gains = 0.0;
    let mut losses = 0.0;
    let mut count = 0usize;
    for pair in window.windows(2) {
        let delta = pair[1] - pair[0];
        if delta > 0.0 {
            gains += delta;
        } else if delta < 0.0 {
            losses += -delta;
        }
        count += 1;
    }
    if count == 0 {
        return 50.0;
    }
    let avg_gain = gains / count as f64;
    let avg_loss = losses / count as f64;
    if avg_loss == 0.0 && avg_gain == 0.0 {
        50.0
    } else if avg_loss == 0.0 {
        100.0
    } else if avg_gain == 0.0 {
        0.0
    } else {
        let rs = avg_gain / avg_loss;
        100.0 - (100.0 / (1.0 + rs))
    }
}

fn load_persisted_state(path: &Path) -> Option<PersistedPortfolioState> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<PersistedPortfolioState>(&raw).ok()
}

fn save_persisted_state(path: &Path, state: &PersistedPortfolioState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn parse_f64_field(val: Option<&Value>) -> Option<f64> {
    val.and_then(|v| {
        v.as_str()
            .and_then(|s| s.parse::<f64>().ok())
            .or_else(|| v.as_f64())
    })
    .filter(|n| n.is_finite())
}

pub fn parse_kraken_ticker_json(raw: &str, now_unix: u64) -> Result<Vec<MarketQuote>, String> {
    let parsed: Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid Kraken JSON: {e}"))?;
    if let Some(errors) = parsed["error"].as_array() {
        if !errors.is_empty() {
            return Err(format!("Kraken API error: {:?}", errors));
        }
    }
    let Some(result) = parsed["result"].as_object() else {
        return Err("Missing Kraken result object".to_string());
    };

    let mappings: &[(&str, &[&str])] = &[
        ("SOL/USDC", &["SOLUSD"]),
        ("BTC/USDC", &["XXBTZUSD", "XBTUSD", "BTCUSD"]),
        ("ETH/USDC", &["XETHZUSD", "ETHUSD"]),
    ];

    let mut quotes = Vec::new();
    for (display_pair, keys) in mappings {
        let entry = keys.iter().find_map(|k| result.get(*k));
        let Some(entry) = entry else {
            continue;
        };
        let Some(last) = parse_f64_field(entry["c"].get(0)) else {
            continue;
        };
        let ask = parse_f64_field(entry["a"].get(0)).unwrap_or(last);
        let bid = parse_f64_field(entry["b"].get(0)).unwrap_or(last);
        let vwap_24h = parse_f64_field(entry["p"].get(1))
            .or_else(|| parse_f64_field(entry["p"].get(0)))
            .unwrap_or(last);
        let high_24h = parse_f64_field(entry["h"].get(1))
            .or_else(|| parse_f64_field(entry["h"].get(0)))
            .unwrap_or(last);
        let low_24h = parse_f64_field(entry["l"].get(1))
            .or_else(|| parse_f64_field(entry["l"].get(0)))
            .unwrap_or(last);
        let open_24h = parse_f64_field(entry.get("o")).unwrap_or(last);
        let volume_24h = parse_f64_field(entry["v"].get(1))
            .or_else(|| parse_f64_field(entry["v"].get(0)))
            .unwrap_or(0.0);
        let mid = ((ask + bid) * 0.5).max(1e-9);
        let spread_bps = if ask >= bid && mid > 0.0 {
            ((ask - bid) / mid) * 10_000.0
        } else {
            0.0
        };

        quotes.push(MarketQuote {
            pair: (*display_pair).to_string(),
            source: "kraken_public".to_string(),
            bid: round4(bid),
            ask: round4(ask),
            last: round4(last),
            vwap_24h: round4(vwap_24h),
            high_24h: round4(high_24h),
            low_24h: round4(low_24h),
            open_24h: round4(open_24h),
            volume_24h: round4(volume_24h),
            spread_bps: round4(spread_bps),
            timestamp_unix: now_unix,
        });
    }

    if !quotes.iter().any(|q| q.pair == "SOL/USDC") {
        return Err("Kraken response missing SOLUSD quote".to_string());
    }
    Ok(quotes)
}

pub fn parse_coinbase_spot_json(raw: &str, now_unix: u64) -> Result<MarketQuote, String> {
    let parsed: Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid Coinbase JSON: {e}"))?;
    let last = parse_f64_field(parsed["data"].get("amount"))
        .ok_or_else(|| "Coinbase response missing data.amount".to_string())?;
    Ok(MarketQuote {
        pair: "SOL/USDC".to_string(),
        source: "coinbase_spot".to_string(),
        bid: round4(last),
        ask: round4(last),
        last: round4(last),
        vwap_24h: round4(last),
        high_24h: round4(last),
        low_24h: round4(last),
        open_24h: round4(last),
        volume_24h: 0.0,
        spread_bps: 0.0,
        timestamp_unix: now_unix,
    })
}

async fn curl_get(url: &str) -> Result<String, String> {
    let output = Command::new("curl")
        .args(["-sS", "--fail", "--max-time", "6", url])
        .output()
        .await
        .map_err(|e| format!("Failed spawning curl: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "curl failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("Non-UTF8 response: {e}"))
}

async fn fetch_live_quotes(now_unix: u64) -> Result<Vec<MarketQuote>, String> {
    match curl_get("https://api.kraken.com/0/public/Ticker?pair=SOLUSD,BTCUSD,ETHUSD").await {
        Ok(raw) => match parse_kraken_ticker_json(&raw, now_unix) {
            Ok(quotes) => return Ok(quotes),
            Err(kraken_err) => {
                warn!("Kraken parse fallback triggered: {}", kraken_err);
            }
        },
        Err(kraken_err) => {
            warn!("Kraken fetch fallback triggered: {}", kraken_err);
        }
    }

    let cb_raw = curl_get("https://api.coinbase.com/v2/prices/SOL-USD/spot").await?;
    let sol_quote = parse_coinbase_spot_json(&cb_raw, now_unix)?;
    Ok(vec![sol_quote])
}

async fn refresh_market_and_evaluate(
    engine: &SharedEngine,
    force_fetch: bool,
    allow_execute: bool,
) -> Value {
    let now_unix = now_unix_secs();
    let should_fetch = {
        let guard = engine.read().await;
        force_fetch || now_unix.saturating_sub(guard.last_tick_unix) > 15 || !guard.market_feed_ok
    };

    if should_fetch {
        match fetch_live_quotes(now_unix).await {
            Ok(quotes) => {
                let mut guard = engine.write().await;
                if let Err(err) = guard.ingest_quotes(quotes, now_unix) {
                    guard.market_feed_ok = false;
                    guard.last_feed_error = Some(err);
                }
            }
            Err(err) => {
                let mut guard = engine.write().await;
                guard.market_feed_ok = false;
                guard.last_feed_error = Some(err);
            }
        }
    }

    let mut guard = engine.write().await;
    let should_exec = allow_execute && guard.portfolio.auto_paper_trade;
    let eval = guard.evaluate_and_maybe_execute(should_exec, now_unix);
    let dry_run = guard.dry_run;
    let exec_mode = if dry_run { "paper" } else { "live" };
    json!({
        "status": "ok",
        "service": guard.service_name,
        "name": guard.display_name,
        "dry_run": dry_run,
        "execution_mode": exec_mode,
        "real_value_locked": dry_run,
        "assigned_manager": guard.portfolio.assigned_manager,
        "market_feed_ok": guard.market_feed_ok,
        "evaluation": eval,
        "indicators": guard.indicators,
        "portfolio": guard.portfolio_summary(),
    })
}

async fn get_health(State(engine): State<SharedEngine>) -> Json<Value> {
    let guard = engine.read().await;
    let dry_run = guard.dry_run;
    let exec_mode = if dry_run { "paper" } else { "live" };
    Json(json!({
        "status": "ok",
        "service": guard.service_name,
        "name": guard.display_name,
        "version": "0.2.0",
        "dry_run": dry_run,
        "execution_mode": exec_mode,
        "real_value_locked": dry_run,
        "privacy_pool_ready": privacy_pool_ready(),
        "wallet_pubkey": Value::Null,
        "assigned_manager": guard.portfolio.assigned_manager,
        "auto_paper_trade": guard.portfolio.auto_paper_trade,
        "market_feed_ok": guard.market_feed_ok,
        "ticks_recorded": guard.indicators.ticks_recorded,
        "last_tick_unix": guard.last_tick_unix,
        "last_feed_error": guard.last_feed_error,
    }))
}

async fn get_status(State(engine): State<SharedEngine>) -> Json<Value> {
    let guard = engine.read().await;
    let dry_run = guard.dry_run;
    let exec_mode = if dry_run { "paper" } else { "live" };
    let recent_trades: Vec<PaperTradeRecord> = guard
        .portfolio
        .trades
        .iter()
        .rev()
        .take(10)
        .cloned()
        .collect();

    Json(json!({
        "status": "ok",
        "service": guard.service_name,
        "name": guard.display_name,
        "version": "0.2.0",
        "dry_run": dry_run,
        "execution_mode": exec_mode,
        "real_value_locked": dry_run,
        "privacy_pool": privacy_pool_status(),
        "wallet_pubkey": Value::Null,
        "assigned_manager": guard.portfolio.assigned_manager,
        "support_squad": guard.portfolio.support_squad,
        "auto_paper_trade": guard.portfolio.auto_paper_trade,
        "market_feed_ok": guard.market_feed_ok,
        "last_tick_unix": guard.last_tick_unix,
        "last_feed_error": guard.last_feed_error,
        "quotes": guard.quotes,
        "indicators": guard.indicators,
        "portfolio": guard.portfolio_summary(),
        "latest_audit": guard.latest_audit,
        "recent_trades": recent_trades,
        "geodetic_anchor": guard.geodetic_anchor,
    }))
}

fn privacy_pool_ready() -> bool {
    PRIVACY_WITHDRAWALS_ENABLED
}

fn privacy_pool_status() -> Value {
    json!({
        "component": "tide_ledger::privacy_pool",
        "withdrawals_ready": privacy_pool_ready(),
        "private_settlement_enabled": false,
        "reason": "Proof verifier and settlement integration are incomplete"
    })
}

async fn get_privacy_status() -> Json<Value> {
    Json(privacy_pool_status())
}

async fn get_strategy(State(engine): State<SharedEngine>) -> Json<Value> {
    let guard = engine.read().await;
    let rating = match guard.indicators.proposed_action.as_str() {
        "Buy" if guard.indicators.conviction_score >= 7.5 => "Buy",
        "Buy" => "Overweight",
        "Sell" if guard.indicators.conviction_score >= 7.5 => "Sell",
        "Sell" => "Underweight",
        _ => "Hold",
    };
    let supertrend_direction = if guard.indicators.trend_direction >= 0 {
        1
    } else {
        -1
    };
    let bull_args = vec![
        format!(
            "Live SOL/USDC spread {:.2} bps within {:.1} bps ceiling",
            guard.indicators.spread_bps, MAX_SPREAD_BPS
        ),
        format!(
            "24h VWAP delta {:+.2}% | RSI-14 {:.2}",
            guard.indicators.vwap_delta_pct, guard.indicators.rsi_14
        ),
    ];
    let bear_args = vec![
        "Paper-trading dry-run guardrails active; real capital locked".to_string(),
        format!(
            "Audit guardrail requires >= 6.0/10 conviction and <= 1.5% fee ratio (verdict: {:?})",
            guard.latest_audit.agent_review_verdict
        ),
    ];

    Json(json!({
        "strategy_id": "strat_cyan_momentum_alpha",
        "title": format!("{} ({}) Live VWAP & RSI Engine", guard.display_name, guard.service_name),
        "description": format!(
            "Pure-Rust {} (dry_run={}) trading strategy managed by {}.",
            guard.display_name,
            guard.dry_run,
            guard.portfolio.assigned_manager
        ),
        "pair_symbol": "SOL/USDC",
        "dry_run": guard.dry_run,
        "risk": guard.risk,
        "confidence_score": round4(guard.indicators.conviction_score * 10.0),
        "expected_win_rate": 0.584,
        "portfolio_rating": rating,
        "trader_action": guard.indicators.proposed_action,
        "debate": {
            "bull_arguments": bull_args,
            "bear_arguments": bear_args,
            "debate_consensus": guard.indicators.signal_reason,
            "technical_rsi": guard.indicators.rsi_14,
            "supertrend_direction": supertrend_direction,
            "sentiment_score": round4((guard.indicators.conviction_score / 10.0).clamp(0.0, 1.0)),
            "volatility_score": round4((guard.indicators.spread_bps / 100.0).clamp(0.0, 1.0)),
            "recommended_max_allocation_sol": 5.0
        },
        "mercury_decision": format!(
            "{} ({}) choice={}, conviction={:.2}/10, verdict={:?}",
            guard.display_name,
            guard.portfolio.assigned_manager,
            guard.indicators.proposed_action,
            guard.indicators.conviction_score,
            guard.latest_audit.agent_review_verdict
        ),
        "is_activated": true,
        "generated_at_ms": guard.last_tick_unix.saturating_mul(1000),
    }))
}

async fn get_trades(State(engine): State<SharedEngine>) -> Json<Value> {
    let guard = engine.read().await;
    let dry_run = guard.dry_run;
    let exec_mode = if dry_run { "paper" } else { "live" };
    Json(json!({
        "service": guard.service_name,
        "name": guard.display_name,
        "dry_run": dry_run,
        "execution_mode": exec_mode,
        "assigned_manager": guard.portfolio.assigned_manager,
        "portfolio": guard.portfolio_summary(),
        "latest_audit": guard.latest_audit,
        "trades": guard.portfolio.trades,
    }))
}

async fn post_paper_evaluate(
    State(engine): State<SharedEngine>,
    body: Option<Json<EvaluateRequest>>,
) -> Json<Value> {
    let now_unix = now_unix_secs();
    let should_fetch = {
        let guard = engine.read().await;
        now_unix.saturating_sub(guard.last_tick_unix) > 15 || !guard.market_feed_ok
    };
    if should_fetch {
        if let Ok(quotes) = fetch_live_quotes(now_unix).await {
            let mut guard = engine.write().await;
            let _ = guard.ingest_quotes(quotes, now_unix);
        }
    }

    let mut guard = engine.write().await;
    let force_exec = body
        .and_then(|Json(b)| b.execute)
        .unwrap_or(guard.portfolio.auto_paper_trade);
    let eval = guard.evaluate_and_maybe_execute(force_exec, now_unix);
    let dry_run = guard.dry_run;
    let exec_mode = if dry_run { "paper" } else { "live" };
    Json(json!({
        "status": "ok",
        "service": guard.service_name,
        "name": guard.display_name,
        "dry_run": dry_run,
        "execution_mode": exec_mode,
        "real_value_locked": dry_run,
        "assigned_manager": guard.portfolio.assigned_manager,
        "market_feed_ok": guard.market_feed_ok,
        "evaluation": eval,
        "indicators": guard.indicators,
        "portfolio": guard.portfolio_summary(),
    }))
}

async fn post_paper_order(
    State(engine): State<SharedEngine>,
    Json(req): Json<PaperOrderInput>,
) -> (StatusCode, Json<Value>) {
    let now_unix = now_unix_secs();
    let needs_quote = {
        let guard = engine.read().await;
        !guard.quotes.contains_key("SOL/USDC")
    };
    if needs_quote {
        if let Ok(quotes) = fetch_live_quotes(now_unix).await {
            let mut guard = engine.write().await;
            let _ = guard.ingest_quotes(quotes, now_unix);
        }
    }

    let mut guard = engine.write().await;
    let res = guard.execute_paper_order(&req, now_unix);
    let dry_run = guard.dry_run;
    let exec_mode = if dry_run { "paper" } else { "live" };
    let status = if res.executed {
        StatusCode::OK
    } else if res.note.starts_with("Invalid order side") || res.note.starts_with("Order size_sol") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };

    (
        status,
        Json(json!({
            "status": if res.executed { "executed" } else { "not_executed" },
            "service": guard.service_name,
            "name": guard.display_name,
            "dry_run": dry_run,
            "execution_mode": exec_mode,
            "real_value_locked": dry_run,
            "result": res,
            "portfolio": guard.portfolio_summary(),
        })),
    )
}

async fn post_assign_manager(
    State(engine): State<SharedEngine>,
    Json(req): Json<AssignManagerRequest>,
) -> (StatusCode, Json<Value>) {
    let candidate = req.agent_id.trim().to_ascii_lowercase();
    if !VALID_MANAGERS.contains(&candidate.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("Unsupported manager agent '{}'", req.agent_id),
                "valid_managers": VALID_MANAGERS,
            })),
        );
    }

    let mut guard = engine.write().await;
    guard.portfolio.assigned_manager = candidate.clone();
    if let Some(auto) = req.auto_paper_trade {
        guard.portfolio.auto_paper_trade = auto;
    }
    let persist_err = save_persisted_state(&guard.state_path, &guard.portfolio).err();

    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "assigned_manager": guard.portfolio.assigned_manager,
            "auto_paper_trade": guard.portfolio.auto_paper_trade,
            "support_squad": guard.portfolio.support_squad,
            "persist_error": persist_err,
        })),
    )
}

async fn post_paper_reset(
    State(engine): State<SharedEngine>,
    body: Option<Json<ResetRequest>>,
) -> Json<Value> {
    let preserve_manager = body.and_then(|Json(b)| b.preserve_manager).unwrap_or(true);
    let mut guard = engine.write().await;
    let manager = if preserve_manager {
        guard.portfolio.assigned_manager.clone()
    } else {
        "ursula".to_string()
    };
    let auto_trade = guard.portfolio.auto_paper_trade;
    guard.portfolio = PersistedPortfolioState::new(manager, auto_trade);
    if let Some(sol_quote) = guard.quotes.get("SOL/USDC").cloned() {
        guard.portfolio.avg_entry_price_usd = sol_quote.last;
        guard.portfolio.initial_equity_usd =
            guard.portfolio.usdc_balance + guard.portfolio.sol_balance * sol_quote.last;
        guard.recompute_sol_signal(&sol_quote);
    }
    let _ = save_persisted_state(&guard.state_path, &guard.portfolio);

    let dry_run = guard.dry_run;
    let exec_mode = if dry_run { "paper" } else { "live" };
    Json(json!({
        "status": "reset",
        "service": guard.service_name,
        "name": guard.display_name,
        "dry_run": dry_run,
        "execution_mode": exec_mode,
        "real_value_locked": dry_run,
        "assigned_manager": guard.portfolio.assigned_manager,
        "portfolio": guard.portfolio_summary(),
    }))
}

fn parse_env_bool(key: &str, default_val: bool) -> bool {
    match std::env::var(key) {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no"
        ),
        Err(_) => default_val,
    }
}

fn parse_env_f64(keys: &[&str], default_val: f64) -> f64 {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            if let Ok(parsed) = val.trim().parse::<f64>() {
                if parsed.is_finite() {
                    return parsed;
                }
            }
        }
    }
    default_val
}

fn parse_env_u64(keys: &[&str], default_val: u64) -> u64 {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            if let Ok(parsed) = val.trim().parse::<u64>() {
                return parsed;
            }
        }
    }
    default_val
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind_addr = std::env::var("CHARTER_CYAN_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_string());
    let state_path = PathBuf::from(
        std::env::var("CHARTER_STATE_PATH")
            .or_else(|_| std::env::var("KUROSHIO_TRADER_STATE_PATH"))
            .unwrap_or_else(|_| DEFAULT_STATE_PATH.to_string()),
    );
    let manager_env = std::env::var("CHARTER_MANAGER_AGENT")
        .or_else(|_| std::env::var("KUROSHIO_TRADER_MANAGER_AGENT"))
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| VALID_MANAGERS.contains(&s.as_str()))
        .unwrap_or_else(|| "ursula".to_string());

    // Resolve dry_run: checks KUROSHIO_TRADER_DRY_RUN or CHARTER_DRY_RUN (defaults to true if unset)
    let dry_run = match std::env::var("KUROSHIO_TRADER_DRY_RUN")
        .or_else(|_| std::env::var("CHARTER_DRY_RUN"))
    {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    };

    // Service identification: defaults to kuroshio_trader / Kuroshio Trader, or falls back to env overrides
    let service_name = std::env::var("KUROSHIO_TRADER_SERVICE_NAME")
        .or_else(|_| std::env::var("CHARTER_SERVICE_NAME"))
        .unwrap_or_else(|_| "kuroshio_trader".to_string());
    let display_name = std::env::var("KUROSHIO_TRADER_DISPLAY_NAME")
        .or_else(|_| std::env::var("CHARTER_DISPLAY_NAME"))
        .unwrap_or_else(|_| "Kuroshio Trader".to_string());

    let auto_paper = parse_env_bool("CHARTER_AUTO_PAPER", true);
    let poll_secs = std::env::var("CHARTER_POLL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30)
        .clamp(10, 300);

    let engine: SharedEngine = Arc::new(RwLock::new(EngineState::new(
        service_name.clone(),
        display_name.clone(),
        dry_run,
        state_path,
        manager_env,
        auto_paper,
        poll_secs,
    )));

    // Perform an initial live feed pull at startup so /health and /api/status are populated right away.
    let _ = refresh_market_and_evaluate(&engine, true, true).await;

    {
        let guard = engine.read().await;
        info!(
            "{} [service={}] (dry_run={}) risk={{cooldown_s={}, stop={:.1}%, tp={:.1}%, buy_frac={:.3}, buy_max_sol={:.4}, sell_max_sol={:.4}, target_notional_usd={:.2}, sell_frac={:.2}, sell_on_stop={:.2}, fee_share_of_stop={:.2}}} listening on http://{}",
            display_name,
            service_name,
            dry_run,
            guard.risk.auto_trade_cooldown_secs,
            guard.risk.stop_loss_pct,
            guard.risk.take_profit_pct,
            guard.risk.buy_usdc_frac,
            guard.risk.buy_max_sol,
            guard.risk.sell_max_sol,
            guard.risk.target_notional_usd,
            guard.risk.sell_frac,
            guard.risk.sell_frac_on_stop,
            guard.risk.max_fee_share_of_stop,
            bind_addr
        );
    }

    let bg_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(poll_secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = refresh_market_and_evaluate(&bg_engine, true, true).await;
        }
    });

    let app = Router::new()
        .route("/privacy", get(get_privacy_status))
        .route("/health", get(get_health))
        .route("/api/status", get(get_status))
        .route("/api/strategy", get(get_strategy))
        .route("/api/trades", get(get_trades))
        .route("/api/paper/evaluate", post(post_paper_evaluate))
        .route("/api/paper/order", post(post_paper_order))
        .route("/api/manager/assign", post(post_assign_manager))
        .route("/api/paper/reset", post(post_paper_reset))
        .layer(CorsLayer::permissive())
        .with_state(engine);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "charter_cyan_{}_{}_{}.json",
            name,
            std::process::id(),
            Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn parses_kraken_multi_pair_ticker_correctly() {
        let raw = r#"{
            "error": [],
            "result": {
                "SOLUSD": {
                    "a": ["69.12000", "10", "10.000"],
                    "b": ["69.08000", "25", "25.000"],
                    "c": ["69.10000", "1.5"],
                    "v": ["1000.0", "250000.5"],
                    "p": ["70.10", "70.50"],
                    "l": ["68.10", "68.00"],
                    "h": ["71.20", "72.00"],
                    "o": "71.00"
                },
                "XXBTZUSD": {
                    "a": ["91010.0", "1", "1.0"],
                    "b": ["91000.0", "1", "1.0"],
                    "c": ["91005.0", "0.1"],
                    "v": ["100.0", "2000.0"],
                    "p": ["90800.0", "90500.0"],
                    "l": ["89500.0", "89000.0"],
                    "h": ["91500.0", "92000.0"],
                    "o": "90000.0"
                },
                "XETHZUSD": {
                    "a": ["3102.0", "1", "1.0"],
                    "b": ["3100.0", "1", "1.0"],
                    "c": ["3101.0", "0.5"],
                    "v": ["500.0", "10000.0"],
                    "p": ["3090.0", "3080.0"],
                    "l": ["3000.0", "2990.0"],
                    "h": ["3150.0", "3160.0"],
                    "o": "3050.0"
                }
            }
        }"#;
        let quotes = parse_kraken_ticker_json(raw, 1_795_540_000).unwrap();
        assert_eq!(quotes.len(), 3);
        let sol = quotes.iter().find(|q| q.pair == "SOL/USDC").unwrap();
        assert!((sol.last - 69.10).abs() < 1e-4);
        assert!((sol.vwap_24h - 70.50).abs() < 1e-4);
        assert!(sol.spread_bps > 5.0 && sol.spread_bps < 6.5);
        assert_eq!(sol.source, "kraken_public");
    }

    #[test]
    fn parses_coinbase_spot_fallback_correctly() {
        let raw = r#"{"data":{"amount":"69.01","base":"SOL","currency":"USD"}}"#;
        let quote = parse_coinbase_spot_json(raw, 1_795_540_010).unwrap();
        assert_eq!(quote.pair, "SOL/USDC");
        assert_eq!(quote.source, "coinbase_spot");
        assert!((quote.last - 69.01).abs() < 1e-4);
        assert_eq!(quote.spread_bps, 0.0);
    }

    #[test]
    fn computes_rsi_and_vwap_conviction_signals() {
        let falling: Vec<f64> = (0..15).map(|i| 80.0 - i as f64 * 0.7).collect();
        let rsi = compute_rsi_14(&falling);
        assert!(rsi < 5.0);

        let path = temp_state_path("signals");
        let mut engine = EngineState::new(
            "kuroshio_trader".into(),
            "Kuroshio Trader".into(),
            true,
            path.clone(),
            "ursula".into(),
            true,
            30,
        );
        // Test fresh Buy entry signal from flat SOL balance during an oversold dip below VWAP.
        engine.portfolio.sol_balance = 0.0;
        for (idx, price) in falling.iter().enumerate() {
            let quote = MarketQuote {
                pair: "SOL/USDC".into(),
                source: "test".into(),
                bid: *price - 0.01,
                ask: *price + 0.01,
                last: *price,
                vwap_24h: 75.0,
                high_24h: 81.0,
                low_24h: 68.0,
                open_24h: 80.0,
                volume_24h: 1000.0,
                spread_bps: 3.0,
                timestamp_unix: 1_795_540_000 + idx as u64 * 30,
            };
            engine
                .ingest_quotes(vec![quote], 1_795_540_000 + idx as u64 * 30)
                .unwrap();
        }
        assert_eq!(engine.indicators.proposed_action, "Buy");
        assert!(engine.indicators.conviction_score >= 6.5);
        assert_eq!(
            engine.latest_audit.agent_review_verdict,
            AgentVerdict::ApprovedForExecution
        );

        // With an active SOL position at 80.0 avg entry, a -12% drop triggers stop-loss Sell.
        engine.portfolio.sol_balance = 25.0;
        engine.portfolio.avg_entry_price_usd = 80.0;
        let latest_quote = engine.quotes.get("SOL/USDC").cloned().unwrap();
        engine.recompute_sol_signal(&latest_quote);
        assert_eq!(engine.indicators.proposed_action, "Sell");
        // Stop path must flatten (not drip 15–25%) so fee churn cannot repeat every cooldown.
        assert!(
            (engine.latest_audit.recommended_size_sol - 25.0).abs() < 1e-6,
            "stop-loss should flatten full SOL balance, got {}",
            engine.latest_audit.recommended_size_sol
        );
        assert!((engine.latest_audit.stop_loss_pct - engine.risk.stop_loss_pct).abs() < 1e-9);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn executes_paper_buy_sell_with_fee_pnl_and_atomic_persistence() {
        let path = temp_state_path("paper_trades");
        let mut engine = EngineState::new(
            "kuroshio_trader".into(),
            "Kuroshio Trader".into(),
            true,
            path.clone(),
            "ursula".into(),
            true,
            30,
        );
        // Allow the historical 2 SOL fixture size under the tighter default risk caps.
        engine.risk.buy_max_sol = 5.0;
        engine.risk.sell_max_sol = 5.0;
        engine.risk.target_notional_usd = 0.0;
        engine.risk.buy_usdc_frac = 0.10;
        engine.risk.sell_frac = 0.25;
        engine.risk.max_fee_share_of_stop = 0.25;
        let initial_quote = MarketQuote {
            pair: "SOL/USDC".into(),
            source: "test".into(),
            bid: 69.98,
            ask: 70.02,
            last: 70.0,
            vwap_24h: 70.0,
            high_24h: 72.0,
            low_24h: 68.0,
            open_24h: 70.0,
            volume_24h: 5000.0,
            spread_bps: 5.7,
            timestamp_unix: 1_795_540_000,
        };
        engine
            .ingest_quotes(vec![initial_quote], 1_795_540_000)
            .unwrap();

        let buy_res = engine.execute_paper_order(
            &PaperOrderInput {
                private_settlement: false,
                side: "Buy".into(),
                size_sol: 2.0,
                reason: Some("Test dip entry".into()),
                actor: Some("ursula".into()),
                conviction: Some(7.5),
            },
            1_795_540_010,
        );
        assert!(buy_res.executed);
        assert!((engine.portfolio.sol_balance - 27.0).abs() < 1e-6);
        assert!(engine.portfolio.usdc_balance < 10_000.0 - 140.0);
        assert!(engine.portfolio.total_fees_usd > 0.35);

        let higher_quote = MarketQuote {
            pair: "SOL/USDC".into(),
            source: "test".into(),
            bid: 79.98,
            ask: 80.02,
            last: 80.0,
            vwap_24h: 74.0,
            high_24h: 81.0,
            low_24h: 69.0,
            open_24h: 70.0,
            volume_24h: 6000.0,
            spread_bps: 5.0,
            timestamp_unix: 1_795_540_100,
        };
        engine
            .ingest_quotes(vec![higher_quote], 1_795_540_100)
            .unwrap();

        let sell_res = engine.execute_paper_order(
            &PaperOrderInput {
                private_settlement: false,
                side: "Sell".into(),
                size_sol: 2.0,
                reason: Some("Test profit take".into()),
                actor: Some("ursula".into()),
                conviction: Some(8.0),
            },
            1_795_540_110,
        );
        assert!(sell_res.executed);
        assert!(engine.portfolio.realized_pnl_usd > 15.0);
        assert_eq!(engine.portfolio.trades.len(), 2);

        // Verify persisted roundtrip
        let reloaded = load_persisted_state(&path).unwrap();
        assert_eq!(reloaded.trades.len(), 2);
        assert_eq!(reloaded.assigned_manager, "ursula");
        assert!((reloaded.realized_pnl_usd - engine.portfolio.realized_pnl_usd).abs() < 1e-6);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn vetoes_low_conviction_and_tiny_fee_ratio_orders() {
        let path = temp_state_path("vetoes");
        let mut engine = EngineState::new(
            "kuroshio_trader".into(),
            "Kuroshio Trader".into(),
            true,
            path.clone(),
            "ursula".into(),
            true,
            30,
        );
        let quote = MarketQuote {
            pair: "SOL/USDC".into(),
            source: "test".into(),
            bid: 69.98,
            ask: 70.02,
            last: 70.0,
            vwap_24h: 70.0,
            high_24h: 71.0,
            low_24h: 69.0,
            open_24h: 70.0,
            volume_24h: 1000.0,
            spread_bps: 5.7,
            timestamp_unix: 1_795_540_000,
        };
        engine.ingest_quotes(vec![quote], 1_795_540_000).unwrap();

        let low_conv = engine.execute_paper_order(
            &PaperOrderInput {
                private_settlement: false,
                side: "Buy".into(),
                size_sol: 1.0,
                reason: Some("Low conviction".into()),
                actor: None,
                conviction: Some(4.5),
            },
            1_795_540_005,
        );
        assert!(!low_conv.executed);
        assert_eq!(
            low_conv.audit.agent_review_verdict,
            AgentVerdict::VetoedLowConviction
        );

        let high_fee = engine.execute_paper_order(
            &PaperOrderInput {
                private_settlement: false,
                side: "Buy".into(),
                size_sol: 0.001,
                reason: Some("Dust trade".into()),
                actor: None,
                conviction: Some(8.5),
            },
            1_795_540_006,
        );
        assert!(!high_fee.executed);
        assert_eq!(
            high_fee.audit.agent_review_verdict,
            AgentVerdict::VetoedHighFeeOrSlippage
        );

        let _ = std::fs::remove_file(path);
    }
}
