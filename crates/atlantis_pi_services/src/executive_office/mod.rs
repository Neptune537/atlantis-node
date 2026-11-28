//! # Kuroshio Virtual Office Executive Board & Governance Engine
//!
//! Executive Roles:
//! 1. Chief of Staff: Triton (Node fleet synchronization, cluster health, cross-agent coordination)
//! 2. Marketing & Sales: Sebastian (Storefront customer acquisition, audience growth, VIP memberships)
//! 3. Growth Strategist: Ursula (Monetization, revenue yields, Charter Cyan trading, contract expansion)

pub mod triton_chief_of_staff;
pub mod sebastian_sales_marketing;
pub mod ursula_growth_strategist;
pub mod virtual_office_hub;

pub use triton_chief_of_staff::*;
pub use sebastian_sales_marketing::*;
pub use ursula_growth_strategist::*;
pub use virtual_office_hub::*;
