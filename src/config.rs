use crate::backend::pool::LbStrategy;
use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;

#[derive(Debug, Deserialize, Clone)]
pub struct GatewayConfig {
    pub global: GlobalConfig,
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    #[serde(default)]
    pub singularity: Option<SingularityRuntimeConfig>,
}

/// Runtime configuration for `[global] mode = "singularity"`.
#[derive(Debug, Deserialize, Clone)]
pub struct SingularityRuntimeConfig {
    #[serde(default = "default_wal_path")]
    pub wal_path: String,
    #[serde(default = "default_flight_path")]
    pub flight_recorder_path: String,
    #[serde(default)]
    pub wal_sync_batches: bool,
    #[serde(default)]
    pub policy_dsl: String,
    #[serde(default)]
    pub shm_channels: Vec<String>,
    #[serde(default)]
    pub stamped_shm_channels: Vec<String>,
    #[serde(default)]
    pub accounts: Vec<SingularityAccountToml>,
    #[serde(default)]
    pub instruments: Vec<SingularityInstrumentToml>,
    #[serde(default = "default_execution_mode")]
    pub execution_mode: String,
    #[serde(default)]
    pub venue_addr: Option<String>,
    #[serde(default)]
    pub drop_copy_addr: Option<String>,
    #[serde(default = "default_sender_comp_id")]
    pub sender_comp_id: String,
    #[serde(default = "default_target_comp_id")]
    pub target_comp_id: String,
    #[serde(default)]
    pub enable_entropy_sentinel: bool,
    #[serde(default = "default_enable_full_crypto")]
    pub enable_full_crypto_commit: bool,
    #[serde(default)]
    pub enable_resting_quote_stp: bool,
    #[serde(default = "default_available_margin_usd")]
    pub available_margin_usd: i64,
    #[serde(default = "default_quorum_secret")]
    pub quorum_secret: u64,
    #[serde(default)]
    pub daily_preopen_logout_enabled: bool,
    #[serde(default = "default_daily_preopen_logout_utc_secs")]
    pub daily_preopen_logout_utc_secs: u32,
    #[serde(default)]
    pub mwpl_banned_symbol_ids: Vec<u32>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SingularityAccountToml {
    pub account_id: String,
    #[serde(default = "default_trading_group_id")]
    pub trading_group_id: u32,
    #[serde(default = "default_gross_credit_limit")]
    pub gross_credit_limit: u64,
    #[serde(default)]
    pub gcra_tau_ns: u64,
    #[serde(default = "default_gcra_burst_limit_ns")]
    pub gcra_burst_limit_ns: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SingularityInstrumentToml {
    pub symbol: String,
    pub symbol_id: u32,
    #[serde(default = "default_max_order_qty")]
    pub max_order_qty: u64,
    #[serde(default = "default_max_order_notional")]
    pub max_order_notional: u64,
    #[serde(default = "default_price_collar_bps")]
    pub price_collar_bps: u64,
    #[serde(default = "default_reference_price")]
    pub reference_price: u64,
    #[serde(default)]
    pub freeze_qty: u64,
    #[serde(default)]
    pub allow_freeze_split: bool,
    #[serde(default)]
    pub lpp_reference_price: u64,
    #[serde(default)]
    pub lpp_band_bps: u64,
    #[serde(default)]
    pub exec_range_min_price: u64,
    #[serde(default)]
    pub exec_range_max_price: u64,
}

impl Default for SingularityRuntimeConfig {
    fn default() -> Self {
        Self {
            wal_path: default_wal_path(),
            flight_recorder_path: default_flight_path(),
            wal_sync_batches: false,
            policy_dsl: String::new(),
            shm_channels: Vec::new(),
            stamped_shm_channels: Vec::new(),
            accounts: Vec::new(),
            instruments: Vec::new(),
            execution_mode: default_execution_mode(),
            venue_addr: None,
            drop_copy_addr: None,
            sender_comp_id: default_sender_comp_id(),
            target_comp_id: default_target_comp_id(),
            enable_entropy_sentinel: false,
            enable_full_crypto_commit: default_enable_full_crypto(),
            enable_resting_quote_stp: false,
            available_margin_usd: default_available_margin_usd(),
            quorum_secret: default_quorum_secret(),
            daily_preopen_logout_enabled: false,
            daily_preopen_logout_utc_secs: default_daily_preopen_logout_utc_secs(),
            mwpl_banned_symbol_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct GlobalConfig {
    pub max_connections: usize,
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    #[serde(default = "default_gateway_mode")]
    pub mode: String,
    #[serde(default = "default_shield_listen")]
    pub shield_listen: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ListenerConfig {
    pub name: String,
    pub listen: String,
    #[serde(default)]
    pub backends: Vec<String>,
    #[serde(default = "default_strategy")]
    pub strategy: String,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_ms: u64,
    #[serde(default)]
    pub health_check: HealthCheckConfig,
}

#[derive(Debug, Deserialize, Clone)]
pub struct HealthCheckConfig {
    #[serde(default = "default_hc_enabled")]
    pub enabled: bool,
    #[serde(default = "default_hc_interval")]
    pub interval_ms: u64,
    #[serde(default = "default_hc_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_hc_healthy_threshold")]
    pub healthy_threshold: u32,
    #[serde(default = "default_hc_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
}

fn default_strategy() -> String { "round_robin".to_string() }
fn default_connect_timeout() -> u64 { 1000 }
fn default_admin_listen() -> String { "127.0.0.1:9090".to_string() }
fn default_gateway_mode() -> String { "l4_proxy".to_string() }
fn default_shield_listen() -> String { "127.0.0.1:7001".to_string() }
fn default_hc_enabled() -> bool { true }
fn default_hc_interval() -> u64 { 2000 }
fn default_hc_timeout() -> u64 { 500 }
fn default_hc_healthy_threshold() -> u32 { 2 }
fn default_hc_unhealthy_threshold() -> u32 { 3 }
fn default_wal_path() -> String { "fingate_singularity.wal".to_string() }
fn default_flight_path() -> String { "fingate_flight.rec".to_string() }
fn default_execution_mode() -> String { "local_sim".to_string() }
fn default_sender_comp_id() -> String { "FINGATE".to_string() }
fn default_target_comp_id() -> String { "VENUE".to_string() }
fn default_enable_full_crypto() -> bool { true }
fn default_available_margin_usd() -> i64 { 500_000_000_000 }
fn default_quorum_secret() -> u64 { 0x51A6_0000_CAFE_BABE }
fn default_trading_group_id() -> u32 { 1 }
fn default_gross_credit_limit() -> u64 { u64::MAX / 4 }
fn default_gcra_burst_limit_ns() -> u64 { 1_000_000_000_000 }
fn default_max_order_qty() -> u64 { 100_000 }
fn default_max_order_notional() -> u64 { 50_000_000_000 }
fn default_price_collar_bps() -> u64 { 1_000 }
fn default_reference_price() -> u64 { 58_000 }
fn default_daily_preopen_logout_utc_secs() -> u32 { 11_700 }

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: default_hc_enabled(),
            interval_ms: default_hc_interval(),
            timeout_ms: default_hc_timeout(),
            healthy_threshold: default_hc_healthy_threshold(),
            unhealthy_threshold: default_hc_unhealthy_threshold(),
        }
    }
}

impl GatewayConfig {
    pub fn load(path: &str) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file at '{}'", path))?;
        
        let config: GatewayConfig = toml::from_str(&content)
            .with_context(|| "failed to parse TOML configuration")?;

        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        match self.global.mode.as_str() {
            "l4_proxy" | "session_shield" | "singularity" => {}
            other => anyhow::bail!(
                "invalid global.mode '{}': expected 'l4_proxy', 'session_shield', or 'singularity'",
                other
            ),
        }

        if self.global.mode == "l4_proxy" && self.listeners.is_empty() {
            anyhow::bail!("config must define at least one listener when mode = 'l4_proxy'");
        }

        if self.global.mode == "singularity" {
            if let Some(ref s) = self.singularity {
                match s.execution_mode.as_str() {
                    "local_sim" => {}
                    "venue_tcp" => {
                        let addr = s.venue_addr.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "singularity.venue_addr is required when execution_mode = 'venue_tcp'"
                            )
                        })?;
                        if addr.parse::<std::net::SocketAddr>().is_err() {
                            anyhow::bail!("invalid singularity.venue_addr '{}'", addr);
                        }
                        if let Some(ref dc) = s.drop_copy_addr {
                            if dc.parse::<std::net::SocketAddr>().is_err() {
                                anyhow::bail!("invalid singularity.drop_copy_addr '{}'", dc);
                            }
                        }
                    }
                    other => anyhow::bail!(
                        "invalid singularity.execution_mode '{}': expected 'local_sim' or 'venue_tcp'",
                        other
                    ),
                }
            }
        }

        let mut seen_addresses = HashSet::new();
        for listener in &self.listeners {
            // Check if listen address is valid format
            if listener.listen.parse::<std::net::SocketAddr>().is_err() {
                anyhow::bail!("invalid listen address '{}' for listener '{}'", listener.listen, listener.name);
            }

            // Check for duplicate listen addresses
            if !seen_addresses.insert(&listener.listen) {
                anyhow::bail!("duplicate listen address '{}' found in config", listener.listen);
            }

            // Check backends
            if listener.backends.is_empty() {
                anyhow::bail!("listener '{}' must define at least one backend", listener.name);
            }

            for backend in &listener.backends {
                if backend.parse::<std::net::SocketAddr>().is_err() {
                    anyhow::bail!("invalid backend address '{}' for listener '{}'", backend, listener.name);
                }
            }
            
            // Check strategy
            if let Err(e) = LbStrategy::from_str(&listener.strategy) {
                anyhow::bail!("listener '{}' has invalid strategy: {}", listener.name, e);
            }
            
            // Check health thresholds
            if listener.health_check.interval_ms == 0 || listener.health_check.timeout_ms == 0 {
                anyhow::bail!("listener '{}' has invalid health check interval/timeout (must be > 0)", listener.name);
            }
            if listener.health_check.healthy_threshold == 0 || listener.health_check.unhealthy_threshold == 0 {
                anyhow::bail!("listener '{}' has invalid health check thresholds (must be > 0)", listener.name);
            }
        }

        Ok(())
    }
}
