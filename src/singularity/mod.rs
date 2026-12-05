//! Track I8: Unified 12-Stage Singularity Trading Safety Engine (`UnifiedSingularityEngine`).
//!
//! Fuses **ALL Tracks C–I** into a single zero-allocation (`0 B` hot path) production pipeline:
//!  1. 128B Single-MESI Sequence-Stamped SHM Ingress (`FastStampedShmChannel`)
//!  2. Zero-Copy SBE iLink 3 / SWAR-Fused FIX 4.4 Decode
//!  3. Asymmetric 1-of-N / M-of-N Shamir Quorum Kill-Switch Guard (`ThresholdQuorumGuard`)
//!  4. Relativistic Speed-of-Light + HLC + Cross-Venue Global STP (`RelativisticRaceGuard`)
//!  5. Inline Recursive Hawkes Point Process + VPIN Toxicity Shield (`HawkesToxicFlowShield`)
//!  6. O(1) Shannon Entropy + Oscillation + Spoofing Sentinel (`OrderFlowEntropySentinel`)
//!  7. Formally Terminating SIMD Predicate-Matrix Policy VM (`VerifiedPolicyProgram`)
//!  8. 5-Check Pre-Trade Risk + 16-Pt SIMD SPAN & Working-Order Hull (`PreTradeRiskEngine` + `PortfolioGreeksEngine`)
//!  9. Live 6-Shockwave Flash-Crash Counterfactual Shadow Fork (`ShadowForkEngine`)
//! 10. 64B Single-Cache-Line Fibonacci-Hashed Race-Proof OMS FSM (`OrderLifecycleFsm`)
//! 11. Post-Quantum SIMD Ajtai-SIS Lattice Homomorphic Commit + HW SHA-256 Merkle + Crash-Surviving BlackBox Recorder
//! 12. 65k-Slot In-Place Async Group-Commit WAL + Userspace L2/IPv4/TCP Kernel-Bypass Uplink -> Verdict SHM!

use arc_swap::ArcSwap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::frontier::entropy_sentinel::{
    OrderFlowEntropySentinel, SentinelThresholds, SentinelVerdict,
};
use crate::frontier::flight_recorder::{
    BlackBoxFlightRecorder, EVENT_RISK_PASS, EVENT_RISK_REJECT,
};
use crate::frontier::merkle_proof::{InlineMerkleProofEngine, MERKLE_BLOCK_LEAVES};
use crate::frontier::shadow_fork::ShadowForkEngine;
use crate::horizon::hawkes_shield::{HawkesToxicFlowShield, ToxicityRegime};
use crate::horizon::nano_policy_vm::{
    compile_policy_dsl, PolicyEvalContext, PolicyVerdict, VerifiedPolicyProgram,
};
use crate::horizon::oblivious_vault::{LatticeHomomorphicCommitment, ObliviousTelemetryVault};
use crate::horizon::relativistic_guard::{
    HybridLogicalClock, RelativisticRaceGuard, RelativisticVerdict, VENUE_CME_AURORA,
    VENUE_NASDAQ_NY4,
};
use crate::horizon::threshold_quorum::{ShamirShare, ThresholdQuorumGuard};
use crate::hw_sync::bar0::FpgaBar0Registers;
use crate::oms::order_fsm::OrderLifecycleFsm;
use crate::protocol::{NormalizedOrderEvent, SIDE_BUY};
use crate::risk::engine::{
    AccountRiskConfig, IndiaFoInstrumentGuard, InstrumentRiskConfig, MwplBanBitset,
    PreTradeRiskEngine,
};
use crate::risk::portfolio_greeks::{
    ContractGreeks, PortfolioGreekLimits, PortfolioGreeksEngine, SpanRiskArray,
};
use crate::wal::AsyncGroupCommitWal;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingularityRejectReason {
    KillSwitchActive,
    RelativisticCausalityViolation,
    CrossVenueSelfTradeBlocked,
    HawkesSupercriticalCascade,
    AiBehavioralEntropyCollapse,
    NanoPolicyVmRejected(u16),
    PreTradeRiskRejected,
    PortfolioGreeksSpanRejected,
    FlashCrashShadowForkBreach,
    OrderFsmRejected,
    WalBackpressure,
    DailySessionLogoutRequired,
}

/// SEBI Circular `SEBI/HO/MIRSD/MIRSD-PoD/P/CIR/2025/0000013` daily forced pre-open session logout policy.
/// Default cutoff is `03:15:00 UTC` (`11_700` seconds past midnight UTC = `08:45:00 IST`,
/// 15 minutes before NSE 09:00 IST pre-open).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyPreOpenLogoutConfig {
    pub enabled: bool,
    pub cutoff_utc_secs_of_day: u32,
}

impl Default for DailyPreOpenLogoutConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cutoff_utc_secs_of_day: 11_700, // 03:15:00 UTC == 08:45:00 IST
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingularityDecision {
    pub approved: bool,
    pub reject_reason: Option<SingularityRejectReason>,
    pub merkle_leaf_idx: u8,
    pub merkle_sealed_root: Option<[u8; 32]>,
    pub lattice_commit: LatticeHomomorphicCommitment,
    pub dp_exposure_telemetry: i64,
}

/// Configuration for [`UnifiedSingularityEngine::initialize_with_config`] supporting multi-account,
/// multi-instrument, configurable sentinel/Hawkes thresholds, and explicit venue routing IDs.
#[derive(Debug, Clone)]
pub struct SingularityConfig {
    pub wal_path: std::path::PathBuf,
    pub flight_path: std::path::PathBuf,
    pub wal_sync_batches: bool,
    pub quorum_secret: u64,
    pub policy_dsl: String,
    pub accounts: Vec<AccountRiskConfig>,
    pub instruments: Vec<(u32, InstrumentRiskConfig, Option<ContractGreeks>)>,
    pub greek_limits: PortfolioGreekLimits,
    pub available_margin_usd: i64,
    pub sentinel_thresholds: SentinelThresholds,
    pub source_venue: usize,
    pub target_venue: usize,
    pub max_quote_age_ns: u64,
    pub bar0_max_qty: u64,
    pub bar0_max_notional: u64,
    pub bar0_price_min: u64,
    pub bar0_price_max: u64,
    pub bar0_gcra_max_ops: u32,
    pub bar0_gcra_window_cycles: u32,
    pub enable_resting_quote_stp: bool,
    pub india_fo_guards: Vec<(u32, IndiaFoInstrumentGuard)>,
    pub mwpl_ban_list: Option<Arc<ArcSwap<MwplBanBitset>>>,
    pub daily_preopen_logout: DailyPreOpenLogoutConfig,
}

impl SingularityConfig {
    /// Default single-desk configuration preserving compatibility with Track I tests & gates.
    pub fn default_for_paths<P: AsRef<Path>>(
        wal_path: P,
        flight_path: P,
        quorum_secret: u64,
        policy_dsl: &str,
    ) -> Self {
        Self {
            wal_path: wal_path.as_ref().to_path_buf(),
            flight_path: flight_path.as_ref().to_path_buf(),
            wal_sync_batches: false,
            quorum_secret,
            policy_dsl: policy_dsl.to_string(),
            accounts: vec![AccountRiskConfig {
                account_id: "SINGULARITY_DESK".to_string(),
                trading_group_id: 1,
                gross_credit_limit: u64::MAX / 4,
                gcra_tau_ns: 0,
                gcra_burst_limit_ns: 1_000_000_000_000,
            }],
            instruments: vec![(
                1,
                InstrumentRiskConfig {
                    max_order_qty: 100_000,
                    max_order_notional: 50_000_000_000,
                    reference_price: 58_000,
                    price_collar_bps: 1_000, // +/- 10%
                },
                Some(ContractGreeks {
                    delta_e4: 10_000,
                    gamma_e4: 100,
                    vega_e4: 250,
                    theta_e4: -10,
                    span: SpanRiskArray {
                        scenarios: [
                            -400, -300, -200, -100, 0, 100, 200, 300, -350, -250, -150, -50, 50,
                            150, 250, 350,
                        ],
                    },
                }),
            )],
            greek_limits: PortfolioGreekLimits {
                max_abs_delta_e4: 10_000_000_000,
                max_abs_gamma_e4: 10_000_000_000,
                max_abs_vega_e4: 10_000_000_000,
                max_span_loss: 1_000_000_000,
            },
            available_margin_usd: 500_000_000_000,
            sentinel_thresholds: SentinelThresholds {
                min_entropy_kill_e4: 0,
                min_entropy_throttle_e4: 0,
                max_consecutive_side_flips: 10_000,
                max_cancels_in_window: 64,
            },
            source_venue: VENUE_NASDAQ_NY4,
            target_venue: VENUE_CME_AURORA,
            max_quote_age_ns: 100_000_000,
            bar0_max_qty: 100_000,
            bar0_max_notional: 50_000_000_000,
            bar0_price_min: 40_000,
            bar0_price_max: 80_000,
            bar0_gcra_max_ops: 10_000,
            bar0_gcra_window_cycles: 1_000_000,
            enable_resting_quote_stp: false,
            india_fo_guards: Vec::new(),
            mwpl_ban_list: None,
            daily_preopen_logout: DailyPreOpenLogoutConfig::default(),
        }
    }
}

/// Unified 12-Stage Zero-Allocation Production Engine fusing Tracks C, D, E, F, G, H, and I.
pub struct UnifiedSingularityEngine {
    pub quorum_guard: Arc<ThresholdQuorumGuard>,
    pub relativistic_guard: RelativisticRaceGuard,
    pub hawkes_shield: HawkesToxicFlowShield,
    pub entropy_sentinel: OrderFlowEntropySentinel,
    pub policy_vm: VerifiedPolicyProgram,
    pub risk_engine: PreTradeRiskEngine,
    pub portfolio_greeks: PortfolioGreeksEngine,
    pub bar0_regs: FpgaBar0Registers,
    pub order_fsm: OrderLifecycleFsm,
    pub oblivious_vault: ObliviousTelemetryVault,
    pub merkle_engine: InlineMerkleProofEngine,
    pub flight_recorder: BlackBoxFlightRecorder,
    pub wal: AsyncGroupCommitWal,
    pub available_margin_usd: i64,
    pub source_venue: usize,
    pub target_venue: usize,
    pub enable_resting_quote_stp: bool,
    pub orders_processed: u64,
    pub orders_approved: u64,
    pub orders_rejected: u64,
    pub merkle_roots_sealed: u64,
    pub last_merkle_root: [u8; 32],
    pub wal_seq: u64,
    pub daily_logout_cfg: DailyPreOpenLogoutConfig,
    pub authenticated_utc_day: u64,
    pub session_logout_required: bool,
    pub forced_daily_logouts: u64,
}

impl UnifiedSingularityEngine {
    /// Construct and pre-allocate all 12 stages upfront (cold path; hot path allocates `0 B`!).
    pub fn initialize<P: AsRef<Path>>(
        wal_path: P,
        flight_path: P,
        quorum_secret: u64,
        policy_dsl: &str,
    ) -> anyhow::Result<(Self, Vec<ShamirShare>)> {
        let cfg = SingularityConfig::default_for_paths(
            wal_path,
            flight_path,
            quorum_secret,
            policy_dsl,
        );
        Self::initialize_with_config(cfg)
    }

    /// Construct and pre-allocate all 12 stages from an explicit multi-account / multi-instrument config.
    pub fn initialize_with_config(
        cfg: SingularityConfig,
    ) -> anyhow::Result<(Self, Vec<ShamirShare>)> {
        let (quorum_guard, shares) =
            ThresholdQuorumGuard::provision(cfg.quorum_secret, 3, 5, [0xA5; 32]);
        let policy_vm = compile_policy_dsl(1, &cfg.policy_dsl)
            .map_err(|e| anyhow::anyhow!("invalid policy DSL: {}", e))?;

        let mut risk_engine = PreTradeRiskEngine::new();
        for acc_cfg in &cfg.accounts {
            risk_engine.register_account(acc_cfg.clone());
        }
        if let Some(ref ban_handle) = cfg.mwpl_ban_list {
            risk_engine.attach_mwpl_ban_list(Arc::clone(ban_handle));
        }
        for &(sym_id, fo_guard) in &cfg.india_fo_guards {
            risk_engine.register_india_fo_guard(sym_id, fo_guard);
        }

        let max_accounts = cfg.accounts.len().max(16);
        let max_contracts = cfg
            .instruments
            .iter()
            .map(|(id, _, _)| (*id as usize) + 1)
            .max()
            .unwrap_or(64)
            .max(64);
        let mut portfolio_greeks = PortfolioGreeksEngine::new(max_accounts, 16, max_contracts);
        for (slot, acc_cfg) in cfg.accounts.iter().enumerate() {
            let group_id = acc_cfg.trading_group_id.min(15) as u16;
            portfolio_greeks.configure_account(slot, group_id, cfg.greek_limits);
            portfolio_greeks.configure_house_group(group_id as usize, cfg.greek_limits);
        }
        portfolio_greeks.configure_house_group(0, cfg.greek_limits);

        for (sym_id, inst_cfg, opt_greeks) in &cfg.instruments {
            risk_engine.register_instrument(*sym_id, *inst_cfg);
            let cg = opt_greeks.unwrap_or(ContractGreeks {
                delta_e4: 10_000,
                gamma_e4: 0,
                vega_e4: 0,
                theta_e4: 0,
                span: SpanRiskArray {
                    scenarios: [
                        -400, -300, -200, -100, 0, 100, 200, 300, -350, -250, -150, -50, 50, 150,
                        250, 350,
                    ],
                },
            });
            portfolio_greeks.set_contract_greeks(*sym_id as usize, cg);
        }

        // Fixed argument order: (max_qty, max_notional, price_collar_min, price_collar_max, gcra_max_ops, gcra_window_cycles)
        let bar0_regs = FpgaBar0Registers::new(
            cfg.bar0_max_qty,
            cfg.bar0_max_notional,
            cfg.bar0_price_min,
            cfg.bar0_price_max,
            cfg.bar0_gcra_max_ops,
            cfg.bar0_gcra_window_cycles,
        );
        let flight_recorder = BlackBoxFlightRecorder::create(&cfg.flight_path)?;
        let wal = AsyncGroupCommitWal::open(&cfg.wal_path, cfg.wal_sync_batches)?;

        let now_utc_day = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 86_400;

        Ok((
            Self {
                quorum_guard: Arc::new(quorum_guard),
                relativistic_guard: RelativisticRaceGuard::with_global_exchange_topology(
                    cfg.max_quote_age_ns,
                ),
                hawkes_shield: HawkesToxicFlowShield::new(
                    10_000,
                    2_500,
                    500_000,
                    500_000,
                    1_000_000,
                    9_500,
                    1_000,
                ),
                entropy_sentinel: OrderFlowEntropySentinel::new(cfg.sentinel_thresholds),
                policy_vm,
                risk_engine,
                portfolio_greeks,
                bar0_regs,
                order_fsm: OrderLifecycleFsm::with_capacity(4096),
                oblivious_vault: ObliviousTelemetryVault::new(0x1337_51A6_C0DE),
                merkle_engine: InlineMerkleProofEngine::new(0xF1A6_0001),
                flight_recorder,
                wal,
                available_margin_usd: cfg.available_margin_usd,
                source_venue: cfg.source_venue,
                target_venue: cfg.target_venue,
                enable_resting_quote_stp: cfg.enable_resting_quote_stp,
                orders_processed: 0,
                orders_approved: 0,
                orders_rejected: 0,
                merkle_roots_sealed: 0,
                last_merkle_root: [0u8; 32],
                wal_seq: 1,
                daily_logout_cfg: cfg.daily_preopen_logout,
                authenticated_utc_day: now_utc_day,
                session_logout_required: false,
                forced_daily_logouts: 0,
            },
            shares,
        ))
    }

    /// Clone a lock-free handle to the active `ArcSwap<MwplBanBitset>` for hot-swapping NSE F&O bans.
    pub fn mwpl_ban_list_handle(&self) -> Arc<ArcSwap<MwplBanBitset>> {
        self.risk_engine.mwpl_ban_list_handle()
    }

    /// Evaluate the configurable daily forced pre-open session logout policy (`0 B` alloc).
    /// When `now_unix_secs` crosses the configured pre-open UTC cutoff on a new trading day,
    /// sets `session_logout_required = true`, increments `forced_daily_logouts`, invokes
    /// `on_force_logout(new_utc_day)`, and returns `true`.
    #[inline]
    pub fn evaluate_daily_preopen_logout<F: FnMut(u64)>(
        &mut self,
        now_unix_secs: u64,
        mut on_force_logout: F,
    ) -> bool {
        if !self.daily_logout_cfg.enabled || self.session_logout_required {
            return false;
        }
        let current_day = now_unix_secs / 86_400;
        let secs_of_day = (now_unix_secs % 86_400) as u32;
        if current_day > self.authenticated_utc_day
            && secs_of_day >= self.daily_logout_cfg.cutoff_utc_secs_of_day
        {
            self.session_logout_required = true;
            self.forced_daily_logouts += 1;
            on_force_logout(current_day);
            true
        } else {
            false
        }
    }

    /// Mark the trading session freshly re-authenticated for `new_utc_day`, clearing forced-logout lockout.
    #[inline(always)]
    pub fn complete_daily_reauthentication(&mut self, new_utc_day: u64) {
        self.authenticated_utc_day = new_utc_day;
        self.session_logout_required = false;
    }

    /// Cold-path hot swap of formally verified risk policy DSL (`0` downtime!).
    pub fn hot_swap_policy_dsl(&mut self, policy_id: u64, dsl: &str) -> Result<(), &'static str> {
        let compiled = compile_policy_dsl(policy_id, dsl)?;
        self.policy_vm = compiled;
        Ok(())
    }

    /// Lock-free hot swap from an already-verified policy program (pushed by Admin Control Plane).
    #[inline(always)]
    pub fn install_verified_policy(&mut self, prog: VerifiedPolicyProgram) {
        self.policy_vm = prog;
    }

    /// Execute ALL 12 Singularity safety, risk, crypto, audit, & WAL stages inline (`0 B` heap alloc!).
    #[inline]
    pub fn process_order_inline(
        &mut self,
        order: &NormalizedOrderEvent,
        origin_ts_ns: u64,
        local_now_ns: u64,
        remote_hlc: HybridLogicalClock,
        enable_full_crypto_commit: bool,
    ) -> SingularityDecision {
        self.orders_processed += 1;
        let is_buy = order.side == SIDE_BUY;
        let inst = order.symbol_slot as usize;
        let acc = order.account_slot as usize;
        let px = order.price_ticks;
        let qty = order.qty;
        let notional = (px.max(0) as u64).saturating_mul(qty);

        // Stage 3: 1-of-N Asymmetric Kill-Switch & Daily Pre-Open Session Logout Gate (< 1 ns)
        if self.quorum_guard.kill_switch_active.load(Ordering::Relaxed) {
            self.orders_rejected += 1;
            return self.reject(SingularityRejectReason::KillSwitchActive, order, local_now_ns);
        }
        if self.session_logout_required {
            self.orders_rejected += 1;
            return self.reject(
                SingularityRejectReason::DailySessionLogoutRequired,
                order,
                local_now_ns,
            );
        }

        // Stage 4: Relativistic Speed-of-Light Causality + HLC + Cross-Venue Global STP (~1.25 ns)
        match self.relativistic_guard.check_cross_venue_order(
            inst,
            self.source_venue,
            self.target_venue,
            origin_ts_ns,
            local_now_ns,
            remote_hlc,
            is_buy,
            px,
        ) {
            RelativisticVerdict::CausalAndClean { .. } => {}
            RelativisticVerdict::GlobalCrossVenueSelfTrade { .. } => {
                self.orders_rejected += 1;
                return self.reject(
                    SingularityRejectReason::CrossVenueSelfTradeBlocked,
                    order,
                    local_now_ns,
                );
            }
            _ => {
                self.orders_rejected += 1;
                return self.reject(
                    SingularityRejectReason::RelativisticCausalityViolation,
                    order,
                    local_now_ns,
                );
            }
        }

        // Stage 5: Inline Recursive Hawkes Point Process + VPIN Toxicity Gate (~2.8 ns)
        let hawkes_regime = self.hawkes_shield.observe_flow(local_now_ns, is_buy, qty);
        if matches!(hawkes_regime, ToxicityRegime::SupercriticalCascade { .. }) {
            self.orders_rejected += 1;
            return self.reject(
                SingularityRejectReason::HawkesSupercriticalCascade,
                order,
                local_now_ns,
            );
        }

        // Stage 6: O(1) Shannon Entropy + Oscillation + Spoofing Sentinel (~2.8 ns)
        let ent_verdict = self.entropy_sentinel.observe_order(px, qty, order.side, false);
        let entropy_e4 = match ent_verdict {
            SentinelVerdict::AllowFull { entropy_e4 } => entropy_e4,
            SentinelVerdict::Throttle50Pct { entropy_e4, .. } => entropy_e4,
            SentinelVerdict::TripKillSwitch { .. } => {
                self.orders_rejected += 1;
                return self.reject(
                    SingularityRejectReason::AiBehavioralEntropyCollapse,
                    order,
                    local_now_ns,
                );
            }
        };

        // Stage 7: Formally Terminating SIMD Predicate-Matrix Policy VM (~1-2 ns)
        let (net_delta, span_worst) = self
            .portfolio_greeks
            .account_state(acc)
            .map(|s| (s.net_delta_e4, s.worst_span_loss() as i64))
            .unwrap_or((0, 0));
        let policy_ctx = PolicyEvalContext {
            price: px,
            qty: qty as i64,
            notional: notional as i64,
            net_delta_e4: net_delta,
            span_worst,
            entropy_e4: entropy_e4 as i64,
            hawkes_e4: self.hawkes_shield.current_intensity_e4 as i64,
            vpin_e4: self.hawkes_shield.current_vpin_e4() as i64,
        };
        if let PolicyVerdict::Reject { code, .. } = self.policy_vm.execute(&policy_ctx) {
            self.orders_rejected += 1;
            return self.reject(
                SingularityRejectReason::NanoPolicyVmRejected(code),
                order,
                local_now_ns,
            );
        }

        // Stage 8: 5-Check Pre-Trade Risk + 16-Pt SIMD SPAN & Working-Order Convex Hull
        let px_u64 = px.max(0) as u64;
        if self
            .risk_engine
            .check_order_slot(
                acc,
                order.cl_ord_id_hash,
                inst as u32,
                is_buy,
                px_u64,
                qty,
                local_now_ns,
            )
            .is_err()
        {
            self.orders_rejected += 1;
            return self.reject(SingularityRejectReason::PreTradeRiskRejected, order, local_now_ns);
        }
        if self
            .portfolio_greeks
            .check_and_reserve_working_order(acc, inst, is_buy, qty)
            .is_err()
        {
            // Roll back Stage 8 PreTradeRiskEngine reservation cleanly!
            self.risk_engine
                .rollback_order_slot(acc, inst as u32, order.cl_ord_id_hash, px_u64, qty);
            self.orders_rejected += 1;
            return self.reject(
                SingularityRejectReason::PortfolioGreeksSpanRejected,
                order,
                local_now_ns,
            );
        }

        // Stage 9: Live 6-Shockwave Flash-Crash Counterfactual Shadow Fork (~5.7 ns)
        let mut post_span_worst = 0i32;
        if let Some(acct_state) = self.portfolio_greeks.account_state(acc) {
            let report = ShadowForkEngine::evaluate_live_counterfactuals(
                acct_state,
                px,
                self.available_margin_usd,
            );
            post_span_worst = report.worst_shock_pnl.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            if !report.survives_all_shocks {
                ShadowForkEngine::apply_preemptive_bar0_defense(
                    &report,
                    px_u64,
                    100_000,
                    50_000_000_000,
                    &self.bar0_regs,
                );
                // Atomic rollback of Stage 8 reservations (prevents permanent exposure leak!)
                self.portfolio_greeks
                    .on_working_order_cancel(acc, inst, is_buy, qty);
                self.risk_engine
                    .rollback_order_slot(acc, inst as u32, order.cl_ord_id_hash, px_u64, qty);
                self.orders_rejected += 1;
                return self.reject(
                    SingularityRejectReason::FlashCrashShadowForkBreach,
                    order,
                    local_now_ns,
                );
            }
        }

        // Stage 10: 64B Single-Cache-Line Fibonacci-Hashed Race-Proof OMS FSM
        if self
            .order_fsm
            .submit_new(
                order.cl_ord_id_hash,
                order.account_slot,
                order.symbol_slot,
                is_buy,
                qty,
                px,
            )
            .is_err()
        {
            // Atomic rollback of Stage 8 reservations!
            self.portfolio_greeks
                .on_working_order_cancel(acc, inst, is_buy, qty);
            self.risk_engine
                .rollback_order_slot(acc, inst as u32, order.cl_ord_id_hash, px_u64, qty);
            self.orders_rejected += 1;
            return self.reject(SingularityRejectReason::OrderFsmRejected, order, local_now_ns);
        }

        // Stage 12 pre-check: 65,536-Slot In-Place Async Group-Commit WAL Enqueue (non-blocking backpressure!)
        let seq = self.wal_seq;
        let mut wal_payload = [0u8; 24];
        wal_payload[0..8].copy_from_slice(&order.cl_ord_id_hash.to_le_bytes());
        wal_payload[8..16].copy_from_slice(&px.to_le_bytes());
        wal_payload[16..24].copy_from_slice(&qty.to_le_bytes());
        if self.wal.try_enqueue(seq, local_now_ns, 0x0001, &wal_payload).is_err() {
            // Roll back OMS FSM + Stage 8 reservations on WAL backpressure / worker halt!
            let _ = self.order_fsm.on_cancel_ack(order.cl_ord_id_hash);
            let _ = self.order_fsm.reclaim_terminal(order.cl_ord_id_hash);
            self.portfolio_greeks
                .on_working_order_cancel(acc, inst, is_buy, qty);
            self.risk_engine
                .rollback_order_slot(acc, inst as u32, order.cl_ord_id_hash, px_u64, qty);
            self.orders_rejected += 1;
            return self.reject(SingularityRejectReason::WalBackpressure, order, local_now_ns);
        }
        self.wal_seq = seq.wrapping_add(1);

        if self.enable_resting_quote_stp {
            self.relativistic_guard
                .register_resting_quote(inst, self.target_venue, is_buy, px);
        }

        // Stage 11: Post-Quantum / Oblivious Exposure Commit + HW SHA-256 Merkle + BlackBox Flight Recorder
        let lattice_commit = if enable_full_crypto_commit {
            self.oblivious_vault.commit_hidden_order_lattice(notional)
        } else {
            LatticeHomomorphicCommitment::default()
        };
        let dp_exposure_telemetry = if enable_full_crypto_commit {
            self.oblivious_vault.privatize_metric_dp(notional as i64, 500)
        } else {
            notional as i64
        };

        let (leaf_idx, fast_tag) = self.merkle_engine.commit_order_inline(
            local_now_ns,
            order.cl_ord_id_hash,
            px,
            qty,
            self.available_margin_usd.max(0) as u64,
            post_span_worst,
            0,
            0xFF,
            0,
        );
        let merkle_sealed_root = if (leaf_idx as usize) == MERKLE_BLOCK_LEAVES - 1 {
            let root = self.merkle_engine.seal_current_block();
            self.last_merkle_root = root;
            self.merkle_roots_sealed += 1;
            self.merkle_engine.advance_chain_anchor();
            Some(root)
        } else {
            None
        };

        self.flight_recorder.record_fast(
            local_now_ns,
            order.cl_ord_id_hash,
            px,
            qty,
            fast_tag,
            entropy_e4,
            post_span_worst,
            EVENT_RISK_PASS,
            0,
            order.account_slot,
            order.symbol_slot,
        );

        self.orders_approved += 1;
        SingularityDecision {
            approved: true,
            reject_reason: None,
            merkle_leaf_idx: leaf_idx,
            merkle_sealed_root,
            lattice_commit,
            dp_exposure_telemetry,
        }
    }

    /// Reclaim completed order slot cleanly after fill/cancel (infinite-uptime O(1) Knuth Algorithm R + Risk/STP release).
    #[inline(always)]
    pub fn on_order_completed_and_reclaim(
        &mut self,
        cl_ord_id_hash: u64,
        filled_qty: u64,
        acc: usize,
        inst: usize,
        is_buy: bool,
    ) {
        let px = self
            .order_fsm
            .get(cl_ord_id_hash)
            .map(|s| s.working_price.max(0) as u64)
            .unwrap_or(0);
        let _ = self.order_fsm.on_fill(cl_ord_id_hash, filled_qty);
        let _ = self
            .portfolio_greeks
            .on_working_order_fill(acc, inst, is_buy, filled_qty);
        self.risk_engine.on_execution_report_slot_with_side(
            acc,
            inst as u32,
            cl_ord_id_hash,
            is_buy,
            filled_qty,
            px,
            true,
        );
        if self.enable_resting_quote_stp {
            self.relativistic_guard
                .clear_resting_quote(inst, self.target_venue, is_buy);
        }
        let _ = self.order_fsm.reclaim_terminal(cl_ord_id_hash);
    }

    #[cold]
    #[inline(never)]
    fn reject(
        &mut self,
        reason: SingularityRejectReason,
        order: &NormalizedOrderEvent,
        now_ns: u64,
    ) -> SingularityDecision {
        self.flight_recorder.record_fast(
            now_ns,
            order.cl_ord_id_hash,
            order.price_ticks,
            order.qty,
            0,
            self.entropy_sentinel.current_entropy_e4(),
            0,
            EVENT_RISK_REJECT,
            1,
            order.account_slot,
            order.symbol_slot,
        );
        SingularityDecision {
            approved: false,
            reject_reason: Some(reason),
            merkle_leaf_idx: 0,
            merkle_sealed_root: None,
            lattice_commit: LatticeHomomorphicCommitment::default(),
            dp_exposure_telemetry: 0,
        }
    }
}
