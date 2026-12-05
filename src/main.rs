use traffic_gateway::backend::instance::BackendInstance;
use traffic_gateway::backend::pool::{BackendPool, LbStrategy};
use traffic_gateway::config::GatewayConfig;
use traffic_gateway::metrics::Metrics;
use traffic_gateway::reload;

use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    tracing::info!("gateway starting...");
    let start_time = std::time::Instant::now();

    let config_path = std::env::args().nth(1).unwrap_or_else(|| "gateway.toml".to_string());
    let config = GatewayConfig::load(&config_path)?;
    
    tracing::info!("loaded config with {} listeners, max_connections: {}", config.listeners.len(), config.global.max_connections);

    let metrics = Arc::new(Metrics::new());
    let semaphore = Arc::new(Semaphore::new(config.global.max_connections));
    let cancel_token = CancellationToken::new();

    let cancel_token_for_signal = cancel_token.clone();
    tokio::spawn(async move {
        if let Ok(_) = tokio::signal::ctrl_c().await {
            tracing::info!("ctrl-c received, shutting down gracefully...");
            cancel_token_for_signal.cancel();
        }
    });

    // Pools map for hot-reload: listener_name -> Arc<ArcSwap<BackendPool>>
    let mut pools_map: HashMap<String, Arc<ArcSwap<BackendPool>>> = HashMap::new();
    let mut listener_addrs: HashMap<String, String> = HashMap::new();
    // Health check cancel tokens for restart on reload
    let mut health_tokens: HashMap<String, CancellationToken> = HashMap::new();
    let mut all_pools: Vec<Arc<ArcSwap<BackendPool>>> = Vec::new();

    for listener in config.listeners {
        tracing::info!("  - [{}]: {} -> {:?}", listener.name, listener.listen, listener.backends);

        let mut instances = Vec::new();
        for addr_str in &listener.backends {
            if let Ok(addr) = addr_str.parse() {
                instances.push(Arc::new(BackendInstance::new(addr, listener.name.clone())));
            }
        }
        
        let strategy = LbStrategy::from_str(&listener.strategy).unwrap_or(LbStrategy::RoundRobin);
        let pool = Arc::new(ArcSwap::from_pointee(BackendPool::new(listener.name.clone(), instances, strategy)));
        pools_map.insert(listener.name.clone(), pool.clone());
        listener_addrs.insert(listener.name.clone(), listener.listen.clone());
        all_pools.push(pool.clone());
        let connect_timeout_ms = listener.connect_timeout_ms;
        let listen_addr = listener.listen.clone();
        
        let health_config = listener.health_check.clone();

        let metrics_clone = metrics.clone();
        let semaphore_clone = semaphore.clone();
        let cancel_token_clone = cancel_token.clone();
        let cancel_token_health = cancel_token.child_token();

        let healthy_threshold = listener.health_check.healthy_threshold;
        let unhealthy_threshold = listener.health_check.unhealthy_threshold;

        if health_config.enabled {
            health_tokens.insert(listener.name.clone(), cancel_token_health.clone());
            traffic_gateway::backend::health::start_health_check_task(pool.clone(), health_config, cancel_token_health);
        }

        tokio::spawn(async move {
            if let Err(e) = traffic_gateway::listener::run_server(
                &listen_addr,
                pool,
                connect_timeout_ms,
                healthy_threshold,
                unhealthy_threshold,
                metrics_clone,
                semaphore_clone,
                cancel_token_clone,
            )
            .await
            {
                tracing::error!("listener {} failed: {}", listener.name, e);
            }
        });
    }

    // Admin dashboard + control plane server. Mutating endpoints are disabled
    // unless FINGATE_ADMIN_TOKEN is set.
    let admin_token = std::env::var("FINGATE_ADMIN_TOKEN").unwrap_or_default();
    if admin_token.is_empty() {
        tracing::warn!("FINGATE_ADMIN_TOKEN not set: authenticated control-plane endpoints are disabled");
    }
    let is_l4_proxy = config.global.mode == "l4_proxy";
    let control_plane = Arc::new(
        traffic_gateway::admin::control::ControlPlaneState::new_for_runtime(
            &admin_token,
            is_l4_proxy,
            if is_l4_proxy { all_pools.len().max(1) as u64 } else { 0 },
        ),
    );
    traffic_gateway::admin::start_admin_server(
        config.global.admin_listen.clone(),
        metrics.clone(),
        pools_map.clone(),
        listener_addrs,
        start_time,
        cancel_token.clone(),
        control_plane.clone(),
    );

    // Phase C1: Unified lock-free Session Shield runtime mode when configured via `[global] mode = "session_shield"`
    if config.global.mode == "session_shield" {
        use traffic_gateway::risk::engine::{AccountRiskConfig, InstrumentRiskConfig, PreTradeRiskEngine};
        use traffic_gateway::shield::ingress::LockFreeSessionShieldServer;

        let mut risk = PreTradeRiskEngine::new();
        risk.register_account(AccountRiskConfig {
            account_id: "SHIELD_MAIN_ACC".to_string(),
            trading_group_id: 1,
            gross_credit_limit: 100_000_000_000,
            gcra_tau_ns: 1_000,
            gcra_burst_limit_ns: 1_000_000_000,
        });
        risk.register_instrument(
            1,
            InstrumentRiskConfig {
                max_order_qty: 10_000,
                max_order_notional: 1_000_000_000,
                price_collar_bps: 1000,
                reference_price: 95_000,
            },
        );
        let shield_listen = config.global.shield_listen.clone();
        let cp_shield = control_plane.clone();
        let cancel_shield = cancel_token.clone();
        tokio::spawn(async move {
            match LockFreeSessionShieldServer::bind(
                &shield_listen,
                "FG-PROD",
                risk,
                None,
                Some(cp_shield.clone()),
            )
            .await
            {
                Ok(server) => {
                    cp_shield.wal_synced_seq.store(1, Ordering::Release);
                    cp_shield.venue_connections_active.store(1, Ordering::Release);
                    tracing::info!("lock-free Session Shield listening on {}", server.local_addr);
                    tokio::select! {
                        _ = cancel_shield.cancelled() => server.shutdown(),
                        res = server.run() => {
                            if let Err(e) = res {
                                tracing::error!("Session Shield error: {}", e);
                            }
                        }
                    }
                }
                Err(e) => tracing::error!("failed to bind Session Shield on {}: {}", shield_listen, e),
            }
        });
    } else if config.global.mode == "singularity" {
        use traffic_gateway::frontier::entropy_sentinel::SentinelThresholds;
        use traffic_gateway::ipc::shm_channel::{FastStampedShmChannel, MappedShmChannel};
        use traffic_gateway::risk::engine::{
            AccountRiskConfig, IndiaFoInstrumentGuard, InstrumentRiskConfig, MwplBanBitset,
        };
        use traffic_gateway::shield::ingress::{
            SingularityExecutionMode, SingularityGatewayServer, SingularityServerOptions,
        };
        use traffic_gateway::singularity::{DailyPreOpenLogoutConfig, SingularityConfig};

        let rt_cfg = config.singularity.clone().unwrap_or_default();
        let mut sing_cfg = SingularityConfig::default_for_paths(
            &rt_cfg.wal_path,
            &rt_cfg.flight_recorder_path,
            rt_cfg.quorum_secret,
            &rt_cfg.policy_dsl,
        );
        sing_cfg.wal_sync_batches = rt_cfg.wal_sync_batches;
        sing_cfg.available_margin_usd = rt_cfg.available_margin_usd;
        sing_cfg.enable_resting_quote_stp = rt_cfg.enable_resting_quote_stp;
        sing_cfg.daily_preopen_logout = DailyPreOpenLogoutConfig {
            enabled: rt_cfg.daily_preopen_logout_enabled,
            cutoff_utc_secs_of_day: rt_cfg.daily_preopen_logout_utc_secs,
        };
        if !rt_cfg.mwpl_banned_symbol_ids.is_empty() {
            sing_cfg.mwpl_ban_list = Some(Arc::new(ArcSwap::from_pointee(
                MwplBanBitset::from_banned_symbols(1, &rt_cfg.mwpl_banned_symbol_ids),
            )));
        }
        if rt_cfg.enable_entropy_sentinel {
            sing_cfg.sentinel_thresholds = SentinelThresholds::default();
        }
        if !rt_cfg.accounts.is_empty() {
            sing_cfg.accounts = rt_cfg
                .accounts
                .iter()
                .map(|a| AccountRiskConfig {
                    account_id: a.account_id.clone(),
                    trading_group_id: a.trading_group_id,
                    gross_credit_limit: a.gross_credit_limit,
                    gcra_tau_ns: a.gcra_tau_ns,
                    gcra_burst_limit_ns: a.gcra_burst_limit_ns,
                })
                .collect();
        }
        if !rt_cfg.instruments.is_empty() {
            sing_cfg.instruments = rt_cfg
                .instruments
                .iter()
                .map(|i| {
                    (
                        i.symbol_id,
                        InstrumentRiskConfig {
                            max_order_qty: i.max_order_qty,
                            max_order_notional: i.max_order_notional,
                            price_collar_bps: i.price_collar_bps,
                            reference_price: i.reference_price,
                        },
                        None,
                    )
                })
                .collect();
            sing_cfg.india_fo_guards = rt_cfg
                .instruments
                .iter()
                .filter(|i| {
                    i.freeze_qty > 0
                        || i.lpp_band_bps > 0
                        || i.exec_range_min_price > 0
                        || i.exec_range_max_price > 0
                })
                .map(|i| {
                    (
                        i.symbol_id,
                        IndiaFoInstrumentGuard {
                            freeze_qty: i.freeze_qty,
                            allow_freeze_split: i.allow_freeze_split,
                            lpp_reference_price: i.lpp_reference_price,
                            lpp_band_bps: i.lpp_band_bps,
                            exec_range_min_price: i.exec_range_min_price,
                            exec_range_max_price: i.exec_range_max_price,
                        },
                    )
                })
                .collect();
        }

        let account_names: Vec<String> = sing_cfg
            .accounts
            .iter()
            .map(|a| a.account_id.clone())
            .collect();
        let symbols: Vec<(String, u32)> = if rt_cfg.instruments.is_empty() {
            vec![("BTC-USDT".to_string(), 1)]
        } else {
            rt_cfg
                .instruments
                .iter()
                .map(|i| (i.symbol.clone(), i.symbol_id))
                .collect()
        };

        let execution_mode = if rt_cfg.execution_mode == "venue_tcp" {
            let venue_addr = rt_cfg
                .venue_addr
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("singularity.venue_addr required for venue_tcp"))?
                .parse()?;
            let drop_copy_addr = match rt_cfg.drop_copy_addr.as_deref() {
                Some(s) => Some(s.parse()?),
                None => None,
            };
            SingularityExecutionMode::VenueTcp {
                venue_addr,
                drop_copy_addr,
                sender_comp_id: rt_cfg.sender_comp_id.clone(),
                target_comp_id: rt_cfg.target_comp_id.clone(),
            }
        } else {
            SingularityExecutionMode::LocalSim
        };

        let server_opts = SingularityServerOptions {
            gateway_prefix: "FG-SING".to_string(),
            enable_full_crypto_commit: rt_cfg.enable_full_crypto_commit,
            execution_mode,
            account_names,
            symbols,
        };

        let shield_listen = config.global.shield_listen.clone();
        let cp_sing = control_plane.clone();
        let cancel_sing = cancel_token.clone();
        let shm_paths = rt_cfg.shm_channels.clone();
        let stamped_paths = rt_cfg.stamped_shm_channels.clone();

        tokio::spawn(async move {
            match SingularityGatewayServer::bind(&shield_listen, sing_cfg, server_opts, cp_sing)
                .await
            {
                Ok(server) => {
                    for (idx, path) in shm_paths.iter().enumerate() {
                        match MappedShmChannel::create(path, (idx + 1) as u16) {
                            Ok(ch) => {
                                if let Err(e) = server.attach_shm_channel(Arc::new(ch)) {
                                    tracing::error!("failed to attach SHM '{}': {}", path, e);
                                }
                            }
                            Err(e) => tracing::error!("failed to create SHM '{}': {}", path, e),
                        }
                    }
                    for (idx, path) in stamped_paths.iter().enumerate() {
                        match FastStampedShmChannel::create(path, (idx + 1) as u16) {
                            Ok(ch) => {
                                if let Err(e) = server.attach_stamped_shm_channel(Arc::new(ch)) {
                                    tracing::error!("failed to attach stamped SHM '{}': {}", path, e);
                                }
                            }
                            Err(e) => {
                                tracing::error!("failed to create stamped SHM '{}': {}", path, e)
                            }
                        }
                    }
                    tracing::info!(
                        "12-stage Singularity Gateway live on {} (M-of-N quorum provisioned)",
                        server.local_addr
                    );
                    tokio::select! {
                        _ = cancel_sing.cancelled() => server.shutdown(),
                        res = server.run() => {
                            if let Err(e) = res {
                                tracing::error!("Singularity Gateway error: {}", e);
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(
                        "failed to start Singularity Gateway on {}: {}",
                        shield_listen,
                        e
                    );
                }
            }
        });
    }

    // SIGHUP handler for config hot-reload
    let pools_for_reload = pools_map.clone();
    let health_tokens_reload = Arc::new(tokio::sync::Mutex::new(health_tokens));
    let cancel_token_for_reload = cancel_token.clone();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sig = match signal(SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("failed to register SIGHUP handler: {}", e);
                return;
            }
        };
        loop {
            sig.recv().await;
            tracing::info!("SIGHUP received — reloading config...");
            let mut tokens = health_tokens_reload.lock().await;
            reload::reload_config(
                &config_path,
                &pools_for_reload,
                &mut tokens,
                &cancel_token_for_reload,
            );
        }
    });

    let metrics_clone = metrics.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        let start_time = std::time::Instant::now();
        let mut last_tick = std::time::Instant::now();
        let mut last_total = 0;

        loop {
            interval.tick().await;
            let now = std::time::Instant::now();
            let elapsed_secs = (now - last_tick).as_secs().max(1);
            let uptime_secs = (now - start_time).as_secs();

            let active = metrics_clone.active_connections.load(Ordering::Relaxed);
            let total = metrics_clone.total_connections.load(Ordering::Relaxed);
            let peak = metrics_clone.peak_active_connections.load(Ordering::Relaxed);
            let errors = metrics_clone.connection_errors.load(Ordering::Relaxed);
            let rx = metrics_clone.bytes_rx.load(Ordering::Relaxed);
            let tx = metrics_clone.bytes_tx.load(Ordering::Relaxed);
            let latency_us = metrics_clone.backend_connect_latency_us.load(Ordering::Relaxed);

            let cps = (total.saturating_sub(last_total)) / elapsed_secs;

            last_tick = now;
            last_total = total;

            tracing::info!(
                "metrics [UP {}s]: active={}, peak={}, total={}, CPS={}/s, rx={}B, tx={}B, total_lat={}us, errors={}",
                uptime_secs, active, peak, total, cps, rx, tx, latency_us, errors
            );

            for pool in &all_pools {
                let current_pool = pool.load();
                let instances = current_pool.instances();
                let total_inst = instances.len();
                let healthy_inst = instances.iter().filter(|i| i.is_healthy()).count();
                
                let mut inst_status = String::new();
                for inst in instances {
                    let port = inst.address().port();
                    if inst.is_healthy() {
                        inst_status.push_str(&format!(" {}(H conns={} served={})", port, inst.active_connections(), inst.total_served()));
                    } else {
                        inst_status.push_str(&format!(" {}(DOWN)", port));
                    }
                }
                
                tracing::info!(
                    "pool[{}]: {}/{} healthy |{}",
                    current_pool.name(), healthy_inst, total_inst, inst_status
                );
            }
        }
    });

    cancel_token.cancelled().await;
    tracing::info!("gateway shut down gracefully");

    Ok(())
}
