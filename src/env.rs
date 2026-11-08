use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Core abstraction for system side-effects (time, entropy, sleeping, platform identification).
/// Enables zero-non-determinism Simulation Testing (DST), replay, and benchmark isolation.
pub trait Env: Send + Sync + 'static {
    /// Monotonic clock timestamp in nanoseconds since an arbitrary anchor or boot time.
    fn now_nanos(&self) -> u64;

    /// Standard library `Instant` for direct duration calculations.
    fn now_instant(&self) -> Instant;

    /// Asynchronous sleep / yield function.
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Pseudo-random number generator (64-bit integer output).
    fn next_u64(&self) -> u64;

    /// Reference platform identifier ("REF-DEV" vs "REF-PROD").
    fn platform_tag(&self) -> &'static str;
}

/// Real environment executing on host hardware using standard OS APIs and Tokio runtime.
#[derive(Debug, Clone)]
pub struct RealEnv {
    start_instant: Instant,
}

impl RealEnv {
    pub fn new() -> Self {
        Self {
            start_instant: Instant::now(),
        }
    }
}

impl Default for RealEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl Env for RealEnv {
    fn now_nanos(&self) -> u64 {
        self.start_instant.elapsed().as_nanos() as u64
    }

    fn now_instant(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(tokio::time::sleep(duration))
    }

    fn next_u64(&self) -> u64 {
        rand::random()
    }

    fn platform_tag(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "REF-DEV (Apple Silicon / Mac Laptop)"
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            "REF-PROD (Linux x86_64 HFT Platform)"
        }
        #[cfg(not(any(target_os = "macos", all(target_os = "linux", target_arch = "x86_64"))))]
        {
            "REF-DEV (Generic Host)"
        }
    }
}

/// Deterministic Simulation Environment with controllable virtual clock and seedable PRNG.
pub struct SimEnv {
    current_nanos: AtomicU64,
    rng: Mutex<rand::rngs::StdRng>,
    start_instant: Instant,
}

impl SimEnv {
    pub fn new(seed: u64) -> Self {
        use rand::SeedableRng;
        Self {
            current_nanos: AtomicU64::new(0),
            rng: Mutex::new(rand::rngs::StdRng::seed_from_u64(seed)),
            start_instant: Instant::now(),
        }
    }

    /// Advance virtual clock by given nanoseconds.
    pub fn advance_nanos(&self, nanos: u64) {
        self.current_nanos.fetch_add(nanos, Ordering::Relaxed);
    }

    /// Set virtual clock to absolute nanosecond timestamp.
    pub fn set_nanos(&self, nanos: u64) {
        self.current_nanos.store(nanos, Ordering::Relaxed);
    }
}

impl Env for SimEnv {
    fn now_nanos(&self) -> u64 {
        self.current_nanos.load(Ordering::Relaxed)
    }

    fn now_instant(&self) -> Instant {
        let nanos = self.now_nanos();
        self.start_instant + Duration::from_nanos(nanos)
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        // In SimEnv, sleep immediately advances virtual clock and resolves
        self.advance_nanos(duration.as_nanos() as u64);
        Box::pin(async move {})
    }

    fn next_u64(&self) -> u64 {
        use rand::RngCore;
        let mut guard = self.rng.lock().unwrap();
        guard.next_u64()
    }

    fn platform_tag(&self) -> &'static str {
        "SIM-ENV (Deterministic Simulation)"
    }
}
