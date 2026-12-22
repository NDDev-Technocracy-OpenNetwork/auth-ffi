//! Lock-free local verifier entry backed by atomic immutable JWKS snapshots.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use nddev_auth_verifier_core::{AccessToken, KeySet, Reason, verify_access_token};
use serde::Serialize;

use crate::policy::Policy;
use crate::runtime::{NetTaskControl, build_https_client};
use crate::{
    NDDEV_AUTH_STATUS_INTERNAL, NDDEV_AUTH_STATUS_INVALID_HANDLE, NDDEV_AUTH_STATUS_INVALID_TOKEN,
    NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE, NDDEV_AUTH_STATUS_OK,
};

/// Version of the answer of `nddev_auth_v1_verify`.
const ANSWER_SCHEMA_VERSION: u32 = 2;

/// Why there is no answer: a status, and the reason if the token was refused.
pub(crate) type Failure = (i32, Option<Reason>);

#[derive(Serialize)]
struct Answer {
    schema_version: u32,
    #[serde(flatten)]
    caller: AccessToken,
}

/// Immutable validated JWKS snapshot with monotonic refresh and hard-expiry deadlines.
pub(crate) struct KeysetSnapshot {
    pub(crate) jwks: KeySet,
    pub(crate) etag: Option<String>,
    pub(crate) soft_refresh_at: Option<Instant>,
    pub(crate) hard_expire_at: Option<Instant>,
}

/// Atomic state of a verifier's active JWKS cache.
pub(crate) enum KeysetState {
    /// No JWKS snapshot has been loaded yet.
    Cold,
    /// A validated JWKS snapshot is available for local verification.
    Ready(Arc<KeysetSnapshot>),
}

/// Process-local verifier instance referenced by an opaque handle.
pub(crate) struct VerifierEntry {
    policy: Policy,
    state: Arc<ArcSwap<KeysetState>>,
    closed: AtomicBool,
    epoch: Instant,
    /// Milliseconds since `epoch` of the last unknown-kid refresh trigger (0 = never).
    last_unknown_kid_trigger_ms: AtomicU64,
    net_task: Option<NetTaskControl>,
}

impl VerifierEntry {
    /// Constructs a new verifier entry from a validated policy.
    ///
    /// When `policy.jwks_uri` is `None` (offline static JWKS mode), zero background
    /// threads and zero Tokio/TLS resources are allocated.
    pub(crate) fn open(policy: Policy) -> Result<Arc<Self>, i32> {
        let now = Instant::now();
        let initial_state = match &policy.static_jwks {
            Some(jwks) => {
                let (soft_refresh_at, hard_expire_at) = if policy.jwks_uri.is_some() {
                    (
                        Some(now + Duration::from_secs(policy.jwks_refresh_interval_secs)),
                        Some(now + Duration::from_secs(policy.jwks_hard_ttl_secs)),
                    )
                } else {
                    (None, None)
                };
                KeysetState::Ready(Arc::new(KeysetSnapshot {
                    jwks: jwks.clone(),
                    etag: None,
                    soft_refresh_at,
                    hard_expire_at,
                }))
            }
            None => KeysetState::Cold,
        };

        let state = Arc::new(ArcSwap::from_pointee(initial_state));

        let net_task = if let Some(uri) = policy.jwks_uri.clone() {
            let client = build_https_client(&policy)?;
            Some(NetTaskControl::spawn(
                policy.clone(),
                uri,
                client,
                Arc::clone(&state),
            )?)
        } else {
            None
        };

        Ok(Arc::new(Self {
            policy,
            state,
            closed: AtomicBool::new(false),
            epoch: now,
            last_unknown_kid_trigger_ms: AtomicU64::new(0),
            net_task,
        }))
    }

    /// Enqueues or coalesces a background JWKS refresh without blocking on network I/O.
    pub(crate) fn trigger_refresh(&self) -> i32 {
        if self.closed.load(Ordering::Acquire) {
            return NDDEV_AUTH_STATUS_INVALID_HANDLE;
        }
        if let Some(net) = &self.net_task {
            net.trigger_refresh();
        }
        NDDEV_AUTH_STATUS_OK
    }

    /// Performs 100% local, lock-free JWT verification against the atomic JWKS snapshot.
    pub(crate) fn verify(&self, jwt: &[u8]) -> Result<Vec<u8>, Failure> {
        if self.closed.load(Ordering::Acquire) {
            return Err((NDDEV_AUTH_STATUS_INVALID_HANDLE, None));
        }

        let guard = self.state.load();
        let snap = match guard.as_ref() {
            KeysetState::Cold => {
                if let Some(net) = &self.net_task {
                    net.trigger_refresh();
                }
                return Err((NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE, None));
            }
            KeysetState::Ready(snap) => snap,
        };

        let now_mono = Instant::now();
        if snap.hard_expire_at.is_some_and(|exp| now_mono >= exp) {
            if let Some(net) = &self.net_task {
                net.trigger_refresh();
            }
            return Err((NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE, None));
        }

        if snap.soft_refresh_at.is_some_and(|soft| now_mono >= soft) {
            if let Some(net) = &self.net_task {
                net.trigger_refresh();
            }
        }

        let internal = (NDDEV_AUTH_STATUS_INTERNAL, None);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| internal)?;
        let now = i64::try_from(now.as_secs()).map_err(|_| internal)?;

        match verify_access_token(jwt, &self.policy.access, |kid| snap.jwks.get(kid), now) {
            Ok(caller) => serde_json::to_vec(&Answer {
                schema_version: ANSWER_SCHEMA_VERSION,
                caller,
            })
            .map_err(|_| internal),
            Err(refused) => {
                if refused.reason() == Reason::KeyUnknown {
                    self.maybe_trigger_unknown_kid_refresh(now_mono);
                }
                Err((NDDEV_AUTH_STATUS_INVALID_TOKEN, Some(refused.reason())))
            }
        }
    }

    /// Marks this handle closed, cancels background refresh, and drains cleanly.
    pub(crate) fn close_and_drain(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(net) = &self.net_task {
            net.cancel_and_drain();
        }
    }

    /// Rate-limited, lock-free unknown-kid refresh trigger.
    fn maybe_trigger_unknown_kid_refresh(&self, now_mono: Instant) {
        let Some(net) = &self.net_task else {
            return;
        };
        let elapsed_ms = u64::try_from(now_mono.saturating_duration_since(self.epoch).as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let cooldown_ms = self
            .policy
            .unknown_kid_refresh_cooldown_secs
            .saturating_mul(1000);

        let mut prev = self.last_unknown_kid_trigger_ms.load(Ordering::Relaxed);
        loop {
            if prev != 0 && elapsed_ms.saturating_sub(prev) < cooldown_ms {
                return;
            }
            match self.last_unknown_kid_trigger_ms.compare_exchange_weak(
                prev,
                elapsed_ms,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    net.trigger_refresh();
                    return;
                }
                Err(actual) => prev = actual,
            }
        }
    }
}
