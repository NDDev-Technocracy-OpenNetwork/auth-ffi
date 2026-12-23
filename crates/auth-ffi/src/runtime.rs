//! Single lazily-initialized library-owned background Tokio + reqwest runtime
//! with explicit `rustls` + `aws-lc-rs` TLS, deterministic thread join on last close,
//! ETag/304 handling, bounded streaming, jittered early refresh, and backoff.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use http::{HeaderValue, StatusCode};
use reqwest::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio::sync::{Notify, oneshot, watch};

use crate::policy::Policy;
use crate::verifier::{KeysetSnapshot, KeysetState};
use crate::{OXI_AUTH_VERIFY_STATUS_INTERNAL, OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT};

const MAX_ETAG_LEN: usize = 256;
/// Shortest pause after the first, second, ... failure in a row, from the contract.
const PAUSES_AFTER_FAILURE_SECS: [u64; 6] = [1, 2, 4, 8, 16, 30];

struct ActiveWorker {
    creator_pid: u32,
    active_handles: usize,
    rt_handle: tokio::runtime::Handle,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<JoinHandle<()>>,
}

static SHARED_RUNTIME: OnceLock<Mutex<Option<ActiveWorker>>> = OnceLock::new();

fn shared_runtime_slot() -> &'static Mutex<Option<ActiveWorker>> {
    SHARED_RUNTIME.get_or_init(|| Mutex::new(None))
}

/// Validates and constructs an explicit `aws-lc-rs` `reqwest::Client` for a policy.
///
/// Called synchronously during `oxi_auth_verify_v1_open` so invalid custom root CA PEMs
/// fail immediately with `INVALID_ARGUMENT` before spawning any background task.
pub(crate) fn build_https_client(policy: &Policy) -> Result<reqwest::Client, i32> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = &policy.tls_ca_pem {
        let mut loaded = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = cert_res.map_err(|_| OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT)?;
            roots
                .add(cert)
                .map_err(|_| OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT)?;
            loaded += 1;
        }
        if loaded == 0 {
            return Err(OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT);
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let provider = Arc::new(aws_lc_rs::default_provider());
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| OXI_AUTH_VERIFY_STATUS_INTERNAL)?
        .with_root_certificates(roots)
        .with_no_client_auth();

    reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_millis(policy.http_connect_timeout_ms))
        .timeout(Duration::from_millis(policy.http_read_timeout_ms))
        .user_agent(concat!("oxi-auth-ffi/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| OXI_AUTH_VERIFY_STATUS_INTERNAL)
}

/// Acquires a reference to the shared background worker thread, lazily starting
/// it on the first URI-enabled verifier handle.
fn acquire_runtime() -> Result<tokio::runtime::Handle, i32> {
    let current_pid = std::process::id();
    let mut guard = shared_runtime_slot()
        .lock()
        .map_err(|_| OXI_AUTH_VERIFY_STATUS_INTERNAL)?;

    if let Some(worker) = guard.as_mut() {
        if worker.creator_pid != current_pid {
            return Err(OXI_AUTH_VERIFY_STATUS_INTERNAL);
        }
        worker.active_handles += 1;
        return Ok(worker.rt_handle.clone());
    }

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<tokio::runtime::Handle, ()>>(1);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let join_handle = std::thread::Builder::new()
        .name("oxi-auth-net".to_owned())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = ready_tx.send(Err(()));
                return;
            };
            let handle = rt.handle().clone();
            if ready_tx.send(Ok(handle)).is_err() {
                return;
            }
            rt.block_on(async {
                let _ = shutdown_rx.await;
            });
            // Drop runtime cleanly inside worker thread so all I/O drivers close before join.
            drop(rt);
        })
        .map_err(|_| OXI_AUTH_VERIFY_STATUS_INTERNAL)?;

    let Ok(Ok(rt_handle)) = ready_rx.recv() else {
        let _ = join_handle.join();
        return Err(OXI_AUTH_VERIFY_STATUS_INTERNAL);
    };

    *guard = Some(ActiveWorker {
        creator_pid: current_pid,
        active_handles: 1,
        rt_handle: rt_handle.clone(),
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    });

    Ok(rt_handle)
}

/// Releases one handle's claim on the shared background worker. When the last
/// URI-enabled handle closes, deterministically shuts down and joins the OS thread.
fn release_runtime() {
    let to_shutdown = {
        let Ok(mut guard) = shared_runtime_slot().lock() else {
            return;
        };
        let current_pid = std::process::id();
        match guard.as_mut() {
            Some(worker) if worker.creator_pid == current_pid => {
                worker.active_handles = worker.active_handles.saturating_sub(1);
                if worker.active_handles == 0 {
                    guard.take()
                } else {
                    None
                }
            }
            _ => None,
        }
    };

    if let Some(mut worker) = to_shutdown {
        if let Some(tx) = worker.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(jh) = worker.join_handle.take() {
            let _ = jh.join();
        }
    }
}

/// Per-handle background refresh control handle.
pub(crate) struct NetTaskControl {
    cancel_tx: watch::Sender<bool>,
    refresh_pending: Arc<AtomicBool>,
    refresh_notify: Arc<Notify>,
    done: Arc<(Mutex<bool>, Condvar)>,
    released: AtomicBool,
}

impl NetTaskControl {
    /// Spawns one coalescing background JWKS refresh loop for the handle on the
    /// shared library-owned Tokio runtime.
    pub(crate) fn spawn(
        policy: Policy,
        jwks_uri: String,
        client: reqwest::Client,
        state: Arc<ArcSwap<KeysetState>>,
    ) -> Result<Self, i32> {
        let rt_handle = acquire_runtime()?;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let refresh_pending = Arc::new(AtomicBool::new(false));
        let refresh_notify = Arc::new(Notify::new());
        let done = Arc::new((Mutex::new(false), Condvar::new()));

        let loop_ctx = RefreshLoopContext {
            policy,
            jwks_uri,
            client,
            state,
            cancel_rx,
            refresh_pending: Arc::clone(&refresh_pending),
            refresh_notify: Arc::clone(&refresh_notify),
            done: Arc::clone(&done),
        };

        rt_handle.spawn(run_refresh_loop(loop_ctx));

        Ok(Self {
            cancel_tx,
            refresh_pending,
            refresh_notify,
            done,
            released: AtomicBool::new(false),
        })
    }

    /// Non-blockingly requests a coalesced refresh. Multiple concurrent calls
    /// collapse into a single in-flight/queued refresh cycle.
    pub(crate) fn trigger_refresh(&self) {
        if !self.refresh_pending.swap(true, Ordering::AcqRel) {
            self.refresh_notify.notify_one();
        }
    }

    /// Cancels the background task, waits deterministically for it to exit, and
    /// releases the shared runtime reference (joining the OS thread if last handle).
    pub(crate) fn cancel_and_drain(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.cancel_tx.send(true);
        self.refresh_notify.notify_waiters();

        let (lock, cvar) = &*self.done;
        if let Ok(mut finished) = lock.lock() {
            while !*finished {
                match cvar.wait(finished) {
                    Ok(g) => finished = g,
                    Err(_) => break,
                }
            }
        }

        release_runtime();
    }
}

impl Drop for NetTaskControl {
    fn drop(&mut self) {
        self.cancel_and_drain();
    }
}

#[cfg(test)]
pub(crate) fn active_worker_handles() -> usize {
    shared_runtime_slot()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|w| w.active_handles))
        .unwrap_or(0)
}

struct DoneGuard {
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
}

struct RefreshLoopContext {
    policy: Policy,
    jwks_uri: String,
    client: reqwest::Client,
    state: Arc<ArcSwap<KeysetState>>,
    cancel_rx: watch::Receiver<bool>,
    refresh_pending: Arc<AtomicBool>,
    refresh_notify: Arc<Notify>,
    done: Arc<(Mutex<bool>, Condvar)>,
}

async fn run_refresh_loop(mut ctx: RefreshLoopContext) {
    let _guard = DoneGuard {
        done: Arc::clone(&ctx.done),
    };

    let mut consecutive_failures: u32 = 0;
    // Different in every process, so that many servers do not ask for keys at the same moment.
    let mut fetch_seq = RandomState::new().build_hasher().finish();

    // If starting cold (no static JWKS), fetch immediately; otherwise schedule early refresh.
    let mut next_wake: Instant = match ctx.state.load().as_ref() {
        KeysetState::Cold => Instant::now(),
        KeysetState::Ready(snap) => snap.soft_refresh_at.unwrap_or_else(|| {
            Instant::now() + jittered_refresh_delay(ctx.policy.jwks_refresh_interval_secs, 0)
        }),
    };

    loop {
        if *ctx.cancel_rx.borrow() {
            break;
        }

        let now = Instant::now();
        let triggered = ctx.refresh_pending.swap(false, Ordering::AcqRel);
        if !triggered && now < next_wake {
            let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(next_wake));
            tokio::select! {
                biased;
                res = ctx.cancel_rx.changed() => {
                    if res.is_err() || *ctx.cancel_rx.borrow() {
                        break;
                    }
                }
                () = ctx.refresh_notify.notified() => {
                    // Coalesced refresh requested; clear flag and execute immediately.
                    ctx.refresh_pending.store(false, Ordering::Release);
                }
                () = sleep => {}
            }
            if *ctx.cancel_rx.borrow() {
                break;
            }
        }

        fetch_seq = fetch_seq.wrapping_add(1);
        let outcome = tokio::select! {
            biased;
            res = ctx.cancel_rx.changed() => {
                if res.is_err() || *ctx.cancel_rx.borrow() {
                    break;
                }
                continue;
            }
            res = fetch_once(&ctx.client, &ctx.jwks_uri, &ctx.policy, &ctx.state, fetch_seq) => res,
        };

        if let Ok(next_soft_refresh) = outcome {
            consecutive_failures = 0;
            next_wake = next_soft_refresh;
        } else {
            consecutive_failures = consecutive_failures.saturating_add(1);
            let now = Instant::now();
            // An extra download failed while the keys are still fresh: keep the old schedule.
            let planned = match ctx.state.load().as_ref() {
                KeysetState::Ready(snap) => snap.soft_refresh_at.filter(|planned| *planned > now),
                KeysetState::Cold => None,
            };
            next_wake = planned
                .unwrap_or_else(|| now + pause_after_failure(consecutive_failures, fetch_seq));
        }
    }
}

async fn fetch_once(
    client: &reqwest::Client,
    uri: &str,
    policy: &Policy,
    state: &Arc<ArcSwap<KeysetState>>,
    seed: u64,
) -> Result<Instant, ()> {
    let current_state = state.load();
    let existing_etag = match current_state.as_ref() {
        KeysetState::Ready(snap) => snap.etag.clone(),
        KeysetState::Cold => None,
    };

    let mut req = client.get(uri);
    if let Some(etag) = &existing_etag {
        if let Ok(val) = HeaderValue::from_str(etag) {
            req = req.header(IF_NONE_MATCH, val);
        }
    }

    let mut resp = req.send().await.map_err(|_| ())?;
    let status = resp.status();

    let cache_max_age = resp
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_cache_control_max_age);

    let effective_refresh_secs = compute_effective_refresh_secs(
        policy.jwks_refresh_interval_secs,
        cache_max_age,
    );
    let now = Instant::now();
    let soft_refresh_at = now + jittered_refresh_delay(effective_refresh_secs, seed);
    let hard_expire_at = now + Duration::from_secs(policy.jwks_hard_ttl_secs);

    if status == StatusCode::NOT_MODIFIED {
        // 304 is only valid when we already hold a validated snapshot.
        let KeysetState::Ready(prev) = current_state.as_ref() else {
            return Err(());
        };
        let updated_etag = extract_etag(resp.headers()).or_else(|| prev.etag.clone());
        let refreshed = Arc::new(KeysetSnapshot {
            jwks: prev.jwks.clone(),
            etag: updated_etag,
            soft_refresh_at: Some(soft_refresh_at),
            hard_expire_at: Some(hard_expire_at),
        });
        state.store(Arc::new(KeysetState::Ready(refreshed)));
        return Ok(soft_refresh_at);
    }

    if status != StatusCode::OK {
        return Err(());
    }

    // Stream response body with strict byte cap to bound memory against oversized payloads.
    if let Some(cl) = resp.content_length() {
        if cl > policy.max_jwks_bytes as u64 {
            return Err(());
        }
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| ())? {
        if body.len().saturating_add(chunk.len()) > policy.max_jwks_bytes {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }

    let parsed_jwks = policy.read_jwks(&body).ok_or(())?;

    // Reject regressing or conflicting generations if an active snapshot already exists.
    if let KeysetState::Ready(prev) = current_state.as_ref() {
        if !prev.jwks.may_be_replaced_by(&parsed_jwks) {
            return Err(());
        }
    }

    let etag = extract_etag(resp.headers());
    let next_snap = Arc::new(KeysetSnapshot {
        jwks: parsed_jwks,
        etag,
        soft_refresh_at: Some(soft_refresh_at),
        hard_expire_at: Some(hard_expire_at),
    });
    state.store(Arc::new(KeysetState::Ready(next_snap)));
    Ok(soft_refresh_at)
}

fn extract_etag(headers: &http::HeaderMap) -> Option<String> {
    let raw = headers.get(ETAG)?.to_str().ok()?.trim();
    if raw.is_empty()
        || raw.len() > MAX_ETAG_LEN
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    Some(raw.to_owned())
}

fn parse_cache_control_max_age(header: &str) -> Option<u64> {
    for directive in header.split(',') {
        let trimmed = directive.trim();
        if let Some(rest) = trimmed.strip_prefix("max-age=") {
            let digits = rest.trim_matches('"');
            if let Ok(secs) = digits.parse::<u64>() {
                return Some(secs);
            }
        }
    }
    None
}

fn compute_effective_refresh_secs(policy_interval: u64, cache_max_age: Option<u64>) -> u64 {
    let floor = policy_interval.clamp(1, 5);
    match cache_max_age {
        Some(cc) => cc.clamp(floor, policy_interval),
        None => policy_interval,
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Computes a jittered early refresh delay in `[75%, 85%]` of `interval_secs`.
fn jittered_refresh_delay(interval_secs: u64, seed: u64) -> Duration {
    let base_ms = interval_secs.saturating_mul(1000);
    let pct_bps = 7500 + (splitmix64(seed) % 1001); // 75.00%..=85.00%
    let jittered_ms = base_ms.saturating_mul(pct_bps) / 10_000;
    Duration::from_millis(jittered_ms.max(250))
}

/// The pause after a failed download, with a random part of up to 20 percent.
fn pause_after_failure(consecutive_failures: u32, seed: u64) -> Duration {
    let last = PAUSES_AFTER_FAILURE_SECS.len() - 1;
    let index = usize::try_from(consecutive_failures.saturating_sub(1)).map_or(last, |n| n.min(last));
    let per_mille = 1000 + splitmix64(seed ^ 0xA5A5_5A5A) % 201;
    Duration::from_millis(PAUSES_AFTER_FAILURE_SECS[index] * per_mille)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_after_failures_are_never_shorter_than_in_the_contract() {
        let shortest = [1, 2, 4, 8, 16, 30, 30, 30];
        for (failures, seconds) in (1u32..).zip(shortest) {
            for seed in 0..1000 {
                let pause = pause_after_failure(failures, seed);
                assert!(pause >= Duration::from_secs(seconds));
                assert!(pause <= Duration::from_secs(seconds).mul_f64(1.2));
            }
        }
        assert!(pause_after_failure(u32::MAX, 0) >= Duration::from_secs(30));
    }

    #[test]
    fn dropped_cancel_tx_exits_refresh_loop_without_spinning() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test tokio rt");

        rt.block_on(async {
            let policy = Policy::from_json(
                br#"{"issuer":"https://issuer.example.test","audience":"https://api.example.test","allowed_principal_kinds":["interactive"],"jwks_uri":"https://127.0.0.1:1/jwks.json","jwks_refresh_interval_secs":60,"jwks_hard_ttl_secs":120}"#,
            )
            .expect("valid policy");
            let client = build_https_client(&policy).expect("build client");
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let done = Arc::new((Mutex::new(false), Condvar::new()));

            let ctx = RefreshLoopContext {
                policy,
                jwks_uri: "https://127.0.0.1:1/jwks.json".to_owned(),
                client,
                state: Arc::new(ArcSwap::from_pointee(KeysetState::Cold)),
                cancel_rx,
                refresh_pending: Arc::new(AtomicBool::new(false)),
                refresh_notify: Arc::new(Notify::new()),
                done: Arc::clone(&done),
            };

            let task = tokio::spawn(run_refresh_loop(ctx));
            // Drop sender without sending `true`; loop must break cleanly instead of spinning.
            drop(cancel_tx);

            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("refresh loop must exit promptly when cancel_tx is dropped")
                .expect("refresh loop task must not panic");

            let finished = *done.0.lock().expect("done lock");
            assert!(finished, "DoneGuard must mark refresh loop finished");
        });
    }
}
