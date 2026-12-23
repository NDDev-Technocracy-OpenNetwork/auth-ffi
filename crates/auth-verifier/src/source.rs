//! The current keys and when to load new ones: the section "Loading keys" of the contract.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use oxi_auth_verify_core::KeySet;
use thiserror::Error;
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

use crate::fetch::Fetch;

/// Older keys still work, but new ones are loaded.
const REFRESH_AFTER: Duration = Duration::from_secs(300);
/// Older keys do not work any more.
const USABLE_FOR: Duration = Duration::from_secs(3600);
/// How often an unknown key id may start a load: anybody can invent one.
const UNKNOWN_KEY_PAUSE: Duration = Duration::from_secs(30);
/// Also the longest time a caller may wait, because it waits for one load.
const LOAD_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest pause after failures, without its random part.
const MAX_PAUSE_SECS: u64 = 30;

/// There are no usable keys, so nothing is known about the token. Answer with HTTP 503, not 401.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the keys for access tokens are unavailable")]
pub struct KeysUnavailable;

/// Holds the keys and loads new ones, one load at a time. It has no task of its own: tokens that
/// arrive start the loads.
pub(crate) struct KeySource<F> {
    fetch: F,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The keys and the time when their load began.
    keys: Option<(Arc<KeySet>, Instant)>,
    finished_at: Option<Instant>,
    failures: u32,
    pause: Duration,
    /// Closed when the load is over, even if its task was dropped.
    loading: Option<watch::Receiver<()>>,
}

impl State {
    fn keys_younger_than(&self, age: Duration) -> Option<Arc<KeySet>> {
        self.keys
            .as_ref()
            .filter(|(_, loaded_at)| loaded_at.elapsed() < age)
            .map(|(keys, _)| Arc::clone(keys))
    }

    fn running_load(&self) -> Option<watch::Receiver<()>> {
        self.loading
            .clone()
            .filter(|loading| loading.has_changed().is_ok())
    }
}

impl<F: Fetch> KeySource<F> {
    pub(crate) fn new(fetch: F) -> Self {
        Self {
            fetch,
            state: Mutex::default(),
        }
    }

    /// The keys at once if there are usable ones. Otherwise it waits for one load.
    pub(crate) async fn current(self: &Arc<Self>) -> Result<Arc<KeySet>, KeysUnavailable> {
        let loading = {
            let mut state = self.state();
            if state.keys_younger_than(REFRESH_AFTER).is_none() {
                let pause = state.pause;
                self.start_load(&mut state, pause);
            }
            if let Some(keys) = state.keys_younger_than(USABLE_FOR) {
                return Ok(keys);
            }
            state.running_load()
        };
        if let Some(mut loading) = loading {
            // Nothing is ever sent: this returns when the load closes the channel.
            let _ = loading.changed().await;
        }
        self.state()
            .keys_younger_than(USABLE_FOR)
            .ok_or(KeysUnavailable)
    }

    /// A token named a key that is not in the set. New keys are loaded on the side.
    pub(crate) fn key_is_unknown(self: &Arc<Self>) {
        self.start_load(&mut self.state(), UNKNOWN_KEY_PAUSE);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Every change under the lock is complete, so a panic elsewhere leaves nothing half done.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn start_load(self: &Arc<Self>, state: &mut State, pause: Duration) {
        let required_pause = pause.max(state.pause);
        let is_too_early = state
            .finished_at
            .is_some_and(|at| at.elapsed() < required_pause);
        if is_too_early || state.running_load().is_some() {
            return;
        }
        let (done, loading) = watch::channel(());
        state.loading = Some(loading);
        // A task of its own: a caller that gives up must not stop the load others wait for.
        let source = Arc::clone(self);
        tokio::spawn(async move {
            source.load().await;
            drop(done);
        });
    }

    async fn load(&self) {
        let started_at = Instant::now();
        let next = match timeout(LOAD_TIMEOUT, self.fetch.fetch()).await {
            Ok(Ok(text)) => KeySet::from_json(&text).map_err(|refused| refused.to_string()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("no answer in time".to_owned()),
        };

        let mut state = self.state();
        let next = next.and_then(|next| match &state.keys {
            Some((current, _)) if !current.may_be_replaced_by(&next) => {
                Err("the set is older than the current one".to_owned())
            }
            _ => Ok(next),
        });
        state.finished_at = Some(Instant::now());
        match next {
            Ok(next) => {
                state.keys = Some((Arc::new(next), started_at));
                state.failures = 0;
                state.pause = Duration::ZERO;
            }
            Err(problem) => {
                state.failures = state.failures.saturating_add(1);
                state.pause = pause_after(state.failures);
                drop(state);
                tracing::warn!(
                    name: "access_keys_not_loaded",
                    target: "oxi_auth_verify.keys",
                    error_category = "upstream",
                    "the keys for access tokens were not loaded: {problem}"
                );
            }
        }
    }
}

/// At least 1, 2, 4, 8, 16 and then 30 seconds. The random part of up to 20 percent keeps many
/// verifiers from coming at the same moment.
fn pause_after(failures: u32) -> Duration {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seconds = (1u64 << failures.saturating_sub(1).min(5)).min(MAX_PAUSE_SECS);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let bits = hasher.finish();
    #[allow(clippy::cast_precision_loss)]
    let jitter = ((bits >> 11) as f64) / ((1u64 << 53) as f64) / 5.0;
    Duration::from_secs(seconds).mul_f64(1.0 + jitter)
}

#[cfg(test)]
#[path = "../tests/unit/source.rs"]
mod tests;
