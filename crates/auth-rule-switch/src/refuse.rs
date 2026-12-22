//! Stands in for `refuse.rs` of the verifier. One refusal can be switched off per thread.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::panic::Location;

use crate::reason::{Reason, Refused};

/// A place in the source together with the rule and the reason it gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Site {
    pub(crate) place: (&'static str, u32, u32),
    pub(crate) rule: &'static str,
    pub(crate) reason: &'static str,
}

thread_local! {
    static OFF: Cell<Option<Site>> = const { Cell::new(None) };
    static SEEN: RefCell<BTreeSet<Site>> = const { RefCell::new(BTreeSet::new()) };
}

/// Everything that was refused or skipped on this thread.
pub(crate) fn seen() -> BTreeSet<Site> {
    SEEN.with_borrow(Clone::clone)
}

pub(crate) fn switch_off(site: Site) {
    OFF.set(Some(site));
}

#[track_caller]
fn is_off(rule: &'static str, reason: &'static str) -> bool {
    let caller = Location::caller();
    let site = Site {
        place: (caller.file(), caller.line(), caller.column()),
        rule,
        reason,
    };
    SEEN.with_borrow_mut(|seen| seen.insert(site));
    OFF.get() == Some(site)
}

#[track_caller]
pub(crate) fn refuse<T>(
    rule: &'static str,
    reason: Reason,
    instead: impl FnOnce() -> T,
) -> Result<T, Refused> {
    if is_off(rule, reason.as_str()) {
        Ok(instead())
    } else {
        Err(Refused { reason, rule })
    }
}

#[track_caller]
pub(crate) fn require(condition: bool, rule: &'static str, reason: Reason) -> Result<(), Refused> {
    if condition {
        Ok(())
    } else {
        refuse(rule, reason, || ())
    }
}

#[track_caller]
pub(crate) fn usable(condition: bool) -> bool {
    condition || is_off("S4", "skipped")
}
