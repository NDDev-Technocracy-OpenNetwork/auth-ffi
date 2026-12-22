//! The only place where a refusal is made. Every rule of the contract goes through here.

use crate::reason::{Reason, Refused};

/// Refuses. The last argument names the value the caller would go on with, it is never used.
pub(crate) fn refuse<T>(
    rule: &'static str,
    reason: Reason,
    _instead: impl FnOnce() -> T,
) -> Result<T, Refused> {
    Err(Refused { reason, rule })
}

/// Refuses if `condition` does not hold.
pub(crate) fn require(condition: bool, rule: &'static str, reason: Reason) -> Result<(), Refused> {
    if condition {
        Ok(())
    } else {
        refuse(rule, reason, || ())
    }
}

/// A condition of rule S4: a key that does not meet it is skipped, not refused.
pub(crate) fn usable(condition: bool) -> bool {
    condition
}
