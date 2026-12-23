//! Generation-tagged opaque handle registry with fork-safety checks.

use std::sync::{Arc, Mutex, OnceLock};

use crate::verifier::VerifierEntry;
use crate::{OXI_AUTH_VERIFY_STATUS_BUSY, OXI_AUTH_VERIFY_STATUS_INTERNAL, OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE};

const MAX_OPEN_HANDLES: usize = 4096;

struct Slot {
    generation: u32,
    retired: bool,
    entry: Option<Arc<VerifierEntry>>,
}

struct RegistryInner {
    creator_pid: u32,
    slots: Vec<Slot>,
    free_slots: Vec<u32>,
}

impl RegistryInner {
    fn new() -> Self {
        Self {
            creator_pid: std::process::id(),
            slots: Vec::new(),
            free_slots: Vec::new(),
        }
    }

    fn check_pid(&self) -> Result<(), i32> {
        if self.creator_pid != std::process::id() {
            return Err(OXI_AUTH_VERIFY_STATUS_INTERNAL);
        }
        Ok(())
    }
}

static REGISTRY: OnceLock<Mutex<RegistryInner>> = OnceLock::new();

fn registry() -> &'static Mutex<RegistryInner> {
    REGISTRY.get_or_init(|| Mutex::new(RegistryInner::new()))
}

fn encode_handle(generation: u32, slot_idx: u32) -> u64 {
    (u64::from(generation) << 32) | (u64::from(slot_idx) + 1)
}

fn decode_handle(handle: u64) -> Option<(u32, usize)> {
    if handle == 0 {
        return None;
    }
    let generation = (handle >> 32) as u32;
    let encoded_slot = (handle & 0xFFFF_FFFF) as u32;
    if generation == 0 || encoded_slot == 0 {
        return None;
    }
    Some((generation, (encoded_slot - 1) as usize))
}

/// Inserts a verifier entry and returns its unique nonzero generation-tagged handle.
pub(crate) fn insert_handle(entry: Arc<VerifierEntry>) -> Result<u64, i32> {
    let mut guard = registry()
        .lock()
        .map_err(|_| OXI_AUTH_VERIFY_STATUS_INTERNAL)?;
    guard.check_pid()?;

    while let Some(slot_idx) = guard.free_slots.pop() {
        let slot = &mut guard.slots[slot_idx as usize];
        if slot.retired || slot.entry.is_some() {
            continue;
        }
        let generation = slot.generation;
        slot.entry = Some(entry);
        return Ok(encode_handle(generation, slot_idx));
    }

    if guard.slots.len() >= MAX_OPEN_HANDLES {
        return Err(OXI_AUTH_VERIFY_STATUS_BUSY);
    }

    let slot_idx = u32::try_from(guard.slots.len()).map_err(|_| OXI_AUTH_VERIFY_STATUS_BUSY)?;
    let generation = 1u32;
    guard.slots.push(Slot {
        generation,
        retired: false,
        entry: Some(entry),
    });
    Ok(encode_handle(generation, slot_idx))
}

/// Looks up and retains an `Arc<VerifierEntry>` for an in-flight call, releasing
/// the registry lock immediately before any verification or refresh scheduling.
pub(crate) fn get_handle(handle: u64) -> Result<Arc<VerifierEntry>, i32> {
    let (generation, slot_idx) = decode_handle(handle).ok_or(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE)?;
    let guard = registry()
        .lock()
        .map_err(|_| OXI_AUTH_VERIFY_STATUS_INTERNAL)?;
    guard.check_pid()?;

    let slot = guard
        .slots
        .get(slot_idx)
        .ok_or(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE)?;
    if slot.generation != generation {
        return Err(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE);
    }
    slot.entry
        .as_ref()
        .map(Arc::clone)
        .ok_or(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE)
}

/// Removes a handle once, advancing its generation so stale handles can never be reused.
pub(crate) fn remove_handle(handle: u64) -> Result<Arc<VerifierEntry>, i32> {
    let (generation, slot_idx) = decode_handle(handle).ok_or(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE)?;
    let mut guard = registry()
        .lock()
        .map_err(|_| OXI_AUTH_VERIFY_STATUS_INTERNAL)?;
    guard.check_pid()?;

    let entry = {
        let slot = guard
            .slots
            .get_mut(slot_idx)
            .ok_or(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE)?;
        if slot.generation != generation {
            return Err(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE);
        }
        let taken = slot.entry.take().ok_or(OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE)?;
        if let Some(next_gen) = slot.generation.checked_add(1) {
            slot.generation = next_gen;
        } else {
            // Generation exhausted: permanently retire this slot so handles can never collide.
            slot.retired = true;
        }
        taken
    };

    if !guard.slots[slot_idx].retired {
        guard.free_slots.push(slot_idx as u32);
    }

    Ok(entry)
}
