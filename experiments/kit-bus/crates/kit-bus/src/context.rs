use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::BusError;

/// What a handler knows about the request it is serving, and what it passes
/// on to the requests it makes while serving it.
#[derive(Debug, Clone)]
pub struct Context {
    /// Party that sent the request, as stamped by the router.
    pub from: String,
    pub trace_id: Vec<u8>,
    pub deadline: Instant,
}

impl Context {
    /// Starts a new trace on behalf of `from`.
    pub fn root(from: impl Into<String>, budget: Duration) -> Self {
        Self {
            from: from.into(),
            trace_id: new_trace_id(),
            deadline: Instant::now() + budget,
        }
    }

    /// Time left before the deadline.
    pub fn remaining(&self) -> Result<Duration, BusError> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                BusError::deadline_exceeded("no time left before the deadline")
            })
    }
}

pub(crate) fn new_trace_id() -> Vec<u8> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64);
    let mut trace_id = nanos.to_be_bytes().to_vec();
    trace_id.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    trace_id
}
