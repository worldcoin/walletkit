//! The whole foreign interface: start the bundle with a sink for outgoing
//! frames, and send incoming frames.

use std::sync::{Arc, OnceLock};

use kit_bus::{Bus, Code};
use kit_protocol::parties;
use tokio::runtime::Runtime;

/// Receives a serialized envelope. The bytes are valid only during the call.
pub type SinkFn = extern "C" fn(data: *const u8, len: usize);

const OK: i32 = 0;
const NOT_STARTED: i32 = -1;
const ALREADY_STARTED: i32 = -2;
const RUNTIME_FAILED: i32 = -3;

struct Bundle {
    runtime: Runtime,
    bus: Bus,
}

static BUNDLE: OnceLock<Bundle> = OnceLock::new();

/// Starts the bundle. `sink` is called from runtime threads, never from the
/// thread that calls [`kitbus_send`]. Returns 0 on success.
#[no_mangle]
pub extern "C" fn kitbus_start(sink: SinkFn) -> i32 {
    if BUNDLE.get().is_some() {
        return ALREADY_STARTED;
    }
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::WARN)
        .try_init();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!("failed to start the runtime: {error}");
            return RUNTIME_FAILED;
        }
    };
    let bus = crate::assemble();
    bus.attach_port(
        parties::APP,
        Arc::new(move |frame: Vec<u8>| sink(frame.as_ptr(), frame.len())),
    );
    match BUNDLE.set(Bundle { runtime, bus }) {
        Ok(()) => OK,
        Err(_) => ALREADY_STARTED,
    }
}

/// Hands a serialized envelope to the router. Returns 0 if it was accepted,
/// a negative value if the bundle is not running, or the [`Code`] of the
/// reason it was rejected.
///
/// # Safety
/// `data` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn kitbus_send(data: *const u8, len: usize) -> i32 {
    let Some(bundle) = BUNDLE.get() else {
        return NOT_STARTED;
    };
    if data.is_null() {
        return Code::InvalidArgument as i32;
    }
    // SAFETY: the caller guarantees `data` points to `len` readable bytes.
    let frame = unsafe { std::slice::from_raw_parts(data, len) };
    let _runtime = bundle.runtime.enter();
    match bundle.bus.deliver(frame) {
        Ok(()) => OK,
        Err(error) => {
            tracing::warn!(
                code = error.code.as_str_name(),
                "rejected a frame from the host: {}",
                error.message
            );
            error.code as i32
        }
    }
}
