//! Rayon thread pool of the threaded browser build (the `threads` feature).
//!
//! The `WalletKit` worker joins the pool as its first thread and starts the other
//! threads as helper workers (`web/walletkit/src/prover-threads.ts`). Each helper
//! instantiates this module on the same shared memory and runs one Rayon thread handed
//! over by [`start_prover_threads`].

#[cfg(not(target_feature = "atomics"))]
compile_error!(
    "The `threads` feature needs `-Ctarget-feature=+atomics,+bulk-memory` and `-Zbuild-std`."
);

use std::{
    io,
    sync::{mpsc, Mutex, OnceLock},
};

use js_sys::{Error, Function, Promise};
use rayon::{ThreadBuilder, ThreadPoolBuilder};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::js;

/// The most threads the prover uses, counting the `WalletKit` worker. More were no
/// faster in browser benchmarks.
const MAX_THREADS: usize = 10;

/// Hands each helper worker its Rayon thread. Set once, when the pool starts.
static HELPER_THREADS: OnceLock<Mutex<mpsc::Receiver<ThreadBuilder>>> = OnceLock::new();

/// Starts the prover's Rayon pool with up to `available` threads, counting the calling
/// worker. `start_helpers` starts the other threads as helper workers on this module and
/// its memory, and resolves once each of them waits in [`run_prover_thread`]. The pool is
/// built only then, because building it waits until every thread runs.
///
/// # Errors
/// Rejects if the pool was already started, or if `start_helpers` rejects.
#[wasm_bindgen(js_name = startProverThreads, unchecked_return_type = "Promise<void>")]
pub fn start_prover_threads(
    available: usize,
    #[wasm_bindgen(
        unchecked_param_type = "(module: WebAssembly.Module, memory: WebAssembly.Memory, count: number) => Promise<void>"
    )]
    start_helpers: Function,
) -> Promise {
    js::promise(async move {
        let threads = available.clamp(1, MAX_THREADS);
        let (sender, receiver) = mpsc::sync_channel(threads - 1);
        if HELPER_THREADS.set(Mutex::new(receiver)).is_err() {
            return Err(Error::new("The prover thread pool was already started").into());
        }
        let started = start_helpers.call3(
            &JsValue::NULL,
            &wasm_bindgen::module(),
            &wasm_bindgen::memory(),
            &JsValue::from(threads - 1),
        )?;
        JsFuture::from(Promise::resolve(&started)).await?;
        ThreadPoolBuilder::new()
            .num_threads(threads)
            .use_current_thread()
            .spawn_handler(move |thread| {
                sender
                    .send(thread)
                    .map_err(|_| io::Error::other("a prover helper worker stopped"))
            })
            .build_global()
            .map_err(|error| {
                Error::new(&format!("Could not start the prover thread pool: {error}"))
            })?;
        Ok(JsValue::UNDEFINED)
    })
}

/// Runs one Rayon thread of the pool. Each helper worker calls it once it has
/// instantiated the module. It returns at once if the pool failed to start, which
/// [`start_prover_threads`] reports, and otherwise doesn't return.
///
/// # Errors
/// Throws if no pool is starting, or if its lock is poisoned. The helper worker then
/// reports a crash, so these must not be used for an expected outcome.
#[wasm_bindgen(js_name = runProverThread)]
pub fn run_prover_thread() -> Result<(), JsValue> {
    let helpers = HELPER_THREADS
        .get()
        .ok_or_else(|| Error::new("The prover thread pool is not starting"))?;
    // The pool sends one thread per helper, and a closed channel still delivers what
    // it holds, so it closes empty only if the pool failed to start.
    let Ok(thread) = helpers
        .lock()
        .map_err(|_| Error::new("A prover helper worker failed"))?
        .recv()
    else {
        return Ok(());
    };
    thread.run();
    Ok(())
}
