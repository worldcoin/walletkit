//! Rayon thread pool of the threaded browser build (the `threads` feature).
//!
//! The `WalletKit` worker joins the pool as its first thread. `threads.js` starts the
//! other threads as helper workers, which instantiate this module on the same shared
//! memory and each run one Rayon thread handed over by [`start_prover_threads`].

#[cfg(not(target_feature = "atomics"))]
compile_error!(
    "The `threads` feature needs `-Ctarget-feature=+atomics,+bulk-memory` and `-Zbuild-std`."
);

use std::{
    io,
    sync::{mpsc, Mutex, OnceLock},
};

use js_sys::{Error, JsString, Promise};
use rayon::{ThreadBuilder, ThreadPoolBuilder};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::js;

/// The most threads the prover uses, counting the `WalletKit` worker. More were no
/// faster in browser benchmarks.
const MAX_THREADS: usize = 10;

/// How long the helper workers get to load and instantiate the module.
const STARTUP_TIMEOUT_MS: u32 = 10_000;

/// Hands each helper worker its Rayon thread. Set once, when the pool starts.
static HELPER_THREADS: OnceLock<Mutex<mpsc::Receiver<ThreadBuilder>>> = OnceLock::new();

#[wasm_bindgen(module = "/src/threads.js")]
extern "C" {
    #[wasm_bindgen(js_name = startHelpers)]
    fn start_helpers(
        glue_url: &JsString,
        module: &JsValue,
        memory: &JsValue,
        count: usize,
        timeout_ms: u32,
    ) -> Promise;
}

#[wasm_bindgen]
extern "C" {
    /// The URL of the wasm-bindgen glue module, which the helper workers import.
    #[wasm_bindgen(thread_local_v2, js_namespace = ["import", "meta"], js_name = url)]
    static GLUE_URL: JsString;
}

/// Starts the prover's Rayon pool with up to `available` threads, counting the calling
/// worker, and resolves once every helper worker runs.
///
/// # Errors
/// Rejects if the pool was already started, or if a helper worker fails to start within
/// the startup deadline. The helper workers already started are then terminated.
#[wasm_bindgen(js_name = startProverThreads, unchecked_return_type = "Promise<void>")]
pub fn start_prover_threads(available: usize) -> Promise {
    js::promise(async move {
        let threads = available.clamp(1, MAX_THREADS);
        let (sender, receiver) = mpsc::sync_channel(threads - 1);
        if HELPER_THREADS.set(Mutex::new(receiver)).is_err() {
            return Err(Error::new("The prover thread pool was already started").into());
        }
        let started = GLUE_URL.with(|glue_url| {
            start_helpers(
                glue_url,
                &wasm_bindgen::module(),
                &wasm_bindgen::memory(),
                threads - 1,
                STARTUP_TIMEOUT_MS,
            )
        });
        JsFuture::from(started).await?;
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
/// instantiated the module, and it only returns if the pool fails to start.
///
/// # Errors
/// Throws if no pool is starting, or if it failed to start.
#[wasm_bindgen(js_name = runProverThread)]
pub fn run_prover_thread() -> Result<(), JsValue> {
    let helpers = HELPER_THREADS
        .get()
        .ok_or_else(|| Error::new("The prover thread pool is not starting"))?;
    let thread = helpers
        .lock()
        .map_err(|_| Error::new("A prover helper worker failed"))?
        .recv()
        .map_err(|_| Error::new("The prover thread pool did not start"))?;
    thread.run();
    Ok(())
}
