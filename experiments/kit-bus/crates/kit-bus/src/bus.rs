use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use prost::Message;
use tokio::sync::oneshot;

use crate::context::new_trace_id;
use crate::proto::{
    envelope::Kind, response, Code, Envelope, Request, Response, TraceEvent,
};
use crate::router_service::Router;
use crate::{BusError, Context};

/// Party name of the router's own service.
pub const ROUTER_PARTY: &str = "router";

const MAX_PORT_DEADLINE: Duration = Duration::from_secs(120);

/// Delivers a serialized [`Envelope`] to the host.
pub type Sink = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// A service implementation as the router sees it. Generated `*Server`
/// types implement this.
#[crate::async_trait]
pub trait Handler: Send + Sync + 'static {
    /// "<package>.<Service>".
    fn service(&self) -> &'static str;

    async fn handle(
        &self,
        ctx: &Context,
        method: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, BusError>;
}

/// A service some kit cannot work without.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    pub required_by: String,
    pub party: String,
    pub service: String,
}

#[derive(Clone)]
pub struct Bus {
    inner: Arc<Inner>,
}

pub(crate) struct Inner {
    routes: RwLock<HashMap<(String, String), Route>>,
    requirements: Mutex<Vec<Requirement>>,
    port: RwLock<Option<Port>>,
    pending: Mutex<HashMap<u64, Waiter>>,
    next_id: AtomicU64,
    trace: Mutex<Vec<TraceEvent>>,
}

/// Resolves the request that was sent through the port under some id.
type Waiter = oneshot::Sender<Result<Vec<u8>, BusError>>;

#[derive(Clone)]
enum Route {
    Local(Arc<dyn Handler>),
    Port,
}

#[derive(Clone)]
struct Port {
    party: String,
    sink: Sink,
}

impl Bus {
    pub fn new() -> Self {
        let bus = Self {
            inner: Arc::new(Inner {
                routes: RwLock::default(),
                requirements: Mutex::default(),
                port: RwLock::default(),
                pending: Mutex::default(),
                next_id: AtomicU64::new(1),
                trace: Mutex::default(),
            }),
        };
        bus.register(ROUTER_PARTY, Router::handler(&bus));
        bus
    }

    /// Serves `handler` at `party`, in this process.
    pub fn register(&self, party: &str, handler: Arc<dyn Handler>) {
        let key = (party.to_owned(), handler.service().to_owned());
        write(&self.inner.routes).insert(key, Route::Local(handler));
    }

    /// Records that `required_by` cannot work unless `service` is served at
    /// `party`. Checked by [`Bus::missing_requirements`].
    pub fn require(&self, required_by: &str, party: &str, service: &str) {
        lock(&self.inner.requirements).push(Requirement {
            required_by: required_by.to_owned(),
            party: party.to_owned(),
            service: service.to_owned(),
        });
    }

    pub fn missing_requirements(&self) -> Vec<Requirement> {
        let routes = read(&self.inner.routes);
        lock(&self.inner.requirements)
            .iter()
            .filter(|needed| {
                !routes.contains_key(&(needed.party.clone(), needed.service.clone()))
            })
            .cloned()
            .collect()
    }

    /// A handle whose requests are stamped as coming from `party`.
    pub fn handle(&self, party: &str) -> BusHandle {
        BusHandle {
            bus: self.clone(),
            party: party.to_owned(),
        }
    }

    /// Connects the host. Requests arriving through the port are stamped as
    /// coming from `party`.
    pub fn attach_port(&self, party: &str, sink: Sink) {
        *write(&self.inner.port) = Some(Port {
            party: party.to_owned(),
            sink,
        });
    }

    /// Party name of the attached host, if any.
    pub fn port_party(&self) -> Option<String> {
        read(&self.inner.port)
            .as_ref()
            .map(|port| port.party.clone())
    }

    /// Routes `service` at `party` to the host side of the port.
    pub fn register_port_service(&self, party: &str, service: &str) {
        write(&self.inner.routes)
            .insert((party.to_owned(), service.to_owned()), Route::Port);
    }

    /// Parties that serve `service`, sorted.
    pub fn parties_serving(&self, service: &str) -> Vec<String> {
        let mut parties: Vec<String> = read(&self.inner.routes)
            .keys()
            .filter(|(_, served)| served == service)
            .map(|(party, _)| party.clone())
            .collect();
        parties.sort();
        parties
    }

    pub fn trace(&self, clear: bool) -> Vec<TraceEvent> {
        let mut trace = lock(&self.inner.trace);
        if clear {
            std::mem::take(&mut *trace)
        } else {
            trace.clone()
        }
    }

    /// Accepts a serialized [`Envelope`] from the host: either a request for
    /// a service in this process, or the response to a request sent through
    /// the port. Must be called from within a Tokio runtime.
    pub fn deliver(&self, bytes: &[u8]) -> Result<(), BusError> {
        let port = read(&self.inner.port)
            .clone()
            .ok_or_else(|| BusError::failed_precondition("no host is attached"))?;
        let envelope = Envelope::decode(bytes).map_err(|error| {
            BusError::invalid_argument(format!("malformed envelope: {error}"))
        })?;
        match envelope.kind {
            Some(Kind::Request(request)) => self.serve_port_request(
                port,
                envelope.id,
                envelope.to,
                envelope.trace_id,
                request,
            ),
            Some(Kind::Response(response)) => {
                self.complete_port_request(envelope.id, response)
            }
            None => Err(BusError::invalid_argument(
                "envelope has neither a request nor a response",
            )),
        }
    }

    fn serve_port_request(
        &self,
        port: Port,
        id: u64,
        to: String,
        trace_id: Vec<u8>,
        request: Request,
    ) -> Result<(), BusError> {
        if request.deadline_ms == 0 {
            return Err(BusError::invalid_argument("deadline_ms is required"));
        }
        let (service, method) = request
            .method
            .split_once('/')
            .map(|(service, method)| (service.to_owned(), method.to_owned()))
            .ok_or_else(|| {
                BusError::invalid_argument(
                    "method must be \"<package>.<Service>/<Method>\"",
                )
            })?;
        let budget = Duration::from_millis(u64::from(request.deadline_ms))
            .min(MAX_PORT_DEADLINE);
        let ctx = Context {
            from: port.party.clone(),
            trace_id: if trace_id.is_empty() {
                new_trace_id()
            } else {
                trace_id
            },
            deadline: Instant::now() + budget,
        };
        let handle = self.handle(&port.party);
        tokio::spawn(async move {
            let result = handle
                .call(&ctx, &to, &service, &method, request.payload)
                .await;
            let response = Envelope {
                id,
                from: to,
                to: port.party,
                trace_id: ctx.trace_id,
                kind: Some(Kind::Response(Response {
                    result: Some(match result {
                        Ok(payload) => response::Result::Payload(payload),
                        Err(error) => response::Result::Error(error.into()),
                    }),
                })),
            };
            (port.sink)(response.encode_to_vec());
        });
        Ok(())
    }

    fn complete_port_request(
        &self,
        id: u64,
        response: Response,
    ) -> Result<(), BusError> {
        let waiter = lock(&self.inner.pending).remove(&id).ok_or_else(|| {
            BusError::not_found(format!("no request {id} is waiting for a response"))
        })?;
        let result = match response.result {
            Some(response::Result::Payload(payload)) => Ok(payload),
            Some(response::Result::Error(error)) => Err(error.into()),
            None => Err(BusError::internal(
                "response has neither a payload nor an error",
            )),
        };
        // The requester may have hit its deadline and stopped waiting.
        let _ = waiter.send(result);
        Ok(())
    }

    async fn call_port(
        &self,
        ctx: &Context,
        from: &str,
        to: &str,
        method: String,
        payload: Vec<u8>,
        remaining: Duration,
    ) -> Result<Vec<u8>, BusError> {
        let port = read(&self.inner.port).clone().ok_or_else(|| {
            BusError::unavailable(format!(
                "{method} at {to} runs on the host, and no host is attached"
            ))
        })?;
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = oneshot::channel();
        lock(&self.inner.pending).insert(id, sender);
        let request = Envelope {
            id,
            from: from.to_owned(),
            to: to.to_owned(),
            trace_id: ctx.trace_id.clone(),
            kind: Some(Kind::Request(Request {
                method: method.clone(),
                payload,
                deadline_ms: u32::try_from(remaining.as_millis())
                    .unwrap_or(u32::MAX)
                    .max(1),
            })),
        };
        (port.sink)(request.encode_to_vec());
        match tokio::time::timeout(remaining, receiver).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(BusError::unavailable("the host dropped the request")),
            Err(_) => {
                lock(&self.inner.pending).remove(&id);
                Err(BusError::deadline_exceeded(format!(
                    "{method} at {to} did not answer in time"
                )))
            }
        }
    }

    fn record(
        &self,
        ctx: &Context,
        from: &str,
        to: &str,
        method: String,
        outcome: Option<&Result<Vec<u8>, BusError>>,
        request_bytes: usize,
    ) {
        let (is_response, payload_bytes, error) = match outcome {
            None => (false, request_bytes, Code::Unspecified),
            Some(Ok(payload)) => (true, payload.len(), Code::Unspecified),
            Some(Err(error)) => (true, 0, error.code),
        };
        lock(&self.inner.trace).push(TraceEvent {
            trace_id: ctx.trace_id.clone(),
            from: from.to_owned(),
            to: to.to_owned(),
            method,
            is_response,
            payload_bytes: u32::try_from(payload_bytes).unwrap_or(u32::MAX),
            error: error as i32,
        });
    }
}

impl Bus {
    pub(crate) fn downgrade(&self) -> std::sync::Weak<Inner> {
        Arc::downgrade(&self.inner)
    }

    pub(crate) fn upgrade(inner: &std::sync::Weak<Inner>) -> Option<Self> {
        inner.upgrade().map(|inner| Self { inner })
    }
}

impl Default for Bus {
    fn default() -> Self {
        Self::new()
    }
}

/// A party's connection to the bus.
#[derive(Clone)]
pub struct BusHandle {
    bus: Bus,
    party: String,
}

impl BusHandle {
    pub fn party(&self) -> &str {
        &self.party
    }

    pub fn bus(&self) -> &Bus {
        &self.bus
    }

    /// Sends a request to `service` at `to` and waits for the response, for
    /// at most what is left of `ctx`'s deadline.
    pub async fn call(
        &self,
        ctx: &Context,
        to: &str,
        service: &str,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, BusError> {
        let full_method = format!("{service}/{method}");
        self.bus.record(
            ctx,
            &self.party,
            to,
            full_method.clone(),
            None,
            payload.len(),
        );
        let result = self.dispatch(ctx, to, service, method, payload).await;
        self.bus
            .record(ctx, &self.party, to, full_method.clone(), Some(&result), 0);
        if let Err(error) = &result {
            tracing::warn!(
                trace_id = %hex(&ctx.trace_id),
                from = %self.party,
                to,
                method = %full_method,
                code = error.code.as_str_name(),
                retryable = error.retryable,
                upstream = ?error.upstream,
                "bus call failed: {}",
                error.message
            );
        }
        result
    }

    async fn dispatch(
        &self,
        ctx: &Context,
        to: &str,
        service: &str,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, BusError> {
        let remaining = ctx.remaining()?;
        let route = read(&self.bus.inner.routes)
            .get(&(to.to_owned(), service.to_owned()))
            .cloned()
            .ok_or_else(|| {
                BusError::unavailable(format!("{service} is not served at {to}"))
            })?;
        match route {
            Route::Local(handler) => {
                self.call_local(ctx, handler, method, payload, remaining)
                    .await
            }
            Route::Port => {
                self.bus
                    .call_port(
                        ctx,
                        &self.party,
                        to,
                        format!("{service}/{method}"),
                        payload,
                        remaining,
                    )
                    .await
            }
        }
    }

    /// Runs the handler as its own task, so a panic or an overrun in one
    /// request cannot take down or stall its caller.
    async fn call_local(
        &self,
        ctx: &Context,
        handler: Arc<dyn Handler>,
        method: &str,
        payload: Vec<u8>,
        remaining: Duration,
    ) -> Result<Vec<u8>, BusError> {
        let child = Context {
            from: self.party.clone(),
            trace_id: ctx.trace_id.clone(),
            deadline: ctx.deadline,
        };
        let method = method.to_owned();
        let service = handler.service();
        let task =
            tokio::spawn(
                async move { handler.handle(&child, &method, &payload).await },
            );
        let abort = task.abort_handle();
        match tokio::time::timeout(remaining, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => {
                Err(BusError::internal(format!("{service} handler panicked")))
            }
            Err(_) => {
                abort.abort();
                Err(BusError::deadline_exceeded(format!(
                    "{service} did not answer in time"
                )))
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}
