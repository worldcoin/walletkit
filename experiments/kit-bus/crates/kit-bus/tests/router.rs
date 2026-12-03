use std::sync::Arc;
use std::time::Duration;

use kit_bus::{Bus, BusError, Code, Context, Handler};

struct Echo;

#[kit_bus::async_trait]
impl Handler for Echo {
    fn service(&self) -> &'static str {
        "test.EchoService"
    }

    async fn handle(
        &self,
        ctx: &Context,
        method: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, BusError> {
        match method {
            "Echo" => Ok(payload.to_vec()),
            "WhoCalls" => Ok(ctx.from.clone().into_bytes()),
            "Panic" => panic!("handler bug"),
            "Stall" => {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(Vec::new())
            }
            other => Err(BusError::unimplemented(other)),
        }
    }
}

fn bus_with_echo() -> Bus {
    let bus = Bus::new();
    bus.register("echo", Arc::new(Echo));
    bus
}

async fn call(
    bus: &Bus,
    to: &str,
    method: &str,
    budget: Duration,
) -> Result<Vec<u8>, BusError> {
    bus.handle("caller")
        .call(
            &Context::root("caller", budget),
            to,
            "test.EchoService",
            method,
            b"ping".to_vec(),
        )
        .await
}

#[tokio::test]
async fn a_request_reaches_the_registered_handler_and_returns_its_payload() {
    let reply = call(&bus_with_echo(), "echo", "Echo", Duration::from_secs(1)).await;

    assert_eq!(reply.unwrap(), b"ping");
}

#[tokio::test]
async fn the_handler_sees_the_party_of_the_handle_that_called_it() {
    let reply =
        call(&bus_with_echo(), "echo", "WhoCalls", Duration::from_secs(1)).await;

    assert_eq!(reply.unwrap(), b"caller");
}

#[tokio::test]
async fn a_service_nobody_serves_is_unavailable() {
    let error = call(&bus_with_echo(), "nobody", "Echo", Duration::from_secs(1))
        .await
        .unwrap_err();

    assert_eq!(error.code, Code::Unavailable);
    assert!(error.retryable);
}

#[tokio::test]
async fn a_panicking_handler_fails_only_its_own_request() {
    let bus = bus_with_echo();

    let error = call(&bus, "echo", "Panic", Duration::from_secs(1))
        .await
        .unwrap_err();
    let next = call(&bus, "echo", "Echo", Duration::from_secs(1)).await;

    assert_eq!(error.code, Code::Internal);
    assert_eq!(next.unwrap(), b"ping");
}

#[tokio::test]
async fn a_handler_that_overruns_the_deadline_is_cut_off() {
    let error = call(&bus_with_echo(), "echo", "Stall", Duration::from_millis(50))
        .await
        .unwrap_err();

    assert_eq!(error.code, Code::DeadlineExceeded);
}

#[tokio::test]
async fn a_request_with_no_budget_left_exceeds_its_deadline() {
    let error = call(&bus_with_echo(), "echo", "Echo", Duration::ZERO)
        .await
        .unwrap_err();

    assert_eq!(error.code, Code::DeadlineExceeded);
}
