use std::sync::{Arc, Weak};

use crate::bus::{Bus, Handler};
use crate::proto::{
    CheckReadyRequest, CheckReadyResponse, GetTraceRequest, GetTraceResponse,
    ListPartiesRequest, ListPartiesResponse, MissingService, RegisterServicesRequest,
    RegisterServicesResponse, RouterService, RouterServiceServer, ServiceRef,
};
use crate::{BusError, Context};

/// The router's own service. Holds the bus weakly, because the bus owns it.
pub(crate) struct Router {
    bus: Weak<crate::bus::Inner>,
}

impl Router {
    pub(crate) fn handler(bus: &Bus) -> Arc<dyn Handler> {
        Arc::new(RouterServiceServer(Arc::new(Self {
            bus: bus.downgrade(),
        })))
    }

    fn bus(&self) -> Result<Bus, BusError> {
        Bus::upgrade(&self.bus)
            .ok_or_else(|| BusError::unavailable("the bus has shut down"))
    }
}

#[crate::async_trait]
impl RouterService for Router {
    async fn register_services(
        &self,
        ctx: &Context,
        request: RegisterServicesRequest,
    ) -> Result<RegisterServicesResponse, BusError> {
        let bus = self.bus()?;
        if bus.port_party().as_deref() != Some(ctx.from.as_str()) {
            return Err(BusError::permission_denied(
                "only the host registers services over the bus",
            ));
        }
        for ServiceRef { party, service } in request.services {
            bus.register_port_service(&party, &service);
        }
        Ok(RegisterServicesResponse {})
    }

    async fn list_parties(
        &self,
        _ctx: &Context,
        request: ListPartiesRequest,
    ) -> Result<ListPartiesResponse, BusError> {
        Ok(ListPartiesResponse {
            parties: self.bus()?.parties_serving(&request.service),
        })
    }

    async fn check_ready(
        &self,
        _ctx: &Context,
        _request: CheckReadyRequest,
    ) -> Result<CheckReadyResponse, BusError> {
        let missing = self
            .bus()?
            .missing_requirements()
            .into_iter()
            .map(|needed| MissingService {
                required_by: needed.required_by,
                service: Some(ServiceRef {
                    party: needed.party,
                    service: needed.service,
                }),
            })
            .collect();
        Ok(CheckReadyResponse { missing })
    }

    async fn get_trace(
        &self,
        _ctx: &Context,
        request: GetTraceRequest,
    ) -> Result<GetTraceResponse, BusError> {
        Ok(GetTraceResponse {
            events: self.bus()?.trace(request.clear),
        })
    }
}
