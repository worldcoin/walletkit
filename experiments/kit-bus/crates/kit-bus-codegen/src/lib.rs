//! Turns proto `service` blocks into bus stubs: a trait to implement, a
//! `Handler` that dispatches to it, and a typed client.

use std::fmt::Write;
use std::io;
use std::path::Path;

use prost_build::{Config, Method, Service, ServiceGenerator};

/// Compiles `protos` with message types from prost and service stubs from
/// [`BusServiceGenerator`]. `extern_paths` maps proto packages that another
/// crate already compiled to their Rust paths.
pub fn compile(
    protos: &[impl AsRef<Path>],
    includes: &[impl AsRef<Path>],
    extern_paths: &[(&str, &str)],
) -> io::Result<()> {
    let mut config = Config::new();
    config.service_generator(Box::new(BusServiceGenerator));
    for (proto_path, rust_path) in extern_paths {
        config.extern_path(*proto_path, *rust_path);
    }
    config.compile_protos(protos, includes)
}

pub struct BusServiceGenerator;

impl ServiceGenerator for BusServiceGenerator {
    fn generate(&mut self, service: Service, buf: &mut String) {
        let full_name = format!("{}.{}", service.package, service.proto_name);
        write_trait(&service, buf);
        write_server(&service, &full_name, buf);
        write_client(&service, &full_name, buf);
    }
}

fn write_trait(service: &Service, buf: &mut String) {
    service.comments.append_with_indent(0, buf);
    let _ = writeln!(buf, "#[::kit_bus::async_trait]");
    let _ = writeln!(buf, "pub trait {}: Send + Sync + 'static {{", service.name);
    for method in &service.methods {
        method.comments.append_with_indent(1, buf);
        let _ = writeln!(buf, "    {};", signature(method));
    }
    let _ = writeln!(buf, "}}\n");
}

fn write_server(service: &Service, full_name: &str, buf: &mut String) {
    let name = &service.name;
    let _ = writeln!(buf, "/// Serves a [`{name}`] implementation on the bus.");
    let _ = writeln!(
        buf,
        "pub struct {name}Server<T>(pub ::std::sync::Arc<T>);\n"
    );
    let _ = writeln!(buf, "#[::kit_bus::async_trait]");
    let _ = writeln!(
        buf,
        "impl<T: {name}> ::kit_bus::Handler for {name}Server<T> {{"
    );
    let _ = writeln!(
        buf,
        "    fn service(&self) -> &'static str {{ \"{full_name}\" }}\n"
    );
    let _ = writeln!(
        buf,
        "    async fn handle(&self, ctx: &::kit_bus::Context, method: &str, payload: &[u8]) \
         -> ::core::result::Result<::std::vec::Vec<u8>, ::kit_bus::BusError> {{"
    );
    let _ = writeln!(buf, "        match method {{");
    for method in &service.methods {
        let _ = writeln!(buf, "            \"{}\" => {{", method.proto_name);
        let _ = writeln!(
            buf,
            "                let request = ::kit_bus::decode(payload)?;"
        );
        let _ = writeln!(
            buf,
            "                let response = self.0.{}(ctx, request).await?;",
            method.name
        );
        let _ = writeln!(buf, "                Ok(::kit_bus::encode(&response))");
        let _ = writeln!(buf, "            }}");
    }
    let _ = writeln!(
        buf,
        "            other => Err(::kit_bus::BusError::unimplemented(format!(\"{full_name}/{{other}}\"))),"
    );
    let _ = writeln!(buf, "        }}\n    }}\n}}\n");
}

fn write_client(service: &Service, full_name: &str, buf: &mut String) {
    let name = &service.name;
    let _ = writeln!(buf, "/// Calls a [`{name}`] served by another party.");
    let _ = writeln!(buf, "#[derive(Clone)]");
    let _ = writeln!(buf, "pub struct {name}Client {{ bus: ::kit_bus::BusHandle, to: ::std::string::String }}\n");
    let _ = writeln!(buf, "impl {name}Client {{");
    let _ = writeln!(
        buf,
        "    pub const SERVICE: &'static str = \"{full_name}\";\n"
    );
    let _ = writeln!(
        buf,
        "    pub fn new(bus: ::kit_bus::BusHandle, to: impl Into<::std::string::String>) -> Self {{ \
         Self {{ bus, to: to.into() }} }}\n"
    );
    for method in &service.methods {
        let _ = writeln!(buf, "    pub {} {{", signature(method));
        let _ = writeln!(
            buf,
            "        let payload = self.bus.call(ctx, &self.to, Self::SERVICE, \"{}\", ::kit_bus::encode(&request)).await?;",
            method.proto_name
        );
        let _ = writeln!(buf, "        ::kit_bus::decode(&payload)");
        let _ = writeln!(buf, "    }}\n");
    }
    let _ = writeln!(buf, "}}\n");
}

fn signature(method: &Method) -> String {
    format!(
        "async fn {}(&self, ctx: &::kit_bus::Context, request: {}) \
         -> ::core::result::Result<{}, ::kit_bus::BusError>",
        method.name, method.input_type, method.output_type
    )
}
