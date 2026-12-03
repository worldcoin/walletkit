const PACKAGES: &[&str] = &[
    "primitives/v1/primitives.proto",
    "authenticator/v1/credentials.proto",
    "authenticator/v1/registration.proto",
    "authenticator/v1/vault.proto",
    "issuer/v1/issuer.proto",
    "orb/v1/orb.proto",
    "nfc/v1/nfc.proto",
    "backup/v1/backup.proto",
    "host/v1/host.proto",
];

fn main() -> std::io::Result<()> {
    let proto_root = "../../proto";
    println!("cargo:rerun-if-changed={proto_root}/worldid");
    let protos: Vec<String> = PACKAGES
        .iter()
        .map(|package| format!("{proto_root}/worldid/{package}"))
        .collect();
    kit_bus_codegen::compile(
        &protos,
        &[proto_root],
        &[(".worldid.bus.v1", "::kit_bus::proto")],
    )
}
