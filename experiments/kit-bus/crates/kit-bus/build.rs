fn main() -> std::io::Result<()> {
    let proto_root = "../../proto";
    println!("cargo:rerun-if-changed={proto_root}/worldid/bus");
    kit_bus_codegen::compile(
        &[
            format!("{proto_root}/worldid/bus/v1/bus.proto"),
            format!("{proto_root}/worldid/bus/v1/router.proto"),
        ],
        &[proto_root],
        &[],
    )
}
