fn main() {
    let protos = [
        "proto/DeviceName.proto",
        "proto/Groups.proto",
        "proto/Provisioning.proto",
        "proto/SignalService.proto",
        "proto/StorageService.proto",
    ];
    let mut cfg = prost_build::Config::new();
    cfg.protoc_arg("--experimental_allow_proto3_optional");
    cfg.compile_protos(&protos, &["proto"])
        .expect("Signal-Android v8.35.1 protos should compile");
    for proto in protos {
        println!("cargo:rerun-if-changed={proto}");
    }
}
