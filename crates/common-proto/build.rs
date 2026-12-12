fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../../proto");
    tonic_build::configure()
        .type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]")
        .compile_protos(
            &[
                "../../proto/agent_gateway.proto",
                "../../proto/bundle.proto",
                "../../proto/broker_ipc.proto",
            ],
            &["../../proto"],
        )?;
    Ok(())
}
