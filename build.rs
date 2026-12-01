use std::{env, error::Error, path::PathBuf};

const DEFAULT_PAYLOAD: &str = "payloads/stardust_calc_nullfree.bin";

const OUTPUT: &str = "src/embed_shellcode.rs";

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let explicit = env::var_os("PAYLOAD_FILE");
    let payload_path = manifest_dir.join(explicit.clone().unwrap_or_else(|| DEFAULT_PAYLOAD.into()));
    let output_path = manifest_dir.join(OUTPUT);

    println!("cargo:rerun-if-env-changed=PAYLOAD_FILE");
    println!("cargo:rerun-if-changed={}", payload_path.display());

    let payload = match std::fs::read(&payload_path) {
        Ok(payload) => payload,
        Err(_) if explicit.is_none() && !payload_path.exists() => return Ok(()),
        Err(err) => return Err(format!("failed to read payload \"{}\": {err}", payload_path.display()).into()),
    };

    shelly::AesPayload::new(&payload).write_to(output_path, None)?;
    Ok(())
}