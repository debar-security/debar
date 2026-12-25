use std::path::Path;

use serde_json::Value;

use crate::{Failure, release_binaries, write_file};

#[derive(Debug, Clone, PartialEq)]
pub struct NativeScan {
    pub found: Vec<String>,
    pub named: Vec<String>,
    pub verdict: String,
}

pub fn native_scan(directory: &Path, image: &Path, contents: &[u8]) -> Result<NativeScan, Failure> {
    let input = directory.join("scanned");
    write_file(&input, contents)?;
    let output = std::process::Command::new(&release_binaries()?.debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--matching.every-match=true")
        .arg(&input)
        .output()
        .map_err(|error| Failure(format!("cannot run debar: {error}")))?;
    let native: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| Failure(format!("debar's result line is not JSON: {error}")))?;
    let mut found = texts(&native, "detections", &["signature", "name"]);
    found.sort();
    found.dedup();
    Ok(NativeScan {
        found,
        named: texts(&native, "findings", &["limit", "what"]),
        verdict: native
            .get("verdict")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    })
}

fn texts(native: &Value, list: &str, keys: &[&str]) -> Vec<String> {
    native
        .get(list)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| keys.iter().find_map(|key| entry.get(*key)?.as_str()))
        .map(str::to_owned)
        .collect()
}
