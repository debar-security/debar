use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::{Outcome, release_binaries, write_file};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeScan {
    pub verdict: String,
    pub detections: Vec<String>,
    pub named: Vec<String>,
}

pub fn native_scan(
    directory: &Path,
    image: &Path,
    contents: &[u8],
    settings: &[&str],
) -> Outcome<NativeScan> {
    let input = directory.join("scanned");
    write_file(&input, contents)?;
    let output = Command::new(&release_binaries()?.debar)
        .env_clear()
        .args(["scan", "--image"])
        .arg(image)
        .arg("--matching.every-match=true")
        .args(settings)
        .arg(&input)
        .output()?;
    let record: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("{error}: {}", String::from_utf8_lossy(&output.stderr)))?;
    let texts = |field: &str, key: &str| -> Vec<String> {
        record
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get(key)?.as_str().map(str::to_owned))
            .collect()
    };
    let mut named = texts("findings", "limit");
    named.extend(texts("findings", "what"));
    Ok(NativeScan {
        verdict: record
            .get("verdict")
            .and_then(Value::as_str)
            .ok_or("a scan states its verdict")?
            .to_owned(),
        detections: texts("detections", "name"),
        named,
    })
}
