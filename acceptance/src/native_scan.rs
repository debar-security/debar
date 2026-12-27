use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::result_schema::result_line;
use crate::{Failure, Outcome, release_binaries, write_file};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeScan {
    pub verdict: String,
    pub detections: Vec<String>,
    pub named: Vec<String>,
}

impl NativeScan {
    #[must_use]
    pub fn signatures_found(&self) -> Vec<String> {
        let mut names = self.detections.clone();
        names.sort();
        names.dedup();
        names
    }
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
    let record = result_line(&output.stdout).map_err(|Failure(reason)| {
        format!("{reason}: {}", String::from_utf8_lossy(&output.stderr))
    })?;
    let texts = |field: &str, keys: &[&str]| -> Vec<String> {
        record
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| keys.iter().find_map(|key| entry.get(*key)?.as_str()))
            .map(str::to_owned)
            .collect()
    };
    Ok(NativeScan {
        verdict: record
            .get("verdict")
            .and_then(Value::as_str)
            .ok_or("a scan states its verdict")?
            .to_owned(),
        detections: texts("detections", &["name"]),
        named: texts("findings", &["limit", "what"]),
    })
}
