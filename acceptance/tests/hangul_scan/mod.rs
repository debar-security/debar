use std::process::Command;

use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const SIGNATURES: &str = "Test.Body:0:*:424f4459544f46494e44\n";

pub struct Scanned {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

impl Scanned {
    pub fn by(file_types: &str, test: &str) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("types.ftm"), file_types.as_bytes()).unwrap();
        write_file(&databases.join("local.ndb"), SIGNATURES.as_bytes()).unwrap();
        let compiled = compile(&databases, &directory, "hangul").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    pub fn objects(&self, document: &[u8], options: &[&str]) -> Vec<Value> {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let all = [&["--every-match"], options].concat();
        comparison_report_objects(&self.compiled.image, &all, &input, &self.directory).unwrap()
    }

    pub fn children(&self, document: &[u8], options: &[&str]) -> Vec<String> {
        let found = self.objects(document, options);
        let top = found[0]["id"].clone();
        found
            .iter()
            .filter(|object| object["parent"] == top)
            .map(|object| object["sha256"].as_str().unwrap().to_owned())
            .collect()
    }

    pub fn as_the_reference(&self, document: &[u8]) -> Vec<String> {
        sorted(self.children(document, &[]).into_iter())
    }

    pub fn natively(&self, document: &[u8]) -> Vec<String> {
        sorted(
            self.children(document, &["--unproved-extra-content"])
                .into_iter(),
        )
    }

    pub fn detects(&self, document: &[u8]) -> bool {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let result = native_scan(&self.compiled.image, &[], &input).unwrap();
        !result["detections"].as_array().unwrap().is_empty()
    }

    pub fn findings(&self, document: &[u8]) -> Vec<String> {
        self.findings_under(&[], document)
    }

    pub fn findings_under(&self, settings: &[&str], document: &[u8]) -> Vec<String> {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let result = native_scan(&self.compiled.image, settings, &input).unwrap();
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| {
                ["limit", "what"]
                    .iter()
                    .find_map(|named| finding[*named].as_str())
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    pub fn work(&self, document: &[u8]) -> f64 {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let output = run(Command::new(&release_binaries().unwrap().debar)
            .arg("measure-scan")
            .arg("--image")
            .arg(&self.compiled.image)
            .arg(&input))
        .unwrap();
        let measured: Value = serde_json::from_slice(&output).unwrap();
        measured["work_units"].as_f64().unwrap()
    }
}

fn sorted(hashes: impl Iterator<Item = String>) -> Vec<String> {
    let mut hashes: Vec<String> = hashes.collect();
    hashes.sort();
    hashes
}

pub fn hashes(objects: &[&[u8]]) -> Vec<String> {
    sorted(
        objects
            .iter()
            .map(|object| lowercase_hex(&Sha256::digest(object))),
    )
}

pub fn text(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(length)
        .collect()
}

pub fn noise(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|part| Sha256::digest(format!("{part} of {name}")))
        .take(length)
        .collect()
}
