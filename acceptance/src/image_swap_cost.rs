use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Failure, Outcome, release_binaries, run, workspace_root};

const CORPUS: [&str; 4] = ["Cargo.lock", "README.md", "PRODUCT.md", "AGENTS.md"];

pub struct SwapCost {
    pub instructions_to_open_the_newer: u64,
    pub heap_bytes_with_one_image: u64,
    pub heap_bytes_with_two_images: u64,
}

impl SwapCost {
    pub fn heap_bytes_the_second_image_adds(&self) -> Outcome<u64> {
        self.heap_bytes_with_two_images
            .checked_sub(self.heap_bytes_with_one_image)
            .ok_or_else(|| {
                Failure(format!(
                    "fewer heap bytes with two images ({}) than with one ({}): the readings are not comparable",
                    self.heap_bytes_with_two_images, self.heap_bytes_with_one_image
                ))
            })
    }
}

pub fn swap_cost(image: &Path, served_from: &Path) -> Outcome<SwapCost> {
    let with_one_image = heap_bytes_at(image, served_from, "--end-with-one-image")?;
    let with_two_images = heap_bytes_at(image, served_from, "--end-with-two-images")?;
    let before = instructions_until(image, served_from, "--end-before-the-open")?;
    let after = instructions_until(image, served_from, "--end-after-the-open")?;
    Ok(SwapCost {
        instructions_to_open_the_newer: after.checked_sub(before).ok_or_else(|| {
            Failure(format!(
                "ending after the open took fewer instructions ({after}) than ending before it ({before})"
            ))
        })?,
        heap_bytes_with_one_image: with_one_image,
        heap_bytes_with_two_images: with_two_images,
    })
}

fn heap_bytes_at(image: &Path, served_from: &Path, ending: &str) -> Outcome<u64> {
    let profile = served_from.join("massif.out");
    let mut measured = Command::new("valgrind");
    measured
        .arg("--tool=massif")
        .arg(format!("--massif-out-file={}", profile.display()));
    let swapping = swap(image, served_from, ending)?;
    measured
        .arg(swapping.get_program())
        .args(swapping.get_args());
    run(&mut measured)?;
    heap_at_the_end(&profile)
}

fn heap_at_the_end(profile: &Path) -> Outcome<u64> {
    let text = fs::read_to_string(profile)?;
    let mut useful = None;
    let mut held = None;
    for line in text.lines() {
        if let Some(bytes) = line.strip_prefix("mem_heap_B=") {
            useful = Some(bytes.trim().parse::<u64>()?);
        } else if let Some(bytes) = line.strip_prefix("mem_heap_extra_B=") {
            let extra: u64 = bytes.trim().parse()?;
            held = useful.map(|useful| useful.saturating_add(extra));
        }
    }
    held.ok_or_else(|| Failure(format!("{} holds no heap snapshot", profile.display())))
}

fn instructions_until(image: &Path, served_from: &Path, ending: &str) -> Outcome<u64> {
    let profile = served_from.join("callgrind.out");
    let mut measured = Command::new("valgrind");
    measured
        .arg("--tool=callgrind")
        .arg("--separate-threads=yes")
        .arg(format!("--callgrind-out-file={}", profile.display()));
    let swapping = swap(image, served_from, ending)?;
    measured
        .arg(swapping.get_program())
        .args(swapping.get_args());
    run(&mut measured)?;
    let opening_thread = served_from.join("callgrind.out-01");
    let text = fs::read_to_string(&opening_thread)?;
    text.lines()
        .find_map(|line| line.strip_prefix("summary:"))
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| {
            Failure(format!(
                "{} holds no instruction total",
                opening_thread.display()
            ))
        })
}

fn swap(image: &Path, served_from: &Path, ending: &str) -> Outcome<Command> {
    let served = served_from.join("served.image");
    if served.exists() {
        fs::remove_file(&served)?;
    }
    fs::copy(image, &served)?;
    fs::set_permissions(&served, fs::Permissions::from_mode(0o444))?;
    let mut command = Command::new(&release_binaries()?.swap_cost);
    command.arg(ending).arg(&served).arg(image);
    command.args(CORPUS.iter().map(|name| workspace_root().join(name)));
    Ok(command)
}

#[must_use]
pub fn served_from_the_temporary_directory(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}
