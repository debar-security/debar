use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Failure, Outcome, release_binaries, run, workspace_root};

const CORPUS: [&str; 4] = ["Cargo.lock", "README.md", "PRODUCT.md", "AGENTS.md"];

pub struct SwapCost {
    pub instructions_to_open_the_newer: u64,
    pub private_bytes_with_one_image: u64,
    pub private_bytes_with_two_images: u64,
}

impl SwapCost {
    pub fn private_bytes_the_second_image_adds(&self) -> Outcome<u64> {
        self.private_bytes_with_two_images
            .checked_sub(self.private_bytes_with_one_image)
            .ok_or_else(|| {
                Failure(format!(
                    "fewer private bytes with two images ({}) than with one ({}): the readings are not comparable",
                    self.private_bytes_with_two_images, self.private_bytes_with_one_image
                ))
            })
    }
}

pub fn swap_cost(image: &Path, served_from: &Path) -> Outcome<SwapCost> {
    let memory = String::from_utf8(run(&mut swap(image, served_from, None)?)?)?;
    let before = instructions_until(image, served_from, "--end-before-the-open")?;
    let after = instructions_until(image, served_from, "--end-after-the-open")?;
    Ok(SwapCost {
        instructions_to_open_the_newer: after.checked_sub(before).ok_or_else(|| {
            Failure(format!(
                "ending after the open took fewer instructions ({after}) than ending before it ({before})"
            ))
        })?,
        private_bytes_with_one_image: printed(&memory, "private bytes with one image: ")?,
        private_bytes_with_two_images: printed(&memory, "private bytes with two images: ")?,
    })
}

fn instructions_until(image: &Path, served_from: &Path, ending: &str) -> Outcome<u64> {
    let profile = served_from.join("callgrind.out");
    let mut measured = Command::new("valgrind");
    measured
        .arg("--tool=callgrind")
        .arg("--separate-threads=yes")
        .arg(format!("--callgrind-out-file={}", profile.display()));
    let swapping = swap(image, served_from, Some(ending))?;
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

fn swap(image: &Path, served_from: &Path, ending: Option<&str>) -> Outcome<Command> {
    let served = served_from.join("served.image");
    if served.exists() {
        fs::remove_file(&served)?;
    }
    fs::copy(image, &served)?;
    fs::set_permissions(&served, fs::Permissions::from_mode(0o444))?;
    let mut command = Command::new(&release_binaries()?.swap_cost);
    command.args(ending).arg(&served).arg(image);
    command.args(CORPUS.iter().map(|name| workspace_root().join(name)));
    Ok(command)
}

fn printed(output: &str, label: &str) -> Outcome<u64> {
    output
        .lines()
        .find_map(|line| line.strip_prefix(label))
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| Failure(format!("swap-cost printed no \"{label}\": {output}")))
}

#[must_use]
pub fn served_from_the_temporary_directory(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}
