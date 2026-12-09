use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Failure, Outcome, release_binaries, run, workspace_root};

const HEAP_GROWTH_KEPT_IN_THE_HEAP_REGION: &str =
    "glibc.malloc.arena_max=1:glibc.malloc.mmap_threshold=33554432";
const CORPUS: [&str; 4] = ["Cargo.lock", "README.md", "PRODUCT.md", "AGENTS.md"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub heap_bytes: u64,
    pub anonymous_regions: u64,
    pub threads: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryHeld {
    pub with_one_image: Held,
    pub with_two_images: Held,
}

impl MemoryHeld {
    pub fn heap_bytes_the_second_image_adds(&self) -> Outcome<u64> {
        self.with_two_images
            .heap_bytes
            .checked_sub(self.with_one_image.heap_bytes)
            .ok_or_else(|| {
                Failure(format!(
                    "less heap with two images ({:?}) than with one ({:?}): the readings are not comparable",
                    self.with_two_images, self.with_one_image
                ))
            })
    }

    pub fn adds_no_anonymous_region_or_thread(&self) -> Outcome<()> {
        let (one, two) = (self.with_one_image, self.with_two_images);
        if two.anonymous_regions > one.anonymous_regions || two.threads > one.threads {
            return Err(Failure(format!(
                "holding the second image added anonymous regions or threads outside the heap: {one:?} with one image, {two:?} with two"
            )));
        }
        Ok(())
    }
}

pub struct SwapCost {
    pub instructions_to_open_the_newer: u64,
    pub memory: MemoryHeld,
}

pub fn swap_cost(image: &Path, served_from: &Path) -> Outcome<SwapCost> {
    let memory = memory_held(image, served_from, &[])?;
    let before = instructions_until(image, served_from, "--end-before-the-open")?;
    let after = instructions_until(image, served_from, "--end-after-the-open")?;
    Ok(SwapCost {
        instructions_to_open_the_newer: after.checked_sub(before).ok_or_else(|| {
            Failure(format!(
                "ending after the open took fewer instructions ({after}) than ending before it ({before})"
            ))
        })?,
        memory,
    })
}

pub fn memory_held(image: &Path, served_from: &Path, options: &[&str]) -> Outcome<MemoryHeld> {
    let mut swapping = swap(image, served_from, options)?;
    swapping.env("GLIBC_TUNABLES", HEAP_GROWTH_KEPT_IN_THE_HEAP_REGION);
    let printed = String::from_utf8(run(&mut swapping)?)?;
    Ok(MemoryHeld {
        with_one_image: held(&printed, "one image")?,
        with_two_images: held(&printed, "two images")?,
    })
}

fn held(printed: &str, images: &str) -> Outcome<Held> {
    let label = format!("held with {images}: ");
    let numbers: Vec<u64> = printed
        .lines()
        .find_map(|line| line.strip_prefix(&label))
        .into_iter()
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.parse().ok())
        .collect();
    match numbers.as_slice() {
        [heap_bytes, anonymous_regions, threads] => Ok(Held {
            heap_bytes: *heap_bytes,
            anonymous_regions: *anonymous_regions,
            threads: *threads,
        }),
        _ => Err(Failure(format!(
            "swap-cost printed no \"{label}\" count: {printed}"
        ))),
    }
}

fn instructions_until(image: &Path, served_from: &Path, ending: &str) -> Outcome<u64> {
    let profile = served_from.join("callgrind.out");
    let mut measured = Command::new("valgrind");
    measured
        .arg("--tool=callgrind")
        .arg("--separate-threads=yes")
        .arg(format!("--callgrind-out-file={}", profile.display()));
    let swapping = swap(image, served_from, &[ending])?;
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

fn swap(image: &Path, served_from: &Path, options: &[&str]) -> Outcome<Command> {
    let served = served_from.join("served.image");
    if served.exists() {
        fs::remove_file(&served)?;
    }
    fs::copy(image, &served)?;
    fs::set_permissions(&served, fs::Permissions::from_mode(0o444))?;
    let mut command = Command::new(&release_binaries()?.swap_cost);
    command.args(options).arg(&served).arg(image);
    command.args(CORPUS.iter().map(|name| workspace_root().join(name)));
    Ok(command)
}

#[must_use]
pub fn served_from_the_temporary_directory(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}
