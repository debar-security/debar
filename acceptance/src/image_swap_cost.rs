use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

use crate::{Failure, Outcome, release_binaries, run, workspace_root};

const HEAP_KEPT_IN_THE_HEAP_REGION_AT_ITS_HIGH_WATER_MARK: &str = concat!(
    "glibc.malloc.arena_max=1:",
    "glibc.malloc.mmap_threshold=33554432:",
    "glibc.malloc.trim_threshold=1099511627776:",
    "glibc.malloc.top_pad=0"
);
const CORPUS: [&str; 4] = ["Cargo.lock", "README.md", "PRODUCT.md", "AGENTS.md"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub private_writable_bytes: u64,
    pub committed_private_bytes: u64,
    pub heap_region: bool,
    pub arena_reservations: u64,
    pub threads: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImagePlacement {
    MappedInPlace,
    Copied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryHeld {
    pub image_placement: ImagePlacement,
    pub with_one_image: Held,
    pub with_two_images: Held,
}

impl MemoryHeld {
    pub fn preconditions_hold(&self) -> Outcome<()> {
        for held in [self.with_one_image, self.with_two_images] {
            if !held.heap_region || held.arena_reservations > 0 {
                return Err(Failure(format!(
                    "the measurement's preconditions do not hold: glibc must grow the heap in the [heap] region and reserve no 64 MiB arena, but {held:?}"
                )));
            }
        }
        Ok(())
    }

    pub fn mapped_bytes_the_second_image_adds(&self) -> Outcome<u64> {
        self.preconditions_hold()?;
        self.with_two_images
            .private_writable_bytes
            .checked_sub(self.with_one_image.private_writable_bytes)
            .ok_or_else(|| {
                Failure(format!(
                    "fewer private writable bytes mapped with two images ({:?}) than with one ({:?}): the readings are not comparable",
                    self.with_two_images, self.with_one_image
                ))
            })
    }

    pub fn committed_bytes_the_second_image_adds(&self) -> Outcome<u64> {
        self.preconditions_hold()?;
        Ok(self
            .with_two_images
            .committed_private_bytes
            .saturating_sub(self.with_one_image.committed_private_bytes))
    }

    pub fn adds_no_thread(&self) -> Outcome<()> {
        if self.with_two_images.threads > self.with_one_image.threads {
            return Err(Failure(format!(
                "holding the second image added a thread: {:?} with one image, {:?} with two",
                self.with_one_image, self.with_two_images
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationPages {
    pub page_bytes: u64,
    pub spanned_by_the_write: u64,
    pub present_at_the_first_reading: u64,
    pub present_at_the_second_reading: u64,
    pub mapping_counted_at_the_first_reading: u64,
    pub mapping_present_at_the_first_reading: u64,
    pub mapping_counted_at_the_second_reading: u64,
    pub mapping_present_at_the_second_reading: u64,
}

pub fn memory_held(image: &Path, served_from: &Path, options: &[&str]) -> Outcome<MemoryHeld> {
    memory_held_as_printed(&printed_memory_held(image, served_from, options)?)
}

pub fn memory_held_writing_a_reservation(
    image: &Path,
    served_from: &Path,
    bytes: u64,
) -> Outcome<(MemoryHeld, ReservationPages)> {
    let printed = printed_memory_held(
        image,
        served_from,
        &["--touch-reserved", &bytes.to_string()],
    )?;
    Ok((
        memory_held_as_printed(&printed)?,
        reservation_pages(&printed)?,
    ))
}

fn printed_memory_held(image: &Path, served_from: &Path, options: &[&str]) -> Outcome<String> {
    let mut swapping = swap(image, served_from, options)?;
    swapping.env(
        "GLIBC_TUNABLES",
        HEAP_KEPT_IN_THE_HEAP_REGION_AT_ITS_HIGH_WATER_MARK,
    );
    Ok(String::from_utf8(run(&mut swapping)?)?)
}

fn memory_held_as_printed(printed: &str) -> Outcome<MemoryHeld> {
    Ok(MemoryHeld {
        image_placement: image_placement(printed)?,
        with_one_image: held(printed, "one image")?,
        with_two_images: held(printed, "two images")?,
    })
}

fn reservation_pages(printed: &str) -> Outcome<ReservationPages> {
    let label = "touched reservation: ";
    let unreadable = || {
        Failure(format!(
            "swap-cost printed no readable \"{label}\" line: {printed}"
        ))
    };
    let line = printed
        .lines()
        .find_map(|line| line.strip_prefix(label))
        .ok_or_else(unreadable)?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |word: &str| word.parse::<u64>().map_err(|_| unreadable());
    match words.as_slice() {
        [
            "page-bytes",
            page_bytes,
            "pages-spanned",
            spanned,
            "present-at-the-first-reading",
            before,
            "present-at-the-second-reading",
            after,
            "mapping-counted-at-the-first-reading",
            counted_before,
            "mapping-present-at-the-first-reading",
            present_before,
            "mapping-counted-at-the-second-reading",
            counted_after,
            "mapping-present-at-the-second-reading",
            present_after,
        ] => Ok(ReservationPages {
            page_bytes: number(page_bytes)?,
            spanned_by_the_write: number(spanned)?,
            present_at_the_first_reading: number(before)?,
            present_at_the_second_reading: number(after)?,
            mapping_counted_at_the_first_reading: number(counted_before)?,
            mapping_present_at_the_first_reading: number(present_before)?,
            mapping_counted_at_the_second_reading: number(counted_after)?,
            mapping_present_at_the_second_reading: number(present_after)?,
        }),
        _ => Err(unreadable()),
    }
}

fn image_placement(printed: &str) -> Outcome<ImagePlacement> {
    match printed
        .lines()
        .find_map(|line| line.strip_prefix("image placement: "))
    {
        Some("in place") => Ok(ImagePlacement::MappedInPlace),
        Some("copied") => Ok(ImagePlacement::Copied),
        _ => Err(Failure(format!(
            "swap-cost printed no readable \"image placement: \" line: {printed}"
        ))),
    }
}

fn held(printed: &str, images: &str) -> Outcome<Held> {
    let label = format!("held with {images}: ");
    let unreadable = || {
        Failure(format!(
            "swap-cost printed no readable \"{label}\" line: {printed}"
        ))
    };
    let line = printed
        .lines()
        .find_map(|line| line.strip_prefix(&label))
        .ok_or_else(unreadable)?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |word: &str| word.parse::<u64>().map_err(|_| unreadable());
    match words.as_slice() {
        [
            "private-writable-bytes",
            private_writable_bytes,
            "committed-private-bytes",
            committed_private_bytes,
            "heap-region",
            heap_region,
            "arena-reservations",
            arena_reservations,
            "threads",
            threads,
        ] => Ok(Held {
            private_writable_bytes: number(private_writable_bytes)?,
            committed_private_bytes: number(committed_private_bytes)?,
            heap_region: match *heap_region {
                "1" => true,
                "0" => false,
                _ => return Err(unreadable()),
            },
            arena_reservations: number(arena_reservations)?,
            threads: number(threads)?,
        }),
        _ => Err(unreadable()),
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

#[cfg(test)]
mod tests {
    use super::{Held, ImagePlacement, MemoryHeld};

    fn held(private_writable_bytes: u64) -> Held {
        Held {
            private_writable_bytes,
            committed_private_bytes: 0,
            heap_region: true,
            arena_reservations: 0,
            threads: 2,
        }
    }

    #[test]
    fn a_lower_mapped_reading_with_two_images_is_not_comparable() {
        let memory = MemoryHeld {
            image_placement: ImagePlacement::MappedInPlace,
            with_one_image: held(3_022_848),
            with_two_images: held(3_018_752),
        };

        assert!(memory.mapped_bytes_the_second_image_adds().is_err());
    }

    #[test]
    fn a_lower_committed_reading_with_two_images_is_no_growth() {
        let memory = MemoryHeld {
            image_placement: ImagePlacement::MappedInPlace,
            with_one_image: Held {
                committed_private_bytes: 786_432,
                ..held(3_022_848)
            },
            with_two_images: Held {
                committed_private_bytes: 761_856,
                ..held(3_141_632)
            },
        };

        assert!(matches!(
            memory.committed_bytes_the_second_image_adds(),
            Ok(0)
        ));
    }
}
