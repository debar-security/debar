#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use debar_image::{DECLARED_LENGTH_PREFIX_BYTES, Image, declared_image_length};
use debar_matching::{
    DEFAULT_SECOND_PASS_PROGRAMS, largest_armed_search_bytes, largest_matching_state_bytes,
};
use debar_platform::command_line::{arguments, environment_variables};
use debar_platform::mapped_file::{
    DEFAULT_COPY_DIRECTORY, DEFAULT_LARGEST_COPIED, DeclaredLength, MappedFile, MappingRules,
    Overlay, SharedFolder,
};
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};

fn main() -> ExitCode {
    let Some(path) = arguments().into_iter().next().map(PathBuf::from) else {
        say_if_anyone_listens(
            "usage: logical_state_bound IMAGE\n  Prints the most per-scan logical state a scan can hold.",
        );
        return ExitCode::from(2);
    };
    match bound(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            say_if_anyone_listens(&format!("logical_state_bound: {reason}"));
            ExitCode::FAILURE
        }
    }
}

fn bound(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let mapped = MappedFile::open(
        path,
        &MappingRules {
            copy_directory: &image_copy_directory(),
            largest_copied: DEFAULT_LARGEST_COPIED,
            declared_length: DeclaredLength {
                prefix_bytes: DECLARED_LENGTH_PREFIX_BYTES,
                of: declared_image_length,
            },
            overlay: Overlay::Copied,
            shared_folder: SharedFolder::NotDeclared,
        },
    )?;
    let image = Image::open(mapped.bytes())?;
    let search = largest_armed_search_bytes(DEFAULT_SECOND_PASS_PROGRAMS);
    let matching_state = largest_matching_state_bytes(&image)?;
    let total = matching_state.saturating_add(search);
    standard_output().write(&format!("largest per-scan logical state: {total} bytes ({} KiB), of which the search of a second pass is at most {search} bytes and the rest, {matching_state} bytes, is held within memory.matching-state\n",
        total / 1024))?;
    Ok(())
}

fn image_copy_directory() -> std::path::PathBuf {
    environment_variables()
        .into_iter()
        .find(|(name, _)| name == "DEBAR_IMAGE__COPY_DIRECTORY")
        .map_or_else(
            || std::path::PathBuf::from(DEFAULT_COPY_DIRECTORY),
            |(_, directory)| std::path::PathBuf::from(directory),
        )
}
