#![forbid(unsafe_code)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[path = "../../tests/builders/lzma_symbols.rs"]
#[allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod lzma_symbols;

use acceptance::ole2_document::{
    Layout, Node, directory_entry_offset, ole2_document_with_layout, sector_offset,
};
use acceptance::produced_bytes::BYTES_NO_TEXT_HOLDS;
use acceptance::xz_files::{Check, lzma2_block, xz_stream};
use acceptance::{Failure, Outcome, official_image, processor_model, release_binaries};
use acceptance::{target_directory, workspace_root};
use flate2::Compression;
use flate2::write::GzEncoder;
use lzma_symbols::{LARGEST_LZMA2_CHUNK, Lzma2Chunks, lcg};

const STREAM_BYTES: usize = 6 * 1024 * 1024;
const SECTOR_BYTES: usize = 512;
const FAT_ENTRIES_PER_SECTOR: usize = SECTOR_BYTES / 4;
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FIRST_CHILD: usize = 1;
const STARTING_SECTOR_IN_ENTRY: usize = 116;
const RUNS: usize = 7;
const HELD: [&str; 2] = ["unbounded", "0B"];
const FIRST_PICK: u64 = 0x9E37_79B9_7F4A_7C15;
const DICTIONARY_BYTES: usize = 32 * 1024 * 1024;
const MATCHES: usize = 200_000;
const MATCH_LENGTH: usize = 16;
const FAR_FROM: usize = 2 * 1024 * 1024;
const NEAR_FROM: usize = 256 * 1024;
const NEAR_SPAN: usize = 512 * 1024;
const PACKED_PER_CHUNK: usize = 60_000;
const XZ_64_MIB_DICTIONARY: u8 = 28;
const SEQUENTIAL_FILTERS: [(&str, u8); 2] = [("x86", 0x04), ("ARM-Thumb", 0x08)];
const CHECKPOINT_SPACING: usize = 4096;
const BRANCH_LOOKAHEAD: usize = 4;
const BYTES_CONVERTED_AGAIN_FOR_A_UNIT: f64 = 2.0;
const NANOSECONDS_FOR_A_UNIT: f64 = 31.66;
const UNITS_FOR_A_READ_OF_A_FEW_BYTES: f64 = 4.25;
const UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL: f64 = 136.0;

fn main() -> std::process::ExitCode {
    match measure() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(Failure(reason)) => {
            eprintln!("miss-cost: {reason}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn measure() -> Outcome<()> {
    let directory = target_directory().join("miss-cost");
    if directory.exists() {
        fs::remove_dir_all(&directory)?;
    }
    fs::create_dir_all(&directory)?;
    let image = official_image()?.image;
    let debar = release_binaries()?.debar.clone();
    let contents = stream_contents();
    let (document, layout) = ole2_document_with_layout(&[Node::stream("Data", &contents)]);
    let mut scattered = document.clone();
    let hops = scatter_the_first_child_s_chain(&mut scattered, layout)?;
    let in_order = gzipped(&directory.join("in-order.gz"), &document)?;
    let out_of_order = gzipped(&directory.join("scattered.gz"), &scattered)?;
    for file in [&in_order, &out_of_order] {
        stream_reaches_matching_spilled(&debar, &image, file)?;
    }

    println!(
        "miss-cost on {} ({}): an OLE2 stream of {STREAM_BYTES} bytes in a gzip file, its {hops} sectors in order or scattered, median of {RUNS} runs of `debar scan`",
        processor_model(),
        std::env::consts::ARCH
    );
    println!("| chain | held without bound | held none (spilled) | spilled less held |");
    println!("| --- | ---: | ---: | ---: |");
    let mut extra = Vec::new();
    for (name, file) in [("in order", &in_order), ("scattered", &out_of_order)] {
        let [held, spilled] = HELD.map(|held| median_seconds(&debar, &image, file, held));
        let (held, spilled) = (held?, spilled?);
        println!(
            "| {name} | {:.1} ms | {:.1} ms | {:.1} ms |",
            held * 1e3,
            spilled * 1e3,
            (spilled - held) * 1e3
        );
        extra.push(spilled - held);
    }
    if let [in_order, scattered] = extra.as_slice() {
        println!(
            "scattering costs {:.0} ns a sector hop more spilled than held",
            (scattered - in_order) / f64::from(u32::try_from(hops)?) * 1e9
        );
    }
    far_matches_over_a_spilled_dictionary(&debar, &image, &directory)
}

fn far_matches_over_a_spilled_dictionary(
    debar: &Path,
    image: &Path,
    directory: &Path,
) -> Outcome<()> {
    let near = directory.join("near-matches.xz");
    let far = directory.join("far-matches.xz");
    fs::write(&near, xz_of_matches(Reach::Near, &[]))?;
    fs::write(&far, xz_of_matches(Reach::Far, &[]))?;
    println!(
        "miss-cost on {} ({}): an xz block of {DICTIONARY_BYTES} stored bytes then {MATCHES} matches of {MATCH_LENGTH} bytes, near (within the decoder's recent output) or far (into the dictionary, read back from the store), median of {RUNS} runs of `debar scan`",
        processor_model(),
        std::env::consts::ARCH
    );
    println!(
        "| matches | held without bound | held none (spilled) | pages opened from the spill |"
    );
    println!("| --- | ---: | ---: | ---: |");
    let mut timings = Vec::new();
    for (name, file) in [("near", &near), ("far", &far)] {
        let [held, spilled] = HELD.map(|held| median_seconds(debar, image, file, held));
        let (held, spilled) = (held?, spilled?);
        let pages = pages_opened_from_the_spill(debar, image, file)?;
        println!(
            "| {name} | {:.1} ms | {:.1} ms | {pages} |",
            held * 1e3,
            spilled * 1e3
        );
        timings.push((held, spilled, pages));
    }
    let [
        (near_held, near_spilled, near_pages),
        (far_held, far_spilled, far_pages),
    ] = timings.as_slice()
    else {
        return Err(Failure("two timings were not taken".to_owned()));
    };
    let matches = f64::from(u32::try_from(MATCHES)?);
    let held_read = (far_held - near_held) / matches * 1e9;
    let extra_pages = far_pages
        .checked_sub(*near_pages)
        .filter(|extra| *extra > 0)
        .ok_or_else(|| {
            Failure(format!(
                "the far file opened {far_pages} pages from the spill and the near file {near_pages}, so there is no page cost to divide by"
            ))
        })?;
    let pages = f64::from(u32::try_from(extra_pages)?);
    let spilled_page = ((far_spilled - near_spilled) - (far_held - near_held)) / pages * 1e9;
    println!(
        "a far match read back from held content costs {held_read:.0} ns more than a near one, against the {:.0} ns of its read's share; each page a far match opens from the spill costs {spilled_page:.0} ns more, against the {:.0} ns it is charged",
        UNITS_FOR_A_READ_OF_A_FEW_BYTES * NANOSECONDS_FOR_A_UNIT,
        UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL * NANOSECONDS_FOR_A_UNIT
    );
    let average_converted = f64::from(u32::try_from(
        CHECKPOINT_SPACING / 2 + MATCH_LENGTH + BRANCH_LOOKAHEAD,
    )?);
    for ((filter_name, filter), content) in SEQUENTIAL_FILTERS.into_iter().flat_map(|filter| {
        [
            (filter, Content::Random),
            (filter, Content::DenseWithBranches),
        ]
    }) {
        let mut held = Vec::new();
        for reach in [Reach::Near, Reach::Far] {
            let file = directory.join(format!("{reach:?}-matches-{filter_name}-{content:?}.xz"));
            fs::write(&file, xz_of_matches_over(reach, &[filter], content))?;
            held.push(median_seconds(debar, image, &file, HELD[0])?);
        }
        let [filtered_near, filtered_far] = held.as_slice() else {
            return Err(Failure("two filtered timings were not taken".to_owned()));
        };
        let converted_again =
            ((filtered_far - filtered_near) - (far_held - near_held)) / matches * 1e9;
        println!(
            "a far match in a block filtered by {filter_name} over {content:?} content, converted again from its checkpoint, costs {converted_again:.0} ns more than an unfiltered one, {:.2} ns for each of the {average_converted:.0} bytes it converts again on average, against the {:.0} ns charged for them",
            converted_again / average_converted,
            average_converted / BYTES_CONVERTED_AGAIN_FOR_A_UNIT * NANOSECONDS_FOR_A_UNIT
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Near,
    Far,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    Random,
    DenseWithBranches,
}

fn xz_of_matches(reach: Reach, pre_filters: &[u8]) -> Vec<u8> {
    xz_of_matches_over(reach, pre_filters, Content::Random)
}

fn dense_with_branches(pre_filters: &[u8]) -> Vec<u8> {
    let mut content = lcg(DICTIONARY_BYTES, 11);
    let thumb = pre_filters.contains(&SEQUENTIAL_FILTERS[1].1);
    let width = if thumb { 4 } else { 5 };
    for branch in content.chunks_exact_mut(width) {
        if let [first, second, _, fourth, ..] = branch {
            if thumb {
                *second = 0xF0 | (*second & 0x07);
                *fourth = 0xF8 | (*fourth & 0x07);
            } else {
                *first = 0xE8;
            }
        }
    }
    content
}

fn xz_of_matches_over(reach: Reach, pre_filters: &[u8], content: Content) -> Vec<u8> {
    let mut dictionary = match content {
        Content::Random => lcg(DICTIONARY_BYTES, 11),
        Content::DenseWithBranches => dense_with_branches(pre_filters),
    };
    if let Some(start) = dictionary.get_mut(..BYTES_NO_TEXT_HOLDS.len()) {
        start.copy_from_slice(&BYTES_NO_TEXT_HOLDS);
    }
    let mut chunks = Lzma2Chunks::new();
    chunks.stored(&dictionary);
    let mut state = FIRST_PICK;
    for _ in 0..MATCHES {
        if chunks.symbols.packed_so_far() > PACKED_PER_CHUNK
            || chunks.unpacked_in_the_chunk().saturating_add(MATCH_LENGTH) > LARGEST_LZMA2_CHUNK
        {
            chunks.end_the_chunk();
        }
        state = next_pick(state);
        let pick = usize::try_from(state >> 16).unwrap_or(0);
        let distance = match reach {
            Reach::Near => NEAR_FROM.saturating_add(pick.checked_rem(NEAR_SPAN).unwrap_or(0)),
            Reach::Far => FAR_FROM.saturating_add(
                pick.checked_rem(DICTIONARY_BYTES.saturating_sub(FAR_FROM))
                    .unwrap_or(0),
            ),
        };
        chunks.symbols.copied_match(distance, MATCH_LENGTH);
    }
    let (lzma2, contents) = chunks.finish();
    xz_stream(
        &[lzma2_block(
            lzma2,
            &contents,
            Check::None,
            XZ_64_MIB_DICTIONARY,
            pre_filters,
        )],
        Check::None,
    )
}

const fn next_pick(mut state: u64) -> u64 {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    state
}

fn pages_opened_from_the_spill(debar: &Path, image: &Path, file: &Path) -> Outcome<u64> {
    let output = Command::new(debar)
        .env_clear()
        .current_dir(workspace_root())
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg("--memory.produced-bytes=0B")
        .arg(file)
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let ending: serde_json::Value = serde_json::from_str(text.lines().last().unwrap_or("{}"))?;
    let finished = output.status.success()
        && ending.get("ending").and_then(serde_json::Value::as_str) == Some("complete");
    if !finished {
        return Err(Failure(format!(
            "{} did not finish its scan ({}): {ending}",
            file.display(),
            output.status
        )));
    }
    ending
        .get("pages-opened-from-the-spill")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            Failure(format!(
                "{} ended without counting its pages: {ending}",
                file.display()
            ))
        })
}

fn stream_contents() -> Vec<u8> {
    let mut contents = Vec::with_capacity(STREAM_BYTES);
    let mut line = 0u64;
    while contents.len() < STREAM_BYTES {
        contents.extend_from_slice(
            format!("sector line {line:012} of a scattered stream\n").as_bytes(),
        );
        line = line.saturating_add(1);
    }
    contents.truncate(STREAM_BYTES);
    contents
}

fn gzipped(path: &Path, bytes: &[u8]) -> Outcome<PathBuf> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes)?;
    fs::write(path, encoder.finish()?)?;
    Ok(path.to_path_buf())
}

fn stream_reaches_matching_spilled(debar: &Path, image: &Path, file: &Path) -> Outcome<()> {
    let output = Command::new(debar)
        .env_clear()
        .current_dir(workspace_root())
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg("--memory.produced-bytes=0B")
        .arg(file)
        .output()?;
    let whole_stream = format!("\"length\":{STREAM_BYTES}");
    if !output.status.success() || !String::from_utf8_lossy(&output.stdout).contains(&whole_stream)
    {
        return Err(Failure(format!(
            "{} does not hand matching its OLE2 stream of {STREAM_BYTES} bytes, so its scans measure no sector hops",
            file.display()
        )));
    }
    Ok(())
}

fn median_seconds(debar: &Path, image: &Path, file: &Path, held: &str) -> Outcome<f64> {
    let mut seconds = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let started = Instant::now();
        let output = Command::new(debar)
            .env_clear()
            .current_dir(workspace_root())
            .arg("scan")
            .arg("--image")
            .arg(image)
            .arg(format!("--memory.produced-bytes={held}"))
            .arg(file)
            .output()?;
        seconds.push(started.elapsed().as_secs_f64());
        if !matches!(output.status.code(), Some(0 | 1)) {
            return Err(Failure(format!(
                "debar scan of {} holding {held} ended {:?}: {}",
                file.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
    }
    seconds.sort_by(f64::total_cmp);
    Ok(seconds
        .get(RUNS.checked_div(2).unwrap_or(0))
        .copied()
        .unwrap_or(0.0))
}

fn scatter_the_first_child_s_chain(document: &mut [u8], layout: Layout) -> Outcome<usize> {
    let entry = directory_entry_offset(layout, FIRST_CHILD);
    let start = read_u32(document, entry.saturating_add(STARTING_SECTOR_IN_ENTRY))?;
    let mut chain = vec![start];
    while let Some(&last) = chain.last() {
        let next = read_u32(document, fat_entry_offset(last))?;
        if next == END_OF_CHAIN {
            break;
        }
        chain.push(next);
    }
    let sectors: Vec<Vec<u8>> = chain
        .iter()
        .map(|&sector| sector_bytes(document, sector).map(<[u8]>::to_vec))
        .collect::<Outcome<_>>()?;
    let mut placed = chain.clone();
    shuffle(&mut placed);
    for (logical, &physical) in placed.iter().enumerate() {
        let bytes = sectors.get(logical).ok_or("a sector beyond the chain")?;
        let at = sector_offset(physical);
        document
            .get_mut(at..at.saturating_add(SECTOR_BYTES))
            .ok_or("a sector beyond the document")?
            .copy_from_slice(bytes);
        let next = placed
            .get(logical.saturating_add(1))
            .copied()
            .unwrap_or(END_OF_CHAIN);
        write_u32(document, fat_entry_offset(physical), next)?;
    }
    write_u32(
        document,
        entry.saturating_add(STARTING_SECTOR_IN_ENTRY),
        *placed.first().ok_or("an empty chain")?,
    )?;
    Ok(chain.len())
}

fn fat_entry_offset(sector: u32) -> usize {
    let sector = usize::try_from(sector).unwrap_or(usize::MAX);
    let fat_sector = u32::try_from(
        sector
            .checked_div(FAT_ENTRIES_PER_SECTOR)
            .unwrap_or(usize::MAX),
    )
    .unwrap_or(u32::MAX);
    let within = sector.checked_rem(FAT_ENTRIES_PER_SECTOR).unwrap_or(0);
    sector_offset(fat_sector).saturating_add(within.saturating_mul(4))
}

fn sector_bytes(document: &[u8], sector: u32) -> Outcome<&[u8]> {
    let at = sector_offset(sector);
    Ok(document
        .get(at..at.saturating_add(SECTOR_BYTES))
        .ok_or("a sector beyond the document")?)
}

fn read_u32(document: &[u8], at: usize) -> Outcome<u32> {
    let bytes = document
        .get(at..at.saturating_add(4))
        .ok_or("a field beyond the document")?;
    Ok(u32::from_le_bytes(bytes.try_into()?))
}

fn write_u32(document: &mut [u8], at: usize, value: u32) -> Outcome<()> {
    document
        .get_mut(at..at.saturating_add(4))
        .ok_or("a field beyond the document")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn shuffle(sectors: &mut [u32]) {
    let mut state = FIRST_PICK;
    for last in (1..sectors.len()).rev() {
        state = next_pick(state);
        let pick = usize::try_from(
            state
                .checked_rem(u64::try_from(last.saturating_add(1)).unwrap_or(1))
                .unwrap_or(0),
        )
        .unwrap_or(0);
        sectors.swap(last, pick);
    }
}
