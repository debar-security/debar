use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::Value;

use crate::bzip2_files::bzip2_file;
use crate::held_bytes_losses::{
    Holder, Seen, Sighted, losses_the_held_bytes_limit_explains, objects_correspond,
};
use crate::ole2_document::{Node, ole2_document};
use crate::scan_speed::{BZIP2_SLICE, BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM, benchmark_slices};
use crate::scan_time_stop::{
    AlertKind, DerivedEnding, DerivedReport, DerivedVerdict, Noted, ScanTimeStop,
    reads_cut_short_by_the_stop, the_report_sightings_leave,
};
use crate::vba_project::{Module, compressed, dir_stream, minimal_vba_project_stream};
use crate::zip_archive::{Member, zip_archive};
use crate::{Outcome, pinned_databases, release_binaries, run, write_file};

pub const UNBOUNDED: &str = "unbounded";
pub const NONE_HELD: &str = "0B";

const MEBIBYTE: usize = 1024 * 1024;
const LARGE_STREAM_LINE: &[u8] = b"some text of a page ";
const OBJECT_STREAM_BYTES: usize = 63 * 1024;
const OBJECT_STREAMS_PAST_THE_DEFAULT_ROOM: usize = 270;
const OBJECT_NUMBERS_IN_STREAMS: usize = 1000;
const TRAILER: &[u8] = b"trailer\n<</Root 1 0 R>>\n%%EOF\n";
const MODULE_SOURCE: &[u8] = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";
const PRODUCERS_ONLY: &str = "https://github.com/debar-security/debar/issues/92";
const DECODED_AGAIN_ON_EVERY_READ: &str = "https://github.com/debar-security/debar/issues/72";
const DECODING_AGAIN_SPENDS_THE_SCAN_TIME: &str =
    "https://github.com/debar-security/debar/issues/203";
const SCAN_TIME_LIMIT: &str = "ScanTime";
const DEFAULT_SCAN_TIME_MILLISECONDS: u64 = 120_000;
const DECODED_AGAIN_BYTES: usize = 24 * MEBIBYTE;
const RUN_OF_ONE_BYTE: usize = 255;
const HELD_BYTES_LIMIT: &str = "MostProducedBytesHeld";
const OBJECT: &str = "object";
const PARENT: &str = "parent";
const ALLOWANCE_SPENT_START: &str = "scanning read more than the ";
const ALLOWANCE_SPENT_END: &str = " bytes this scan is allowed to read";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownDifference {
    VbaProjectTextLeftOut,
    ReadAllowanceSpentProducingAgain,
    ScanTimeSpentProducingAgain,
}

impl KnownDifference {
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::VbaProjectTextLeftOut => {
                "audit A1 and A6: VBA project text whose dir stream cannot be held is left out, and the OLE2 names the held-bytes limit"
            }
            Self::ReadAllowanceSpentProducingAgain => {
                "content produced again reads its source again, and those reads spend the read allowance, so the scan holding none stops early"
            }
            Self::ScanTimeSpentProducingAgain => {
                "content produced again is decoded again, and that work spends the scan time, so the scan holding none stops early"
            }
        }
    }

    #[must_use]
    pub const fn issue(self) -> &'static str {
        match self {
            Self::VbaProjectTextLeftOut => PRODUCERS_ONLY,
            Self::ReadAllowanceSpentProducingAgain => DECODED_AGAIN_ON_EVERY_READ,
            Self::ScanTimeSpentProducingAgain => DECODING_AGAIN_SPENDS_THE_SCAN_TIME,
        }
    }

    #[must_use]
    pub const fn once_seen_alike(self) -> &'static str {
        match self {
            Self::VbaProjectTextLeftOut => {
                "remove its mark from acceptance/src/produced_bytes.rs and its producer's rule from is_left_out_of in acceptance/src/held_bytes_losses.rs, which the fuzz oracle shares"
            }
            Self::ReadAllowanceSpentProducingAgain => {
                "remove its mark from acceptance/src/produced_bytes.rs; the fuzz oracle has no tolerance for it"
            }
            Self::ScanTimeSpentProducingAgain => {
                "remove its case from the married test and the_scan_time_limit_reached_sooner_explains from the fuzz oracle"
            }
        }
    }

    pub fn shows_in(self, unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
        match self {
            Self::VbaProjectTextLeftOut => {
                let left_out = left_out_and_named(unbounded, none_held)?;
                vba_project_text_alone(&left_out)
            }
            Self::ReadAllowanceSpentProducingAgain => {
                stopped_on_the_read_allowance(unbounded, none_held)
            }
            Self::ScanTimeSpentProducingAgain => stopped_on_the_scan_time(unbounded, none_held),
        }
    }
}

pub struct CorpusFile {
    pub path: PathBuf,
    pub known_difference: Option<KnownDifference>,
    pub part_matched_whole: Option<u64>,
}

pub fn produced_bytes_corpus(into: &Path) -> Outcome<Vec<CorpusFile>> {
    let built = into.join("built");
    fs::create_dir_all(&built)?;
    let mut corpus = vec![CorpusFile {
        path: pinned_databases()?.join("bytecode.cvd"),
        known_difference: None,
        part_matched_whole: None,
    }];
    for (kind, files) in benchmark_slices(&into.join("slices"))? {
        corpus.extend(files.into_iter().map(|path| {
            CorpusFile {
                known_difference: spends_the_read_allowance_producing_again(&kind, &path)
                    .then_some(KnownDifference::ReadAllowanceSpentProducingAgain),
                part_matched_whole: None,
                path,
            }
        }));
    }
    let built_files = [(
        "vba-project.doc",
        vba_document(),
        KnownDifference::VbaProjectTextLeftOut,
    )];
    for (name, contents, known_difference) in built_files {
        let path = built.join(name);
        write_file(&path, &contents)?;
        corpus.push(CorpusFile {
            path,
            known_difference: Some(known_difference),
            part_matched_whole: None,
        });
    }
    let large_stream_text = large_stream_text();
    for (name, contents, part_matched_whole) in [
        ("script.pdf", pdf_with_a_script(), None),
        (
            "object-streams-past-the-default-room.pdf",
            pdf_with_object_streams_past_the_default_room()?,
            None,
        ),
        (
            "script-pdf-in-a.zip",
            zip_archive(&[Member::deflated("script.pdf", &pdf_with_a_script())]),
            None,
        ),
        (
            "large-stream.pdf",
            pdf_with_one_flate_stream("", &large_stream_text)?,
            Some(u64::try_from(large_stream_text.len())?),
        ),
    ] {
        let path = built.join(name);
        write_file(&path, &contents)?;
        corpus.push(CorpusFile {
            path,
            known_difference: None,
            part_matched_whole,
        });
    }
    Ok(corpus)
}

#[must_use]
pub fn hands_matching_a_part_whole(lines: &[Value], length: u64) -> bool {
    let complete = lines
        .last()
        .is_some_and(|ending| ending["ending"] == "complete");
    complete
        && lines.iter().any(|line| {
            line["sight"] == "matched"
                && line["depth"].as_u64().is_some_and(|depth| depth > 0)
                && line["length"] == length
                && line["reads"].as_array().is_some_and(|reads| {
                    reads
                        .iter()
                        .any(|run| run["offset"] == 0 && run["length"] == length)
                })
        })
}

fn spends_the_read_allowance_producing_again(slice_kind: &str, slice: &Path) -> bool {
    let decoded_past_the_held_room =
        format!("{BZIP2_SLICE}-{BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM:08}-");
    slice_kind == BZIP2_SLICE
        && slice
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(&decoded_past_the_held_room))
}

pub fn seen_by_signatures(image: &Path, input: &Path, held: &str) -> Outcome<Vec<Value>> {
    seen_by_signatures_within(image, input, held, DEFAULT_SCAN_TIME_MILLISECONDS)
}

pub fn seen_by_signatures_within(
    image: &Path,
    input: &Path,
    held: &str,
    scan_time_milliseconds: u64,
) -> Outcome<Vec<Value>> {
    let output = run(Command::new(&release_binaries()?.debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg(format!("--memory.produced-bytes={held}"))
        .arg(format!("--limits.scan-time={scan_time_milliseconds}ms"))
        .arg(input))?;
    Ok(trace_of(&String::from_utf8_lossy(&output))?)
}

pub fn a_member_decoded_again_past_a_scan_time(into: &Path) -> Outcome<PathBuf> {
    let mut seed = 0x2545_f491_u32;
    let mut decoded = Vec::with_capacity(DECODED_AGAIN_BYTES);
    while decoded.len() < DECODED_AGAIN_BYTES {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let byte = seed.to_be_bytes()[0];
        decoded.extend(std::iter::repeat_n(byte, RUN_OF_ONE_BYTE));
    }
    let path = into.join("decoded-again.bz2");
    write_file(&path, &bzip2_file(&decoded))?;
    Ok(path)
}

pub fn shortest_scan_time_seen_whole(image: &Path, input: &Path, held: &str) -> Outcome<u64> {
    let mut seen_whole_within = DEFAULT_SCAN_TIME_MILLISECONDS;
    let mut stopped_within = 0u64;
    if reaches_the_scan_time(&seen_by_signatures_within(
        image,
        input,
        held,
        seen_whole_within,
    )?) {
        return Err(format!(
            "{} is not seen whole at the default scan time",
            input.display()
        )
        .into());
    }
    while seen_whole_within.saturating_sub(stopped_within) > 1 {
        let between = stopped_within.saturating_add(seen_whole_within) / 2;
        if reaches_the_scan_time(&seen_by_signatures_within(image, input, held, between)?) {
            stopped_within = between;
        } else {
            seen_whole_within = between;
        }
    }
    Ok(seen_whole_within)
}

fn reaches_the_scan_time(lines: &[Value]) -> bool {
    scanned(lines).is_ok_and(|trace| names_the_scan_time(trace.report))
}

fn names_the_scan_time(report: &Value) -> bool {
    report["limits"]
        .as_array()
        .is_some_and(|limits| limits.iter().any(|limit| limit == SCAN_TIME_LIMIT))
}

fn trace_of(output: &str) -> Result<Vec<Value>, String> {
    let lines = output
        .lines()
        .map(|line| serde_json::from_str(line).map_err(|error| error.to_string()))
        .collect::<Result<Vec<Value>, String>>()?;
    let trace = scanned(&lines)?;
    if trace.report.get("verdict").is_none() || trace.ending.get("ending").is_none() {
        return Err(format!(
            "the scan printed no report and ending: {} {}",
            trace.report, trace.ending
        ));
    }
    Ok(lines)
}

#[must_use]
pub fn first_difference(unbounded: &[Value], none_held: &[Value]) -> Option<String> {
    first_line_differing(unbounded, none_held)
        .or_else(|| objects_differing(unbounded, none_held, unbounded.len()).err())
}

fn objects_differing(unbounded: &[Value], none_held: &[Value], up_to: usize) -> Result<(), String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    let kept: Vec<(usize, usize)> = (0..up_to.min(held.seen.len()).min(none.seen.len()))
        .map(|index| (index, index))
        .collect();
    objects_correspond(&sighted(held.seen)?, &sighted(none.seen)?, &kept)
}

fn first_line_differing(unbounded: &[Value], none_held: &[Value]) -> Option<String> {
    let longest = unbounded.len().max(none_held.len());
    (0..longest).find_map(|index| {
        let here = unbounded.get(index);
        let there = none_held.get(index);
        let alike = match (here, there) {
            (Some(here), Some(there)) => seen_alike(here, there),
            (None, None) => true,
            _ => false,
        };
        (!alike).then(|| {
            format!(
                "line {index}: held without bound {}, none held {}",
                here.map_or_else(|| "nothing".to_owned(), Value::to_string),
                there.map_or_else(|| "nothing".to_owned(), Value::to_string)
            )
        })
    })
}

struct Scanned<'v> {
    seen: &'v [Value],
    report: &'v Value,
    ending: &'v Value,
}

fn scanned(lines: &[Value]) -> Result<Scanned<'_>, String> {
    let [seen @ .., report, ending] = lines else {
        return Err("a scan printed no report and ending".to_owned());
    };
    Ok(Scanned {
        seen,
        report,
        ending,
    })
}

struct LeftOut {
    sighted: Vec<Sighted>,
    lost: Vec<usize>,
}

fn left_out_and_named(unbounded: &[Value], none_held: &[Value]) -> Result<LeftOut, String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    let ends_on_the_limit =
        held.ending["ending"] == "complete" && none.ending["ending"] == "limit-reached";
    if held.ending != none.ending && !ends_on_the_limit {
        return Err(format!(
            "the scans end otherwise: {} {}",
            held.ending, none.ending
        ));
    }
    let held_sighted = sighted(held.seen)?;
    let losses = losses_the_held_bytes_limit_explains(
        &held_sighted,
        &sighted(none.seen)?,
        |index, found| {
            matches!(
                (held.seen.get(index), none.seen.get(found)),
                (Some(here), Some(there)) if seen_alike(here, there)
            )
        },
    )?;
    let lost_lines: Vec<&Value> = losses
        .lost
        .iter()
        .filter_map(|index| held.seen.get(*index))
        .collect();
    report_differs_only_by(
        held.report,
        none.report,
        none.seen,
        &lost_lines,
        losses.objects_adding_the_limit,
        NoneHeldStopped::HeldBytesLimit,
    )?;
    Ok(LeftOut {
        sighted: held_sighted,
        lost: losses.lost,
    })
}

fn sighted(seen: &[Value]) -> Result<Vec<Sighted>, String> {
    seen.iter().map(as_sighted).collect()
}

fn as_sighted(line: &Value) -> Result<Sighted, String> {
    let object = line[OBJECT]
        .as_u64()
        .ok_or_else(|| format!("a sighting names no object: {line}"))?;
    let parent = match &line[PARENT] {
        Value::Null => None,
        parent => Some(
            parent
                .as_u64()
                .ok_or_else(|| format!("a sighting names a parent that is no object: {line}"))?,
        ),
    };
    let seen = match line["sight"].as_str().unwrap_or_default() {
        "matched" => Seen::Matched,
        "hashed" => Seen::Hashed,
        "section-hashed" => Seen::SectionHashed,
        "alert" => Seen::Alert,
        "entry" => Seen::Entry,
        "fact" if is_a_script_fact(line) => Seen::ScriptFact,
        "fact" => Seen::OtherFact,
        "limit" if line["limit"] == HELD_BYTES_LIMIT => Seen::HeldBytesLimit,
        "limit" => Seen::OtherLimit,
        _ => return Err(format!("a sighting of no known sight: {line}")),
    };
    Ok(Sighted {
        object,
        parent,
        within: match line["within"].as_str().unwrap_or_default() {
            "Ole2" => Holder::Ole2,
            _ => Holder::Other,
        },
        a_script: line["kind"] == "Script",
        seen,
    })
}

fn vba_project_text_alone(left_out: &LeftOut) -> Result<(), String> {
    match left_out
        .lost
        .iter()
        .filter_map(|index| left_out.sighted.get(*index))
        .find(|sighted| !(sighted.within == Holder::Ole2 && sighted.a_script))
    {
        Some(other) => Err(format!(
            "something other than VBA project text of an OLE2 is left out: {other:?}"
        )),
        None => Ok(()),
    }
}

fn stopped_on_the_read_allowance(unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    if !ended_on_the_read_allowance(none.ending) {
        return Err(format!(
            "the scan with none held ended otherwise: {}",
            none.ending
        ));
    }
    if held.ending["ending"] == "incomplete" {
        return Err(format!(
            "the scan held without bound did not finish: {}",
            held.ending
        ));
    }
    let stopped_at = none.seen.len();
    seen_alike_up_to_the_stop(unbounded, none_held, held.seen, none.seen)?;
    let lost: Vec<&Value> = held
        .seen
        .get(stopped_at..)
        .unwrap_or_default()
        .iter()
        .collect();
    report_differs_only_by(
        held.report,
        none.report,
        none.seen,
        &lost,
        0,
        NoneHeldStopped::ReadAllowance(none.ending),
    )
}

fn stopped_on_the_scan_time(unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    if none.ending["ending"] != "limit-reached" {
        return Err(format!(
            "the scan with none held ended otherwise: {}",
            none.ending
        ));
    }
    let Some((stop, before_the_stop)) = none
        .seen
        .split_last()
        .filter(|(stop, _)| stop["sight"] == "limit" && stop["limit"] == SCAN_TIME_LIMIT)
    else {
        return Err("the scan with none held does not end on the scan time".to_owned());
    };
    if held.ending["ending"] == "incomplete" || names_the_scan_time(held.report) {
        return Err(format!(
            "the scan held without bound did not finish within the scan time: {} {}",
            held.ending, held.report
        ));
    }
    if !seen_alike_before_the_scan_time_stop(held.seen, before_the_stop) {
        return Err("the scans part before the stop".to_owned());
    }
    objects_differing(unbounded, none_held, before_the_stop.len())?;
    let noted_before_the_stop = before_the_stop
        .iter()
        .map(noted)
        .collect::<Result<Vec<_>, String>>()?;
    let stopped_in = stop[OBJECT]
        .as_u64()
        .ok_or_else(|| format!("a limit sighting of no object: {stop}"))?;
    let noted_held = held
        .seen
        .iter()
        .map(noted)
        .collect::<Result<Vec<_>, String>>()?;
    reports(
        "the scan held without bound",
        &held,
        &the_report_sightings_leave(&noted_held, None),
    )?;
    reports(
        "the scan holding none",
        &none,
        &the_report_sightings_leave(
            &noted_before_the_stop,
            Some(ScanTimeStop {
                limit: SCAN_TIME_LIMIT,
                object: stopped_in,
            }),
        ),
    )
}

fn seen_alike_before_the_scan_time_stop(held_seen: &[Value], before_the_stop: &[Value]) -> bool {
    let Some((last, alike)) = before_the_stop.split_last() else {
        return true;
    };
    alike
        .iter()
        .zip(held_seen)
        .all(|(line, held_line)| seen_alike(held_line, line))
        && held_seen.get(alike.len()).is_some_and(|whole| {
            seen_alike(whole, last) || the_same_pass_cut_short_by_the_stop(whole, last)
        })
}

fn the_same_pass_cut_short_by_the_stop(whole: &Value, cut_short: &Value) -> bool {
    let without_reads = |line: &Value| {
        let mut line = without_identity(line);
        if let Some(fields) = line.as_object_mut() {
            fields.remove("reads");
        }
        line
    };
    let reads = |line: &Value| line["reads"].as_array().cloned();
    whole["sight"] == "matched"
        && without_reads(whole) == without_reads(cut_short)
        && matches!(
            (reads(whole), reads(cut_short)),
            (Some(whole_reads), Some(cut_reads))
                if reads_cut_short_by_the_stop(&whole_reads, &cut_reads, |read| {
                    read["offset"].as_u64().zip(read["length"].as_u64())
                })
        )
}

fn noted(line: &Value) -> Result<Noted, String> {
    match line["sight"].as_str() {
        Some("alert") => Ok(Noted::Alert {
            name: line["name"]
                .as_str()
                .ok_or_else(|| format!("an alert of no name: {line}"))?
                .to_owned(),
            kind: match line["class"].as_str() {
                Some("Weak") => AlertKind::Weak,
                Some("Strong") => AlertKind::Strong,
                Some("PotentiallyUnwanted") => AlertKind::PotentiallyUnwanted,
                _ => return Err(format!("an alert of no known class: {line}")),
            },
            trusted: line["trusted"].as_bool(),
        }),
        Some("limit") => Ok(Noted::Limit {
            limit: line["limit"]
                .as_str()
                .ok_or_else(|| format!("a limit of no name: {line}"))?
                .to_owned(),
            object: line[OBJECT]
                .as_u64()
                .ok_or_else(|| format!("a limit sighting of no object: {line}"))?,
        }),
        Some(_) => Ok(Noted::Other),
        None => Err(format!("a sighting of no sight: {line}")),
    }
}

fn reports(which: &str, scanned: &Scanned<'_>, derived: &DerivedReport) -> Result<(), String> {
    let ending = match scanned.ending["ending"].as_str() {
        Some("complete") => DerivedEnding::Complete,
        Some("limit-reached") => DerivedEnding::LimitReached,
        _ => return Err(format!("{which} ended otherwise: {}", scanned.ending)),
    };
    let verdict = match scanned.report["verdict"].as_str() {
        Some("StrongIndicator") => DerivedVerdict::StrongIndicator,
        Some("PotentiallyUnwanted") => DerivedVerdict::PotentiallyUnwanted,
        Some("NotWhollyScanned") => DerivedVerdict::NotWhollyScanned,
        Some("NothingFound") => DerivedVerdict::NothingFound,
        _ => {
            return Err(format!(
                "{which} reports the verdict {}",
                scanned.report["verdict"]
            ));
        }
    };
    let strings = |field: &str| -> Vec<String> {
        scanned.report[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let report = DerivedReport::of(verdict, strings("reported"), strings("limits"));
    if ending != derived.ending() || report != *derived {
        return Err(format!(
            "{which} reports {report:?} ending {ending:?}, where its sightings leave {derived:?} ending {:?}",
            derived.ending()
        ));
    }
    Ok(())
}

fn seen_alike_up_to_the_stop(
    unbounded: &[Value],
    none_held: &[Value],
    held_seen: &[Value],
    before_the_stop: &[Value],
) -> Result<(), String> {
    let (alike, stopped_pass) = match before_the_stop.split_last() {
        Some((last, before)) if last["sight"] == "matched" => (before, Some(last)),
        _ => (before_the_stop, None),
    };
    let alike_up_to_the_stop = held_seen.get(..alike.len()).is_some_and(|held_alike| {
        held_alike
            .iter()
            .zip(alike)
            .all(|(held_line, line)| seen_alike(held_line, line))
    }) && stopped_pass.is_none_or(|cut_short| {
        held_seen
            .get(alike.len())
            .is_some_and(|whole| is_the_same_pass_cut_short(whole, cut_short))
    });
    if !alike_up_to_the_stop {
        return Err("the scans part before the stop".to_owned());
    }
    objects_differing(
        unbounded,
        none_held,
        alike
            .len()
            .saturating_add(usize::from(stopped_pass.is_some())),
    )?;
    let reached_a_produced_part = before_the_stop.iter().any(|line| {
        line["sight"] == "matched" && line["depth"].as_u64().is_some_and(|depth| depth > 0)
    });
    if !reached_a_produced_part {
        return Err(
            "the scan holding none stopped before any part produced from the file reached matching"
                .to_owned(),
        );
    }
    Ok(())
}

fn is_the_same_pass_cut_short(whole: &Value, cut_short: &Value) -> bool {
    let without_reads = |line: &Value| {
        let mut line = line.clone();
        if let Some(fields) = line.as_object_mut() {
            fields.remove("reads");
        }
        without_identity(&line)
    };
    let empty = Vec::new();
    let reads = |line: &Value| line["reads"].as_array().unwrap_or(&empty).clone();
    let (whole_reads, cut_reads) = (reads(whole), reads(cut_short));
    let reads_cut_short = match cut_reads.split_last() {
        None => true,
        Some((last, before)) => {
            whole_reads.get(..before.len()) == Some(before)
                && whole_reads.get(before.len()).is_some_and(|run| {
                    let the_same_run = run == last;
                    let strictly_shorter = run["offset"] == last["offset"]
                        && matches!(
                            (last["length"].as_u64(), run["length"].as_u64()),
                            (Some(cut), Some(whole)) if cut < whole
                        );
                    the_same_run || strictly_shorter
                })
        }
    };
    without_reads(whole) == without_reads(cut_short) && reads_cut_short
}

fn ended_on_the_read_allowance(ending: &Value) -> bool {
    ending["ending"] == "incomplete"
        && ending["failure"]
            .as_str()
            .and_then(|failure| failure.strip_prefix(ALLOWANCE_SPENT_START))
            .and_then(|rest| rest.strip_suffix(ALLOWANCE_SPENT_END))
            .is_some_and(|allowance| allowance.parse::<u64>().is_ok())
}

#[derive(Clone, Copy)]
enum NoneHeldStopped<'v> {
    HeldBytesLimit,
    ReadAllowance(&'v Value),
}

fn report_differs_only_by(
    held: &Value,
    none_held: &Value,
    none_held_seen: &[Value],
    lost: &[&Value],
    objects_adding_the_limit: usize,
    stopped: NoneHeldStopped<'_>,
) -> Result<(), String> {
    let names = report_names;
    let lost_as = |sight: &str, field: &str| -> Vec<String> {
        lost.iter()
            .filter(|line| line["sight"] == sight)
            .map(|line| line[field].to_string())
            .collect()
    };
    let held_bytes = Value::from(HELD_BYTES_LIMIT).to_string();
    let mut named_only_with_none_held = objects_adding_the_limit;
    for (field, sight, lost_field) in [("reported", "alert", "name"), ("limits", "limit", "limit")]
    {
        let mut extra = names(held, field);
        for name in names(none_held, field) {
            if let Some(at) = extra.iter().position(|held_name| *held_name == name) {
                extra.remove(at);
            } else if field == "limits" && name == held_bytes && named_only_with_none_held > 0 {
                named_only_with_none_held = named_only_with_none_held.saturating_sub(1);
            } else {
                return Err(format!("{field} {name} only with none held"));
            }
        }
        let mut lost_not_yet_used = lost_as(sight, lost_field);
        for name in extra {
            let Some(at) = lost_not_yet_used.iter().position(|lost| *lost == name) else {
                return Err(format!("{field} {name} is lost without a lost sighting"));
            };
            lost_not_yet_used.remove(at);
        }
    }
    if named_only_with_none_held > 0 {
        return Err(format!(
            "{named_only_with_none_held} objects name the held-bytes limit only with none held, and its report leaves the limit out"
        ));
    }
    the_verdict_the_lost_names_leave(held, none_held, none_held_seen, lost, stopped)
}

fn report_names(report: &Value, field: &str) -> Vec<String> {
    report[field]
        .as_array()
        .into_iter()
        .flatten()
        .map(Value::to_string)
        .collect()
}

fn the_verdict_the_lost_names_leave(
    held: &Value,
    none_held: &Value,
    none_held_seen: &[Value],
    lost: &[&Value],
    stopped: NoneHeldStopped<'_>,
) -> Result<(), String> {
    let names = report_names;
    let held_bytes = Value::from(HELD_BYTES_LIMIT).to_string();
    let (held_names, none_held_names) = (names(held, "reported"), names(none_held, "reported"));
    let some_name_lost = none_held_names.len() < held_names.len();
    let every_name_lost = none_held_names.is_empty() && !held_names.is_empty();
    let none_held_named_the_held_bytes_limit = {
        let held_bytes_named_by = |report: &Value| {
            names(report, "limits")
                .iter()
                .filter(|limit| **limit == held_bytes)
                .count()
        };
        held_bytes_named_by(none_held) > 0
    };
    let what_none_held_left_unscanned_is_explained = match stopped {
        NoneHeldStopped::HeldBytesLimit => none_held_named_the_held_bytes_limit,
        NoneHeldStopped::ReadAllowance(ending) => ended_on_the_read_allowance(ending),
    };
    if none_held["verdict"] == "NothingFound" {
        return Err(format!(
            "the scan with none held left content out and reports nothing found: {none_held}"
        ));
    }
    let none_held_found_nothing =
        none_held["verdict"] == "NotWhollyScanned" && what_none_held_left_unscanned_is_explained;
    let unchanged_with_the_names_that_remain = held["verdict"] == none_held["verdict"]
        && match none_held["verdict"].as_str() {
            Some("StrongIndicator") => none_held_seen
                .iter()
                .any(|line| counts_toward_the_verdict(line, "Strong")),
            Some("PotentiallyUnwanted") => none_held_seen
                .iter()
                .any(|line| counts_toward_the_verdict(line, "PotentiallyUnwanted")),
            _ => true,
        };
    let the_verdict_left = unchanged_with_the_names_that_remain
        || (held["verdict"] == "NothingFound" && none_held_found_nothing)
        || (every_name_lost
            && none_held_found_nothing
            && (held["verdict"] == "StrongIndicator" || held["verdict"] == "PotentiallyUnwanted"))
        || (some_name_lost
            && !none_held_names.is_empty()
            && lost
                .iter()
                .any(|line| counts_toward_the_verdict(line, "Strong"))
            && !none_held_seen
                .iter()
                .any(|line| counts_toward_the_verdict(line, "Strong"))
            && none_held_seen
                .iter()
                .any(|line| counts_toward_the_verdict(line, "PotentiallyUnwanted"))
            && held["verdict"] == "StrongIndicator"
            && none_held["verdict"] == "PotentiallyUnwanted");
    if !the_verdict_left {
        return Err(format!(
            "the verdict differs from what the lost names leave: {held} {none_held}"
        ));
    }
    Ok(())
}

fn counts_toward_the_verdict(line: &Value, class: &str) -> bool {
    line["sight"] == "alert" && line["class"] == class && line["trusted"] == false
}

fn seen_alike(line: &Value, other: &Value) -> bool {
    without_identity(line) == without_identity(other)
}

fn without_identity(line: &Value) -> Value {
    let mut line = line.clone();
    if let Some(fields) = line.as_object_mut() {
        fields.remove(OBJECT);
        fields.remove(PARENT);
    }
    line
}

fn is_a_script_fact(line: &Value) -> bool {
    line["within"] == "Pdf"
        && line["sight"] == "fact"
        && line["fact"]
            .as_str()
            .is_some_and(|fact| fact.starts_with("Script("))
}

fn vba_document() -> Vec<u8> {
    let module = Module {
        name: "Module1".to_owned(),
        source: MODULE_SOURCE.to_vec(),
    };
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream("dir", &compressed(&dir_stream("VBAProject", &[module]))),
            Node::stream("Module1", &compressed(MODULE_SOURCE)),
        ],
    )])
}

fn pdf_with_object_streams_past_the_default_room() -> Outcome<Vec<u8>> {
    let mut document = b"%PDF-1.5\n".to_vec();
    for stream in 1..=OBJECT_STREAMS_PAST_THE_DEFAULT_ROOM {
        let header = format!("{} 0 ", stream.saturating_add(OBJECT_NUMBERS_IN_STREAMS));
        let object: &[u8] = if stream == OBJECT_STREAMS_PAST_THE_DEFAULT_ROOM {
            b"<</S/JavaScript/JS(app.alert\\(1\\))>>"
        } else {
            b"<</Type/Filler>>"
        };
        let mut decoded = header.clone().into_bytes();
        decoded.extend_from_slice(object);
        decoded.resize(OBJECT_STREAM_BYTES, b' ');
        let dictionary = format!("/Type/ObjStm/N 1/First {}", header.len());
        document.extend_from_slice(&flate_stream_object(stream, &dictionary, &decoded)?);
    }
    document.extend_from_slice(TRAILER);
    Ok(document)
}

fn large_stream_text() -> Vec<u8> {
    LARGE_STREAM_LINE.repeat(
        MEBIBYTE
            .checked_div(LARGE_STREAM_LINE.len())
            .unwrap_or_default(),
    )
}

fn pdf_with_one_flate_stream(dictionary: &str, decoded: &[u8]) -> Outcome<Vec<u8>> {
    let mut document = b"%PDF-1.5\n".to_vec();
    document.extend_from_slice(&flate_stream_object(1, dictionary, decoded)?);
    document.extend_from_slice(TRAILER);
    Ok(document)
}

fn flate_stream_object(number: usize, dictionary: &str, decoded: &[u8]) -> Outcome<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(decoded)?;
    let stream = encoder.finish()?;
    let mut object = format!(
        "{number} 0 obj\n<<{dictionary}/Filter/FlateDecode/Length {}>>\nstream\n",
        stream.len()
    )
    .into_bytes();
    object.extend_from_slice(&stream);
    object.extend_from_slice(b"\nendstream\nendobj\n");
    Ok(object)
}

fn pdf_with_a_script() -> Vec<u8> {
    b"%PDF-1.4\n\
1 0 obj\n<</Type/Catalog/OpenAction 2 0 R>>\nendobj\n\
2 0 obj\n<</S/JavaScript/JS(app.alert\\('a script of the document'\\))>>\nendobj\n\
trailer\n<</Root 1 0 R>>\n%%EOF\n"
        .to_vec()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{Value, json};

    use super::{
        KnownDifference, NoneHeldStopped, first_difference, hands_matching_a_part_whole,
        report_differs_only_by, spends_the_read_allowance_producing_again, trace_of,
    };

    #[derive(Clone)]
    struct Object {
        id: u64,
        parent: Option<u64>,
        depth: u64,
        ancestors: Vec<&'static str>,
        kind: &'static str,
    }

    fn top_level(id: u64, kind: &'static str) -> Object {
        Object {
            id,
            parent: None,
            depth: 0,
            ancestors: Vec::new(),
            kind,
        }
    }

    fn part_of(container: &Object, id: u64, kind: &'static str) -> Object {
        Object {
            id,
            parent: Some(container.id),
            depth: container.depth.saturating_add(1),
            ancestors: [&[container.kind], container.ancestors.as_slice()].concat(),
            kind,
        }
    }

    fn numbered(object: &Object, id: u64) -> Object {
        Object {
            id,
            ..object.clone()
        }
    }

    fn sighted(object: &Object, depth: u64, kind: &str, sight: &Value) -> Value {
        let Object {
            id,
            parent,
            ancestors,
            kind: within,
            ..
        } = object;
        let mut line = json!({ "object": id, "parent": parent, "depth": depth, "ancestors": ancestors, "within": within, "kind": kind });
        if let (Some(line), Some(sight)) = (line.as_object_mut(), sight.as_object()) {
            line.extend(sight.clone());
        }
        line
    }

    fn read_of(kind: &str, length: u64) -> Value {
        json!({ "sight": "matched", "matched_as": kind, "length": length, "reads": [{ "offset": 0, "length": length, "sha256": length.to_string() }] })
    }

    fn matched(object: &Object, length: u64) -> Value {
        sighted(
            object,
            object.depth,
            object.kind,
            &read_of(object.kind, length),
        )
    }

    fn view(object: &Object, kind: &str, length: u64) -> Value {
        sighted(
            object,
            object.depth.saturating_add(1),
            kind,
            &read_of(kind, length),
        )
    }

    fn hashed(matched: &Value) -> Value {
        let mut line = matched.clone();
        if let Some(fields) = line.as_object_mut() {
            for field in ["matched_as", "length", "reads"] {
                fields.remove(field);
            }
            fields.insert("sight".to_owned(), json!("hashed"));
            fields.insert("md5".to_owned(), matched["length"].clone());
        }
        line
    }

    fn alert(object: &Object, name: &str, class: &str) -> Value {
        alert_sighted(object, name, class, false)
    }

    fn trusted_alert(object: &Object, name: &str, class: &str) -> Value {
        alert_sighted(object, name, class, true)
    }

    fn alert_sighted(object: &Object, name: &str, class: &str, trusted: bool) -> Value {
        sighted(
            object,
            object.depth,
            object.kind,
            &json!({ "sight": "alert", "name": name, "class": class, "trusted": trusted }),
        )
    }

    fn section_hashed(object: &Object, start: u64, md5: &str) -> Value {
        sighted(
            object,
            object.depth,
            object.kind,
            &json!({ "sight": "section-hashed", "start": start, "length": 512, "md5": md5, "sha1": null, "sha256": null }),
        )
    }

    fn vba_project_text(document: &Object) -> Value {
        view(document, "Script", 7)
    }

    fn fact(object: &Object, fact: &str) -> Value {
        sighted(
            object,
            object.depth,
            object.kind,
            &json!({ "sight": "fact", "fact": fact }),
        )
    }

    fn script_fact(pdf: &Object) -> Value {
        fact(pdf, "Script(JavaScript)")
    }

    fn held_bytes_named(object: &Object) -> Value {
        sighted(
            object,
            object.depth,
            object.kind,
            &json!({ "sight": "limit", "limit": "MostProducedBytesHeld" }),
        )
    }

    fn ended(mut seen: Vec<Value>, limits: &[&str], ending: Value) -> Vec<Value> {
        seen.push(json!({ "verdict": "NothingFound", "reported": [], "limits": limits }));
        seen.push(ending);
        seen
    }

    fn complete(seen: Vec<Value>) -> Vec<Value> {
        ended(seen, &[], json!({ "ending": "complete" }))
    }

    fn not_wholly_scanned(mut scanned: Vec<Value>) -> Vec<Value> {
        if let Some(report) = scanned.iter_mut().rev().nth(1) {
            report["verdict"] = json!("NotWhollyScanned");
        }
        scanned
    }

    fn held_bytes_reached(seen: Vec<Value>) -> Vec<Value> {
        not_wholly_scanned(ended(
            seen,
            &["MostProducedBytesHeld"],
            json!({ "ending": "limit-reached" }),
        ))
    }

    fn held_bytes_reached_reporting(seen: Vec<Value>, limits: usize) -> Vec<Value> {
        not_wholly_scanned(ended(
            seen,
            &vec!["MostProducedBytesHeld"; limits],
            json!({ "ending": "limit-reached" }),
        ))
    }

    fn complete_reporting(seen: Vec<Value>, limits: usize) -> Vec<Value> {
        ended(
            seen,
            &vec!["MostProducedBytesHeld"; limits],
            json!({ "ending": "complete" }),
        )
    }

    fn read_allowance_spent(seen: Vec<Value>) -> Vec<Value> {
        not_wholly_scanned(ended(
            seen,
            &[],
            json!({ "ending": "incomplete", "failure": "scanning read more than the 3355443200 bytes this scan is allowed to read" }),
        ))
    }

    fn with_report(mut scanned: Vec<Value>, verdict: &str, reported: &[&str]) -> Vec<Value> {
        if let Some(report) = scanned.iter_mut().rev().nth(1) {
            report["verdict"] = json!(verdict);
            report["reported"] = json!(reported);
        }
        scanned
    }

    struct ObjectStreamPdf {
        pdf: Object,
        page: Object,
        object: Object,
    }

    fn object_stream_pdf() -> ObjectStreamPdf {
        let pdf = top_level(0, "Pdf");
        ObjectStreamPdf {
            page: part_of(&pdf, 1, "Text"),
            object: part_of(&pdf, 2, "Text"),
            pdf,
        }
    }

    fn the_object_stream_pdf_held(pdf: &ObjectStreamPdf) -> Vec<Value> {
        complete(vec![
            matched(&pdf.pdf, 7),
            matched(&pdf.page, 999),
            hashed(&matched(&pdf.page, 999)),
            view(&pdf.page, "Text", 999),
            hashed(&view(&pdf.page, "Text", 999)),
            matched(&pdf.object, 17),
            hashed(&matched(&pdf.object, 17)),
            view(&pdf.object, "Text", 17),
            hashed(&view(&pdf.object, "Text", 17)),
            script_fact(&pdf.pdf),
        ])
    }

    fn the_object_stream_pdf_losing(also_lost: &[usize]) -> (Vec<Value>, Vec<Value>) {
        let pdf = object_stream_pdf();
        let held = the_object_stream_pdf_held(&pdf);
        let still_seen = [
            matched(&pdf.page, 999),
            hashed(&matched(&pdf.page, 999)),
            view(&pdf.page, "Text", 999),
            hashed(&view(&pdf.page, "Text", 999)),
        ]
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !also_lost.contains(index))
        .map(|(_, line)| line);
        let none_held = held_bytes_reached(
            [matched(&pdf.pdf, 7), held_bytes_named(&pdf.pdf)]
                .into_iter()
                .chain(still_seen)
                .collect(),
        );
        (held, none_held)
    }

    fn shows(known: KnownDifference, held: &[Value], none_held: &[Value]) -> Result<(), String> {
        known.shows_in(held, none_held)
    }

    const VBA: KnownDifference = KnownDifference::VbaProjectTextLeftOut;
    const READ_ALLOWANCE: KnownDifference = KnownDifference::ReadAllowanceSpentProducingAgain;
    const SCAN_TIME: KnownDifference = KnownDifference::ScanTimeSpentProducingAgain;

    fn scan_time_named(object: &Object) -> Value {
        sighted(
            object,
            object.depth,
            object.kind,
            &json!({ "sight": "limit", "limit": "ScanTime" }),
        )
    }

    fn scan_time_reached(stopped_at: &Object, mut seen: Vec<Value>) -> Vec<Value> {
        seen.push(scan_time_named(stopped_at));
        with_report(
            ended(seen, &["ScanTime"], json!({ "ending": "limit-reached" })),
            "NotWhollyScanned",
            &[],
        )
    }

    #[test]
    fn a_stop_on_the_scan_time_that_sees_the_same_up_to_it_is_the_known_scan_time_difference() {
        let archive = top_level(0, "Bzip2");
        let member = part_of(&archive, 1, "BinaryData");
        let held = complete(vec![matched(&member, 9), matched(&archive, 7)]);
        let none_held = scan_time_reached(&archive, vec![matched(&member, 9)]);

        assert_eq!(shows(SCAN_TIME, &held, &none_held), Ok(()));
    }

    fn a_member_then_a_stop(report: Value) -> (Vec<Value>, Vec<Value>) {
        let archive = top_level(0, "Bzip2");
        let member = part_of(&archive, 1, "BinaryData");
        let later = part_of(&archive, 2, "BinaryData");
        let held = with_report(
            complete(vec![
                matched(&member, 9),
                sighted(
                    &later,
                    1,
                    "BinaryData",
                    &json!({ "sight": "alert", "name": "Test.Later", "class": "Strong", "trusted": false }),
                ),
            ]),
            "StrongIndicator",
            &["Test.Later"],
        );
        let mut none_held = vec![matched(&member, 9), scan_time_named(&archive), report];
        none_held.push(json!({ "ending": "limit-reached" }));
        (held, none_held)
    }

    #[test]
    fn a_scan_time_stop_reporting_what_its_sightings_up_to_the_stop_leave_is_the_known_difference()
    {
        let (held, none_held) = a_member_then_a_stop(
            json!({ "verdict": "NotWhollyScanned", "reported": [], "limits": ["ScanTime"] }),
        );

        assert_eq!(shows(SCAN_TIME, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_name_the_held_scan_drops_from_its_own_report_is_not_the_known_scan_time_difference() {
        let (held, none_held) = a_member_then_a_stop(
            json!({ "verdict": "NotWhollyScanned", "reported": [], "limits": ["ScanTime"] }),
        );
        let held = with_report(held, "StrongIndicator", &[]);

        assert!(shows(SCAN_TIME, &held, &none_held).is_err());
    }

    #[test]
    fn a_scan_time_stop_reporting_nothing_found_is_not_the_known_scan_time_difference() {
        let (held, none_held) = a_member_then_a_stop(
            json!({ "verdict": "NothingFound", "reported": [], "limits": ["ScanTime"] }),
        );

        assert!(shows(SCAN_TIME, &held, &none_held).is_err());
    }

    #[test]
    fn a_scan_time_stop_leaving_the_scan_time_out_of_its_report_is_not_the_known_difference() {
        let (held, none_held) = a_member_then_a_stop(
            json!({ "verdict": "NotWhollyScanned", "reported": [], "limits": [] }),
        );

        assert!(shows(SCAN_TIME, &held, &none_held).is_err());
    }

    #[test]
    fn a_scan_time_stop_reporting_a_name_found_only_after_the_stop_is_not_the_known_difference() {
        let (held, none_held) = a_member_then_a_stop(
            json!({ "verdict": "StrongIndicator", "reported": ["Test.Later"], "limits": ["ScanTime"] }),
        );

        assert!(shows(SCAN_TIME, &held, &none_held).is_err());
    }

    fn matched_in_runs(object: &Object, runs: &[(u64, u64, &str)]) -> Value {
        let reads: Vec<Value> = runs
            .iter()
            .map(|(offset, length, digest)| json!({ "offset": offset, "length": length, "sha256": digest }))
            .collect();
        sighted(
            object,
            object.depth,
            object.kind,
            &json!({ "sight": "matched", "matched_as": object.kind, "length": 9, "reads": reads }),
        )
    }

    fn a_pass_cut_short_to(cut_reads: &[(u64, u64, &str)]) -> (Vec<Value>, Vec<Value>) {
        let archive = top_level(0, "Bzip2");
        let member = part_of(&archive, 1, "BinaryData");
        let held = complete(vec![
            matched_in_runs(&member, &[(0, 4, "a"), (4, 5, "b")]),
            matched(&archive, 7),
        ]);
        let none_held = scan_time_reached(&archive, vec![matched_in_runs(&member, cut_reads)]);
        (held, none_held)
    }

    #[test]
    fn a_pass_cut_short_by_the_scan_time_stop_after_reads_the_held_scan_makes_is_the_known_difference()
     {
        let (held, none_held) = a_pass_cut_short_to(&[(0, 4, "a")]);

        assert_eq!(shows(SCAN_TIME, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_pass_whose_last_read_the_scan_time_stop_cut_shorter_is_the_known_difference() {
        let (held, none_held) = a_pass_cut_short_to(&[(0, 4, "a"), (4, 3, "d")]);

        assert_eq!(shows(SCAN_TIME, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_pass_cut_short_by_the_scan_time_stop_with_a_read_the_held_scan_does_not_make_is_not_the_known_difference()
     {
        let (held, none_held) = a_pass_cut_short_to(&[(0, 4, "c")]);

        assert!(shows(SCAN_TIME, &held, &none_held).is_err());
    }

    #[test]
    fn a_scan_time_reached_by_both_scans_is_not_the_known_scan_time_difference() {
        let archive = top_level(0, "Bzip2");
        let member = part_of(&archive, 1, "BinaryData");
        let held = scan_time_reached(&archive, vec![matched(&member, 9)]);
        let none_held = scan_time_reached(&archive, vec![matched(&member, 9)]);

        assert!(shows(SCAN_TIME, &held, &none_held).is_err());
    }

    #[test]
    fn a_scan_time_sighting_in_a_scan_that_completed_is_not_the_known_scan_time_difference() {
        let archive = top_level(0, "Bzip2");
        let member = part_of(&archive, 1, "BinaryData");
        let held = complete(vec![matched(&member, 9), matched(&archive, 7)]);
        let none_held = complete(vec![matched(&member, 9), scan_time_named(&archive)]);

        assert!(shows(SCAN_TIME, &held, &none_held).is_err());
    }

    #[test]
    fn vba_project_text_left_out_where_the_ole2_names_the_held_bytes_limit_is_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let stream = part_of(&document, 2, "BinaryData");
        let held = complete(vec![
            vba_project_text(&document),
            matched(&stream, 7),
            matched(&document, 7),
        ]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(&document),
            matched(&numbered(&stream, 1), 7),
            matched(&document, 7),
        ]);

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn vba_project_text_left_out_under_the_held_bytes_limit_with_a_clean_verdict_is_not_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let stream = part_of(&document, 2, "BinaryData");
        let held = complete(vec![
            vba_project_text(&document),
            matched(&stream, 7),
            matched(&document, 7),
        ]);
        let none_held = with_report(
            held_bytes_reached(vec![
                held_bytes_named(&document),
                matched(&numbered(&stream, 1), 7),
                matched(&document, 7),
            ]),
            "NothingFound",
            &[],
        );

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn vba_project_text_left_out_where_nothing_names_the_held_bytes_limit_is_not_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let held = complete(vec![matched(&document, 7), vba_project_text(&document)]);
        let none_held = complete(vec![matched(&document, 7)]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    fn nothing_found_against_not_wholly_scanned_stopped(
        stopped: NoneHeldStopped<'_>,
    ) -> Result<(), String> {
        let held = json!({ "verdict": "NothingFound", "reported": [], "limits": [] });
        let none_held = json!({ "verdict": "NotWhollyScanned", "reported": [], "limits": [] });
        report_differs_only_by(&held, &none_held, &[], &[], 0, stopped)
    }

    #[test]
    fn not_wholly_scanned_where_both_scans_name_the_held_bytes_limit_is_left_by_an_alert_lost_to_it()
     {
        let held = json!({ "verdict": "StrongIndicator", "reported": ["Test.Vba"], "limits": ["MostProducedBytesHeld"] });
        let none_held = json!({ "verdict": "NotWhollyScanned", "reported": [], "limits": ["MostProducedBytesHeld"] });
        let lost_alert =
            json!({ "sight": "alert", "name": "Test.Vba", "class": "Strong", "trusted": false });

        assert_eq!(
            report_differs_only_by(
                &held,
                &none_held,
                &[],
                &[&lost_alert],
                0,
                NoneHeldStopped::HeldBytesLimit
            ),
            Ok(())
        );
    }

    #[test]
    fn not_wholly_scanned_on_the_read_allowance_is_left_by_nothing_found() {
        let on_the_allowance = json!({ "ending": "incomplete", "failure": "scanning read more than the 3355443200 bytes this scan is allowed to read" });

        assert_eq!(
            nothing_found_against_not_wholly_scanned_stopped(NoneHeldStopped::ReadAllowance(
                &on_the_allowance
            )),
            Ok(())
        );
    }

    #[test]
    fn not_wholly_scanned_ending_otherwise_than_on_the_read_allowance_is_not_left_by_nothing_found()
    {
        let otherwise = json!({ "ending": "incomplete", "failure": "a read failed" });

        let refused = nothing_found_against_not_wholly_scanned_stopped(
            NoneHeldStopped::ReadAllowance(&otherwise),
        );

        assert!(
            refused
                .as_ref()
                .is_err_and(|reason| reason.contains("the verdict differs")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_stop_on_the_read_allowance_that_sees_the_same_up_to_it_is_the_known_read_allowance_difference()
     {
        let archive = top_level(0, "Bzip2");
        let held = complete(vec![
            matched(&archive, 7),
            matched(&part_of(&archive, 1, "Text"), 7),
            matched(&part_of(&archive, 2, "Text"), 8),
        ]);
        let none_held = read_allowance_spent(vec![
            matched(&archive, 7),
            matched(&part_of(&archive, 1, "Text"), 7),
        ]);

        assert_eq!(shows(READ_ALLOWANCE, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_stop_on_the_read_allowance_after_the_scans_part_is_not_the_known_read_allowance_difference()
     {
        let archive = top_level(0, "Bzip2");
        let member = part_of(&archive, 1, "Text");
        let held = complete(vec![matched(&archive, 7), matched(&member, 7)]);
        let none_held = read_allowance_spent(vec![matched(&archive, 7), matched(&member, 8)]);

        assert!(shows(READ_ALLOWANCE, &held, &none_held).is_err());
    }

    #[test]
    fn a_stop_on_any_other_failure_is_not_the_known_read_allowance_difference() {
        let archive = top_level(0, "Bzip2");
        let held = complete(vec![
            matched(&archive, 7),
            matched(&part_of(&archive, 1, "Text"), 70_000),
        ]);
        let none_held = ended(
            vec![matched(&archive, 7)],
            &[],
            json!({ "ending": "incomplete", "failure": "a read of 131072 bytes at 0 reaches beyond the 70000 bytes of the object" }),
        );

        assert!(shows(READ_ALLOWANCE, &held, &none_held).is_err());
    }

    #[test]
    fn a_changed_sighting_is_never_the_known_vba_difference() {
        let document = top_level(0, "Ole2");
        let held = complete(vec![vba_project_text(&document), matched(&document, 7)]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(&document),
            view(&document, "Script", 8),
            matched(&document, 7),
        ]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_loss_is_charged_to_the_object_it_belongs_to_when_sightings_repeat() {
        let zip = top_level(0, "Zip");
        let naming = part_of(&zip, 1, "Ole2");
        let silent = part_of(&zip, 3, "Ole2");
        let held = complete(vec![
            vba_project_text(&naming),
            matched(&naming, 7),
            vba_project_text(&silent),
            matched(&silent, 8),
        ]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(&naming),
            vba_project_text(&numbered(&silent, 2)),
            matched(&naming, 7),
            matched(&numbered(&silent, 2), 8),
        ]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn an_archive_left_out_inside_an_ole2_is_not_the_known_vba_difference() {
        let document = top_level(0, "Ole2");
        let archive = part_of(&document, 1, "Zip");
        let stream = part_of(&document, 3, "BinaryData");
        let held = complete(vec![
            matched(&archive, 7),
            matched(&part_of(&archive, 2, "Text"), 7),
            vba_project_text(&document),
            matched(&stream, 7),
            matched(&document, 7),
        ]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(&document),
            matched(&numbered(&stream, 1), 7),
            matched(&document, 7),
        ]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn one_lost_alert_explains_one_lost_report_not_two() {
        let document = top_level(0, "Ole2");
        let held = with_report(
            complete(vec![
                vba_project_text(&document),
                sighted(
                    &document,
                    1,
                    "Script",
                    &json!({ "sight": "alert", "name": "Test.Macro", "class": "Strong", "trusted": false }),
                ),
                matched(&document, 7),
            ]),
            "StrongIndicator",
            &["Test.Macro", "Test.Macro"],
        );
        let none_held =
            held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_stop_on_the_read_allowance_in_a_pass_that_read_a_prefix_is_the_known_read_allowance_difference()
     {
        let archive = top_level(0, "Bzip2");
        let member = matched(&part_of(&archive, 1, "Text"), 7);
        let mut cut_short = member.clone();
        cut_short["reads"] = json!([]);
        let held = complete(vec![matched(&archive, 7), member]);
        let none_held = read_allowance_spent(vec![matched(&archive, 7), cut_short]);

        assert_eq!(shows(READ_ALLOWANCE, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_stopped_pass_whose_reads_are_not_a_prefix_is_not_the_known_read_allowance_difference() {
        let whole = a_pass_read_in(&[(0, 7, "the bytes held")]);
        let cut_short = a_pass_read_in(&[(0, 3, "other"), (3, 1, "other")]);

        assert!(stopped_in(&whole, &cut_short).is_err());
    }

    fn a_pass_read_in(runs: &[(u64, u64, &str)]) -> Value {
        let mut pass = matched(&part_of(&top_level(0, "Bzip2"), 1, "Text"), 7);
        pass["reads"] = runs
            .iter()
            .map(|(offset, length, sha256)| json!({ "offset": offset, "length": length, "sha256": sha256 }))
            .collect();
        pass
    }

    fn stopped_in(whole: &Value, cut_short: &Value) -> Result<(), String> {
        let archive = matched(&top_level(0, "Bzip2"), 7);
        let held = complete(vec![archive.clone(), whole.clone()]);
        let none_held = read_allowance_spent(vec![archive, cut_short.clone()]);
        shows(READ_ALLOWANCE, &held, &none_held)
    }

    #[test]
    fn a_stopped_pass_whose_whole_run_reads_other_bytes_is_not_the_known_read_allowance_difference()
    {
        let whole = a_pass_read_in(&[(0, 7, "the bytes held")]);
        let cut_short = a_pass_read_in(&[(0, 7, "other bytes")]);

        assert!(stopped_in(&whole, &cut_short).is_err());
    }

    #[test]
    fn a_stopped_pass_whose_last_run_is_cut_short_is_the_known_read_allowance_difference() {
        let whole = a_pass_read_in(&[(0, 3, "first"), (3, 4, "second")]);
        let cut_short = a_pass_read_in(&[(0, 3, "first"), (3, 2, "second, cut short")]);

        assert_eq!(stopped_in(&whole, &cut_short), Ok(()));
    }

    #[test]
    fn a_stopped_pass_whose_last_run_has_no_length_is_not_the_known_read_allowance_difference() {
        let whole = a_pass_read_in(&[(0, 7, "the bytes held")]);
        let mut cut_short = a_pass_read_in(&[(0, 7, "the bytes held")]);
        cut_short["reads"][0]["length"] = Value::Null;

        assert!(stopped_in(&whole, &cut_short).is_err());
    }

    #[test]
    fn a_held_bytes_limit_named_by_an_object_whose_loss_it_explains_nothing_is_not_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let stream = part_of(&document, 2, "BinaryData");
        let archive = part_of(&document, 3, "Zip");
        let held = complete(vec![
            vba_project_text(&document),
            matched(&stream, 7),
            matched(&archive, 7),
            matched(&document, 7),
        ]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(&document),
            matched(&numbered(&stream, 1), 7),
            matched(&numbered(&archive, 2), 7),
            held_bytes_named(&numbered(&archive, 2)),
            matched(&document, 7),
        ]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_pdf_s_held_bytes_limit_does_not_borrow_the_vba_loss_of_an_ole2_inside_it() {
        let pdf = top_level(0, "Pdf");
        let document = part_of(&pdf, 1, "Ole2");
        let held = complete(vec![
            matched(&pdf, 7),
            vba_project_text(&document),
            matched(&document, 7),
        ]);
        let named_by_the_ole2_alone = held_bytes_reached(vec![
            matched(&pdf, 7),
            held_bytes_named(&document),
            matched(&document, 7),
        ]);
        let named_by_the_pdf_too = held_bytes_reached(vec![
            matched(&pdf, 7),
            held_bytes_named(&pdf),
            held_bytes_named(&document),
            matched(&document, 7),
        ]);
        let named_by_the_pdf_alone = held_bytes_reached(vec![
            matched(&pdf, 7),
            held_bytes_named(&pdf),
            matched(&document, 7),
        ]);

        assert_eq!(shows(VBA, &held, &named_by_the_ole2_alone), Ok(()));
        assert!(shows(VBA, &held, &named_by_the_pdf_too).is_err());
        assert!(shows(VBA, &held, &named_by_the_pdf_alone).is_err());
    }

    #[test]
    fn more_held_bytes_limits_reported_than_objects_naming_it_is_not_the_known_vba_difference() {
        let document = top_level(0, "Ole2");
        let held = complete(vec![vba_project_text(&document), matched(&document, 7)]);
        let none_held = held_bytes_reached_reporting(
            vec![held_bytes_named(&document), matched(&document, 7)],
            2,
        );

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn an_ole2_naming_the_held_bytes_limit_twice_is_one_object_and_adds_the_limit_once() {
        let document = top_level(0, "Ole2");
        let held = complete(vec![
            vba_project_text(&document),
            vba_project_text(&document),
            matched(&document, 7),
        ]);
        let none_held = held_bytes_reached_reporting(
            vec![
                held_bytes_named(&document),
                held_bytes_named(&document),
                matched(&document, 7),
            ],
            2,
        );

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn an_object_the_held_scan_already_reports_at_the_held_bytes_limit_adds_it_no_second_time() {
        let document = top_level(0, "Ole2");
        let held = complete_reporting(
            vec![
                held_bytes_named(&document),
                vba_project_text(&document),
                matched(&document, 7),
            ],
            1,
        );
        let none_held = held_bytes_reached_reporting(
            vec![
                held_bytes_named(&document),
                held_bytes_named(&document),
                matched(&document, 7),
            ],
            2,
        );

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_second_object_naming_the_held_bytes_limit_beside_one_the_held_scan_reports_is_the_known_vba_difference()
     {
        let zip = top_level(0, "Zip");
        let reaching = part_of(&zip, 1, "Ole2");
        let naming = part_of(&zip, 2, "Ole2");
        let held = complete_reporting(
            vec![
                matched(&zip, 7),
                held_bytes_named(&reaching),
                matched(&reaching, 7),
                vba_project_text(&naming),
                matched(&naming, 8),
            ],
            1,
        );
        let none_held = held_bytes_reached_reporting(
            vec![
                matched(&zip, 7),
                held_bytes_named(&reaching),
                matched(&reaching, 7),
                held_bytes_named(&naming),
                matched(&naming, 8),
            ],
            2,
        );

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn two_sibling_ole2s_of_one_depth_naming_the_held_bytes_limit_are_two_objects() {
        let zip = top_level(0, "Zip");
        let first = part_of(&zip, 1, "Ole2");
        let second = part_of(&zip, 2, "Ole2");
        let held = complete(vec![
            matched(&zip, 7),
            vba_project_text(&first),
            vba_project_text(&second),
            matched(&first, 7),
            matched(&second, 8),
        ]);
        let none_held = held_bytes_reached_reporting(
            vec![
                matched(&zip, 7),
                held_bytes_named(&first),
                held_bytes_named(&second),
                matched(&first, 7),
                matched(&second, 8),
            ],
            2,
        );

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_kept_sighting_charged_to_another_object_with_none_held_is_never_the_known_vba_difference()
    {
        let zip = top_level(0, "Zip");
        let first = part_of(&zip, 1, "Ole2");
        let second = part_of(&zip, 2, "Ole2");
        let held = complete(vec![
            matched(&zip, 7),
            vba_project_text(&first),
            matched(&first, 7),
            matched(&second, 7),
        ]);
        let none_held = held_bytes_reached(vec![
            matched(&zip, 7),
            held_bytes_named(&first),
            matched(&second, 7),
            matched(&first, 7),
        ]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn only_the_bzip2_slice_s_file_decoded_past_the_held_room_spends_the_read_allowance() {
        let name = format!(
            "{}-{:08}-0",
            crate::scan_speed::BZIP2_SLICE,
            crate::scan_speed::BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM
        );

        assert!(spends_the_read_allowance_producing_again(
            crate::scan_speed::BZIP2_SLICE,
            &Path::new("slices/bzip2").join(&name)
        ));
        assert!(!spends_the_read_allowance_producing_again(
            "system",
            &Path::new("/usr/bin").join(&name)
        ));
    }

    #[test]
    fn a_part_read_whole_by_matching_is_handed_to_matching_whole() {
        let pdf = top_level(0, "Pdf");
        let lines = complete(vec![
            matched(&pdf, 7),
            matched(&part_of(&pdf, 1, "Text"), 64),
        ]);

        assert!(hands_matching_a_part_whole(&lines, 64));
    }

    #[test]
    fn a_part_left_out_or_read_in_part_is_not_handed_to_matching_whole() {
        let pdf = top_level(0, "Pdf");
        let mut read_in_part = matched(&part_of(&pdf, 1, "Text"), 64);
        read_in_part["reads"] = json!([{ "offset": 0, "length": 32, "sha256": "first half" }]);

        assert!(!hands_matching_a_part_whole(
            &complete(vec![matched(&pdf, 64)]),
            64
        ));
        assert!(!hands_matching_a_part_whole(
            &complete(vec![matched(&pdf, 7), read_in_part]),
            64
        ));
    }

    #[test]
    fn vba_project_text_lost_while_its_digests_are_still_tested_is_not_the_known_vba_difference() {
        let document = top_level(0, "Ole2");
        let text = vba_project_text(&document);
        let held = complete(vec![text.clone(), hashed(&text), matched(&document, 7)]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(&document),
            hashed(&text),
            matched(&document, 7),
        ]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_scan_that_ends_incomplete_does_not_hand_matching_a_part_whole() {
        let pdf = top_level(0, "Pdf");
        let lines = ended(
            vec![matched(&pdf, 7), matched(&part_of(&pdf, 1, "Text"), 64)],
            &[],
            json!({ "ending": "incomplete", "failure": "a read failed" }),
        );

        assert!(!hands_matching_a_part_whole(&lines, 64));
    }

    fn vba_text_with_its_alert_lost(
        kept_class: &str,
        none_held_verdict: &str,
        none_held_reported: &[&str],
    ) -> (Vec<Value>, Vec<Value>) {
        let document = top_level(0, "Ole2");
        let held = with_report(
            complete(vec![
                vba_project_text(&document),
                sighted(
                    &document,
                    1,
                    "Script",
                    &json!({ "sight": "alert", "name": "Test.Macro", "class": "Strong", "trusted": false }),
                ),
                matched(&document, 7),
                alert(&document, "Test.Unwanted", kept_class),
            ]),
            "StrongIndicator",
            &["Test.Macro", "Test.Unwanted"],
        );
        let none_held = with_report(
            held_bytes_reached(vec![
                held_bytes_named(&document),
                matched(&document, 7),
                alert(&document, "Test.Unwanted", kept_class),
            ]),
            none_held_verdict,
            none_held_reported,
        );
        (held, none_held)
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_as_a_lost_alert_takes_its_name_is_the_known_vba_difference()
     {
        let (held, none_held) = vba_text_with_its_alert_lost(
            "PotentiallyUnwanted",
            "PotentiallyUnwanted",
            &["Test.Unwanted"],
        );

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_with_no_name_lost_is_not_the_known_vba_difference()
     {
        let (held, none_held) = vba_text_with_its_alert_lost(
            "PotentiallyUnwanted",
            "PotentiallyUnwanted",
            &["Test.Macro", "Test.Unwanted"],
        );

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn one_child_matched_where_two_siblings_are_matched_with_none_held_is_a_difference() {
        let zip = top_level(0, "Zip");
        let child = part_of(&zip, 1, "Text");
        let sibling = part_of(&zip, 2, "Text");
        let held = complete(vec![
            matched(&zip, 7),
            matched(&child, 9),
            hashed(&matched(&child, 9)),
        ]);
        let none_held = complete(vec![
            matched(&zip, 7),
            matched(&child, 9),
            hashed(&matched(&sibling, 9)),
        ]);

        assert!(first_difference(&held, &none_held).is_some());
    }

    #[test]
    fn the_same_sightings_numbered_otherwise_with_none_held_are_no_difference() {
        let zip = top_level(0, "Zip");
        let child = part_of(&zip, 1, "Text");
        let renumbered = numbered(&child, 5);
        let held = complete(vec![
            matched(&zip, 7),
            matched(&child, 9),
            hashed(&matched(&child, 9)),
        ]);
        let none_held = complete(vec![
            matched(&zip, 7),
            matched(&renumbered, 9),
            hashed(&matched(&renumbered, 9)),
        ]);

        assert_eq!(first_difference(&held, &none_held), None);
    }

    #[test]
    fn vba_text_lost_where_both_scans_name_the_held_bytes_limit_is_the_known_vba_difference() {
        let document = top_level(0, "Ole2");
        let held = complete_reporting(
            vec![
                vba_project_text(&document),
                held_bytes_named(&document),
                matched(&document, 7),
            ],
            1,
        );
        let none_held =
            held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]);

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_stop_on_the_read_allowance_before_anything_is_seen_is_not_the_known_read_allowance_difference()
     {
        let archive = top_level(0, "Bzip2");
        let held = complete(vec![
            matched(&part_of(&archive, 1, "Text"), 7),
            matched(&archive, 7),
        ]);

        assert!(shows(READ_ALLOWANCE, &held, &read_allowance_spent(Vec::new())).is_err());
    }

    #[test]
    fn a_trace_without_its_report_and_ending_is_refused() {
        let report = r#"{"verdict":"NothingFound","reported":[],"limits":[]}"#;
        let ending = r#"{"ending":"complete"}"#;

        assert!(trace_of("").is_err());
        assert!(trace_of(report).is_err());
        assert!(trace_of(&format!("{report}\n{ending}\n")).is_ok());
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_while_a_strong_alert_is_kept_is_not_the_known_vba_difference()
     {
        let (held, none_held) =
            vba_text_with_its_alert_lost("Strong", "PotentiallyUnwanted", &["Test.Unwanted"]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_pdf_part_and_script_fact_left_out_are_not_the_known_vba_difference() {
        let (held, none_held) = the_object_stream_pdf_losing(&[]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_scan_holding_none_that_names_the_limit_in_a_sighting_but_not_in_its_report_is_not_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let stream = part_of(&document, 2, "BinaryData");
        let held = complete(vec![
            vba_project_text(&document),
            matched(&stream, 7),
            matched(&document, 7),
        ]);
        let seen = vec![
            held_bytes_named(&document),
            matched(&numbered(&stream, 1), 7),
            matched(&document, 7),
        ];
        let report_naming_it = held_bytes_reached(seen.clone());
        let report_leaving_it_out = ended(seen, &[], json!({ "ending": "limit-reached" }));

        assert_eq!(shows(VBA, &held, &report_naming_it), Ok(()));
        assert!(shows(VBA, &held, &report_leaving_it_out).is_err());
    }

    #[test]
    fn an_object_naming_the_limit_beside_one_the_held_scan_reports_adds_it_to_the_report_of_the_scan_holding_none()
     {
        let zip = top_level(0, "Zip");
        let first = part_of(&zip, 1, "Ole2");
        let second = part_of(&zip, 3, "Ole2");
        let held = complete_reporting(
            vec![
                vba_project_text(&first),
                held_bytes_named(&first),
                vba_project_text(&second),
                matched(&second, 8),
            ],
            1,
        );
        let seen = vec![
            held_bytes_named(&first),
            held_bytes_named(&numbered(&second, 2)),
            matched(&numbered(&second, 2), 8),
        ];

        assert_eq!(
            shows(VBA, &held, &held_bytes_reached_reporting(seen.clone(), 2)),
            Ok(())
        );
        assert!(shows(VBA, &held, &held_bytes_reached_reporting(seen, 1)).is_err());
    }

    fn vba_text_with_a_strong_alert_lost(
        kept: Vec<Value>,
        none_held_reported: &[&str],
    ) -> (Vec<Value>, Vec<Value>) {
        let document = top_level(0, "Ole2");
        let mut held_reported = vec!["Test.Macro"];
        held_reported.extend_from_slice(none_held_reported);
        let held = with_report(
            complete(vec![
                vba_project_text(&document),
                sighted(
                    &document,
                    1,
                    "Script",
                    &json!({ "sight": "alert", "name": "Test.Macro", "class": "Strong", "trusted": false }),
                ),
                matched(&document, 7),
            ]
            .into_iter()
            .chain(kept.clone())
            .collect()),
            "StrongIndicator",
            &held_reported,
        );
        let mut seen = vec![held_bytes_named(&document), matched(&document, 7)];
        seen.extend(kept);
        let none_held = with_report(
            held_bytes_reached(seen),
            "StrongIndicator",
            none_held_reported,
        );
        (held, none_held)
    }

    #[test]
    fn an_unchanged_strong_verdict_after_the_only_strong_name_is_lost_is_not_the_known_vba_difference()
     {
        let (held, none_held) = vba_text_with_a_strong_alert_lost(Vec::new(), &[]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn an_unchanged_strong_verdict_while_a_strong_name_remains_is_the_known_vba_difference() {
        let document = top_level(0, "Ole2");
        let (held, none_held) = vba_text_with_a_strong_alert_lost(
            vec![alert(&document, "Test.Other", "Strong")],
            &["Test.Other"],
        );

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn an_unchanged_strong_verdict_whose_only_remaining_strong_alert_is_trusted_is_not_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let (held, none_held) = vba_text_with_a_strong_alert_lost(
            vec![trusted_alert(&document, "Test.Other", "Strong")],
            &[],
        );

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    fn vba_text_with_a_potentially_unwanted_alert_lost(
        kept: Vec<Value>,
        none_held_reported: &[&str],
    ) -> (Vec<Value>, Vec<Value>) {
        let document = top_level(0, "Ole2");
        let mut held_reported = vec!["Test.Unwanted"];
        held_reported.extend_from_slice(none_held_reported);
        let held = with_report(
            complete(vec![
                vba_project_text(&document),
                sighted(
                    &document,
                    1,
                    "Script",
                    &json!({ "sight": "alert", "name": "Test.Unwanted", "class": "PotentiallyUnwanted", "trusted": false }),
                ),
                matched(&document, 7),
            ]
            .into_iter()
            .chain(kept.clone())
            .collect()),
            "PotentiallyUnwanted",
            &held_reported,
        );
        let mut seen = vec![held_bytes_named(&document), matched(&document, 7)];
        seen.extend(kept);
        let none_held = with_report(
            held_bytes_reached(seen),
            "PotentiallyUnwanted",
            none_held_reported,
        );
        (held, none_held)
    }

    #[test]
    fn an_unchanged_potentially_unwanted_verdict_after_the_only_such_name_is_lost_is_not_the_known_vba_difference()
     {
        let (held, none_held) = vba_text_with_a_potentially_unwanted_alert_lost(Vec::new(), &[]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn an_unchanged_potentially_unwanted_verdict_while_such_a_name_remains_is_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let (held, none_held) = vba_text_with_a_potentially_unwanted_alert_lost(
            vec![alert(&document, "Test.Other", "PotentiallyUnwanted")],
            &["Test.Other"],
        );

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_beside_a_kept_trusted_strong_alert_is_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let (mut held, mut none_held) = vba_text_with_its_alert_lost(
            "PotentiallyUnwanted",
            "PotentiallyUnwanted",
            &["Test.Unwanted"],
        );
        held.insert(1, trusted_alert(&document, "Test.Trusted", "Strong"));
        none_held.insert(1, trusted_alert(&document, "Test.Trusted", "Strong"));

        assert_eq!(shows(VBA, &held, &none_held), Ok(()));
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_as_the_lost_strong_alert_was_trusted_is_not_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let held = with_report(
            complete(vec![
                vba_project_text(&document),
                sighted(
                    &document,
                    1,
                    "Script",
                    &json!({ "sight": "alert", "name": "Test.Macro", "class": "Strong", "trusted": true }),
                ),
                matched(&document, 7),
                alert(&document, "Test.Unwanted", "PotentiallyUnwanted"),
            ]),
            "StrongIndicator",
            &["Test.Macro", "Test.Unwanted"],
        );
        let none_held = with_report(
            held_bytes_reached(vec![
                held_bytes_named(&document),
                matched(&document, 7),
                alert(&document, "Test.Unwanted", "PotentiallyUnwanted"),
            ]),
            "PotentiallyUnwanted",
            &["Test.Unwanted"],
        );

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn section_digests_that_differ_with_none_held_are_a_difference() {
        let executable = top_level(0, "WindowsExecutable");
        let held = complete(vec![
            matched(&executable, 7),
            section_hashed(&executable, 512, "aa"),
        ]);
        let none_held = complete(vec![
            matched(&executable, 7),
            section_hashed(&executable, 512, "bb"),
        ]);

        assert!(first_difference(&held, &none_held).is_some());
        assert!(first_difference(&held, &held.clone()).is_none());
    }

    #[test]
    fn a_section_digest_lost_with_none_held_is_not_the_known_vba_difference_even_where_a_vba_loss_is()
     {
        let document = top_level(0, "Ole2");
        let held = complete(vec![
            vba_project_text(&document),
            section_hashed(&document, 512, "aa"),
            matched(&document, 7),
        ]);
        let vba_alone = held_bytes_reached(vec![
            held_bytes_named(&document),
            section_hashed(&document, 512, "aa"),
            matched(&document, 7),
        ]);
        let with_the_digest_lost =
            held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]);

        assert_eq!(shows(VBA, &held, &vba_alone), Ok(()));
        assert!(shows(VBA, &held, &with_the_digest_lost).is_err());
    }

    fn vba_view_losing_strong_and_unwanted_alerts_beside(
        kept_unwanted: &dyn Fn(&Object) -> Value,
    ) -> (Vec<Value>, Vec<Value>) {
        let document = top_level(0, "Ole2");
        let lost = |name: &str, class: &str| {
            sighted(
                &document,
                1,
                "Script",
                &json!({ "sight": "alert", "name": name, "class": class, "trusted": false }),
            )
        };
        let kept = [
            trusted_alert(&document, "Test.TrustedStrong", "Strong"),
            kept_unwanted(&document),
        ];
        let held = with_report(
            complete(
                [
                    vba_project_text(&document),
                    lost("Test.Macro", "Strong"),
                    lost("Test.Unwanted", "PotentiallyUnwanted"),
                    matched(&document, 7),
                ]
                .into_iter()
                .chain(kept.clone())
                .collect(),
            ),
            "StrongIndicator",
            &["Test.Macro", "Test.Unwanted", "Test.Retained"],
        );
        let none_held = with_report(
            held_bytes_reached(
                [held_bytes_named(&document), matched(&document, 7)]
                    .into_iter()
                    .chain(kept)
                    .collect(),
            ),
            "PotentiallyUnwanted",
            &["Test.Retained"],
        );
        (held, none_held)
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_needs_an_untrusted_potentially_unwanted_alert_to_remain()
     {
        let (held, none_held) = vba_view_losing_strong_and_unwanted_alerts_beside(&|document| {
            alert(document, "Test.Kept", "PotentiallyUnwanted")
        });
        assert_eq!(shows(VBA, &held, &none_held), Ok(()));

        let (held, none_held) = vba_view_losing_strong_and_unwanted_alerts_beside(&|document| {
            trusted_alert(document, "Test.TrustedUnwanted", "PotentiallyUnwanted")
        });
        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn an_unchanged_strong_verdict_whose_only_remaining_alert_is_weak_and_never_trust_checked_is_not_the_known_vba_difference()
     {
        let document = top_level(0, "Ole2");
        let weak = sighted(
            &document,
            document.depth,
            document.kind,
            &json!({ "sight": "alert", "name": "Test.Weak", "class": "Weak" }),
        );
        let (held, none_held) = vba_text_with_a_strong_alert_lost(vec![weak], &[]);

        assert!(shows(VBA, &held, &none_held).is_err());
    }

    #[test]
    fn a_lost_held_bytes_limit_sighting_cannot_stand_in_for_the_limit_an_object_adds_to_the_report_of_none_held()
     {
        let lost_limit = json!({ "sight": "limit", "limit": "MostProducedBytesHeld" });
        let report = |limits: &[&str]| json!({ "verdict": "NotWhollyScanned", "reported": [], "limits": limits });
        let held = report(&["MostProducedBytesHeld"]);
        let stopped = || NoneHeldStopped::HeldBytesLimit;

        assert!(
            report_differs_only_by(
                &held,
                &report(&["MostProducedBytesHeld"]),
                &[],
                &[&lost_limit],
                1,
                stopped()
            )
            .is_err()
        );
        assert_eq!(
            report_differs_only_by(
                &held,
                &report(&["MostProducedBytesHeld", "MostProducedBytesHeld"]),
                &[],
                &[&lost_limit],
                1,
                stopped()
            ),
            Ok(())
        );
    }
}
