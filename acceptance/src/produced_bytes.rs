use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::Value;

use crate::ole2_document::{Node, ole2_document};
use crate::scan_speed::{BZIP2_SLICE, BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM, benchmark_slices};
use crate::vba_project::{Module, compressed, dir_stream, minimal_vba_project_stream};
use crate::zip_archive::{Member, zip_archive};
use crate::{Outcome, pinned_databases, release_binaries, run, write_file};

pub const UNBOUNDED: &str = "unbounded";
pub const NONE_HELD: &str = "0B";

const MEBIBYTE: usize = 1024 * 1024;
const OBJECT_STREAM_BYTES: usize = 63 * 1024;
const OBJECT_STREAMS_PAST_EIGHT_MEBIBYTES: usize = 150;
const OBJECT_NUMBERS_IN_STREAMS: usize = 1000;
const TRAILER: &[u8] = b"trailer\n<</Root 1 0 R>>\n%%EOF\n";
const MODULE_SOURCE: &[u8] = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";
const PRODUCERS_ONLY: &str = "https://github.com/debar-security/debar/issues/92";
const DECODED_AGAIN_ON_EVERY_READ: &str = "https://github.com/debar-security/debar/issues/72";
const HELD_BYTES_LIMIT: &str = "MostProducedBytesHeld";
const ALLOWANCE_SPENT_START: &str = "scanning read more than the ";
const ALLOWANCE_SPENT_END: &str = " bytes this scan is allowed to read";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownDifference {
    VbaProjectTextLeftOut,
    PdfObjectStreamsPastTheFixedRoomLeftOut,
    ReadAllowanceSpentProducingAgain,
}

impl KnownDifference {
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::VbaProjectTextLeftOut => {
                "audit A1 and A6: VBA project text whose dir stream cannot be held is left out, and the OLE2 names the held-bytes limit"
            }
            Self::PdfObjectStreamsPastTheFixedRoomLeftOut => {
                "audit A2: the object in a PDF object stream past the fixed 8 MiB room, and the script fact it gives, are left out, and the PDF names the held-bytes limit"
            }
            Self::ReadAllowanceSpentProducingAgain => {
                "content produced again reads its source again, and those reads spend the read allowance, so the scan holding none stops early"
            }
        }
    }

    #[must_use]
    pub const fn issue(self) -> &'static str {
        match self {
            Self::VbaProjectTextLeftOut | Self::PdfObjectStreamsPastTheFixedRoomLeftOut => {
                PRODUCERS_ONLY
            }
            Self::ReadAllowanceSpentProducingAgain => DECODED_AGAIN_ON_EVERY_READ,
        }
    }

    #[must_use]
    pub const fn once_seen_alike(self) -> &'static str {
        match self {
            Self::VbaProjectTextLeftOut | Self::PdfObjectStreamsPastTheFixedRoomLeftOut => {
                "remove its mark from acceptance/src/produced_bytes.rs and its producer's rule from is_left_out_of in fuzz/src/produced_bytes_oracle.rs"
            }
            Self::ReadAllowanceSpentProducingAgain => {
                "remove its mark from acceptance/src/produced_bytes.rs; the fuzz oracle has no tolerance for it"
            }
        }
    }

    pub fn shows_in(self, unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
        match self {
            Self::VbaProjectTextLeftOut => left_out_and_named(unbounded, none_held).map(|_| ()),
            Self::PdfObjectStreamsPastTheFixedRoomLeftOut => {
                let left_out = left_out_and_named(unbounded, none_held)?;
                one_object_and_its_script_fact(&left_out)
            }
            Self::ReadAllowanceSpentProducingAgain => {
                stopped_on_the_read_allowance(unbounded, none_held)
            }
        }
    }
}

pub struct CorpusFile {
    pub path: PathBuf,
    pub known_difference: Option<KnownDifference>,
}

pub fn produced_bytes_corpus(into: &Path) -> Outcome<Vec<CorpusFile>> {
    let built = into.join("built");
    fs::create_dir_all(&built)?;
    let mut corpus = vec![CorpusFile {
        path: pinned_databases()?.join("bytecode.cvd"),
        known_difference: None,
    }];
    for (kind, files) in benchmark_slices(&into.join("slices"))? {
        corpus.extend(files.into_iter().map(|path| {
            CorpusFile {
                known_difference: spends_the_read_allowance_producing_again(&kind, &path)
                    .then_some(KnownDifference::ReadAllowanceSpentProducingAgain),
                path,
            }
        }));
    }
    let built_files = [
        (
            "vba-project.doc",
            vba_document(),
            KnownDifference::VbaProjectTextLeftOut,
        ),
        (
            "object-streams-past-8-mib.pdf",
            pdf_with_object_streams_past_eight_mebibytes()?,
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut,
        ),
    ];
    for (name, contents, known_difference) in built_files {
        let path = built.join(name);
        write_file(&path, &contents)?;
        corpus.push(CorpusFile {
            path,
            known_difference: Some(known_difference),
        });
    }
    for (name, contents) in [
        ("script.pdf", pdf_with_a_script()),
        (
            "script-pdf-in-a.zip",
            zip_archive(&[Member::deflated("script.pdf", &pdf_with_a_script())]),
        ),
        ("large-stream.pdf", pdf_with_a_large_stream()?),
    ] {
        let path = built.join(name);
        write_file(&path, &contents)?;
        corpus.push(CorpusFile {
            path,
            known_difference: None,
        });
    }
    Ok(corpus)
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
    let output = run(Command::new(&release_binaries()?.debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg(format!("--memory.produced-bytes={held}"))
        .arg(input))?;
    String::from_utf8_lossy(&output)
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

#[must_use]
pub fn first_difference(unbounded: &[Value], none_held: &[Value]) -> Option<String> {
    let longest = unbounded.len().max(none_held.len());
    (0..longest).find_map(|index| {
        let here = unbounded.get(index);
        let there = none_held.get(index);
        (here != there).then(|| {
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

struct LeftOut<'v> {
    seen: &'v [Value],
    lost: Vec<usize>,
}

fn left_out_and_named<'v>(
    unbounded: &'v [Value],
    none_held: &'v [Value],
) -> Result<LeftOut<'v>, String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    let ends_on_the_limit =
        held.ending["ending"] == "complete" && none.ending["ending"] == "limit-reached";
    if held.ending != none.ending && !ends_on_the_limit {
        return Err(format!(
            "the scans end otherwise: {} {}",
            held.ending, none.ending
        ));
    }
    let mut named: Vec<(&Value, usize)> = Vec::new();
    let mut lost: Vec<usize> = Vec::new();
    let mut found = 0usize;
    for (index, line) in held.seen.iter().enumerate() {
        while let Some(next) = none.seen.get(found)
            && next != line
            && is_the_held_bytes_limit(next)
        {
            named.push((next, index));
            found = found.saturating_add(1);
        }
        if none.seen.get(found) == Some(line) {
            found = found.saturating_add(1);
        } else {
            lost.push(index);
        }
    }
    for left in none.seen.get(found..).unwrap_or_default() {
        if !is_the_held_bytes_limit(left) {
            return Err(format!("seen only with none held: {left}"));
        }
        named.push((left, held.seen.len()));
    }
    if lost.is_empty() {
        return Err("nothing is left out".to_owned());
    }
    let explains = |(limit, named_before): &(&Value, usize), index: usize| {
        held.seen.get(index).is_some_and(|line| {
            is_left_out_of(limit, line)
                && in_the_same_object(held.seen, limit, *named_before, index)
        })
    };
    if let Some(unnamed) = lost
        .iter()
        .find(|index| !named.iter().any(|limit| explains(limit, **index)))
        .and_then(|index| held.seen.get(*index))
    {
        return Err(format!(
            "left out where no object holding it names the held-bytes limit: {unnamed}"
        ));
    }
    if let Some((idle, _)) = named
        .iter()
        .find(|limit| !lost.iter().any(|index| explains(limit, *index)))
    {
        return Err(format!(
            "names the held-bytes limit but explains no loss: {idle}"
        ));
    }
    let lost_lines: Vec<&Value> = lost
        .iter()
        .filter_map(|index| held.seen.get(*index))
        .collect();
    report_differs_only_by(
        held.report,
        none.report,
        &lost_lines,
        objects_naming_the_limit(held.seen, &named),
    )?;
    Ok(LeftOut {
        seen: held.seen,
        lost,
    })
}

fn objects_naming_the_limit(held: &[Value], named: &[(&Value, usize)]) -> usize {
    named
        .iter()
        .enumerate()
        .filter(|(at, (limit, named_before))| {
            !named
                .get(..*at)
                .unwrap_or_default()
                .iter()
                .any(|(earlier, earlier_named_before)| {
                    is_the_same_object(earlier, limit)
                        && in_the_same_object(held, limit, *earlier_named_before, *named_before)
                })
        })
        .count()
}

fn in_the_same_object(held: &[Value], limit: &Value, named_before: usize, lost: usize) -> bool {
    let between = if lost >= named_before {
        held.get(named_before..lost)
    } else {
        held.get(lost.saturating_add(1)..named_before)
    };
    between.is_some_and(|between| {
        !between.iter().any(|line| {
            depth(line) < depth(limit)
                || (line["sight"] == "matched" && is_the_same_object(line, limit))
        })
    })
}

fn is_the_same_object(line: &Value, other: &Value) -> bool {
    line["within"] == other["within"]
        && depth(line) == depth(other)
        && ancestors(line) == ancestors(other)
}

fn is_left_out_of(named: &Value, line: &Value) -> bool {
    if named["within"] == "Ole2" {
        is_vba_project_text_of(named, line)
    } else if named["within"] == "Pdf" {
        is_an_object_stream_object_of(named, line) || is_a_script_fact_of(named, line)
    } else {
        false
    }
}

fn is_vba_project_text_of(ole2: &Value, line: &Value) -> bool {
    is_vba_project_text(line) && depth(line) > depth(ole2) && ancestors(line) == ancestors(ole2)
}

fn is_an_object_stream_object_of(pdf: &Value, line: &Value) -> bool {
    ["matched", "hashed", "alert"].contains(&line["sight"].as_str().unwrap_or_default())
        && depth(line) > depth(pdf)
        && ancestors(line)
            .first()
            .is_some_and(|nearest| nearest == "Pdf")
        && ancestors(line).get(1..) == Some(ancestors(pdf))
        && !is_a_view_of_a_producer_inside(pdf, line)
}

fn is_a_view_of_a_producer_inside(pdf: &Value, line: &Value) -> bool {
    depth(line) > depth(pdf).saturating_add(1)
        && ["Ole2", "Pdf"].contains(&line["within"].as_str().unwrap_or_default())
}

fn is_a_script_fact_of(pdf: &Value, line: &Value) -> bool {
    is_a_script_fact(line) && is_the_same_object(line, pdf)
}

fn one_object_and_its_script_fact(left_out: &LeftOut<'_>) -> Result<(), String> {
    let seen = left_out.seen;
    let lost = || {
        left_out
            .lost
            .iter()
            .filter_map(|index| seen.get(*index).map(|line| (*index, line)))
    };
    let [(fact_at, fact)] = lost()
        .filter(|(_, line)| is_a_script_fact(line))
        .collect::<Vec<_>>()[..]
    else {
        return Err("not exactly one script fact of the PDF is left out".to_owned());
    };
    let object_depth = depth(fact).saturating_add(1);
    let [(object_at, object)] = lost()
        .filter(|(_, line)| line["sight"] == "matched" && depth(line) == object_depth)
        .collect::<Vec<_>>()[..]
    else {
        return Err("not exactly one object of the PDF is left out".to_owned());
    };
    let its_hash_at = object_at.saturating_add(1);
    let its_hash = seen
        .get(its_hash_at)
        .is_some_and(|line| line["sight"] == "hashed" && is_the_same_object(line, object));
    if its_hash && !left_out.lost.contains(&its_hash_at) {
        return Err(format!("the lost object's hash is still seen: {object}"));
    }
    let its_run_ends = seen
        .iter()
        .enumerate()
        .skip(object_at.saturating_add(1))
        .find(|(index, line)| depth(line) <= object_depth && !(its_hash && *index == its_hash_at))
        .map_or(seen.len(), |(index, _)| index);
    let of_the_object = |index: usize, line: &Value| {
        let a_view_of_it = (object_at..its_run_ends).contains(&index)
            && depth(line) > object_depth
            && line["within"] == object["within"]
            && ancestors(line) == ancestors(object);
        (its_hash && index == its_hash_at) || a_view_of_it
    };
    match lost().find(|(index, line)| {
        *index != fact_at && *index != object_at && !of_the_object(*index, line)
    }) {
        Some((_, other)) => Err(format!(
            "more than one object, its hash and views, and its script fact are left out: {other}"
        )),
        None => Ok(()),
    }
}

fn stopped_on_the_read_allowance(unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    let failure = none.ending["failure"].as_str().unwrap_or_default();
    let on_the_allowance = failure
        .strip_prefix(ALLOWANCE_SPENT_START)
        .and_then(|rest| rest.strip_suffix(ALLOWANCE_SPENT_END))
        .is_some_and(|allowance| allowance.parse::<u64>().is_ok());
    if !on_the_allowance {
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
    let (alike, stopped_pass) = match none.seen.split_last() {
        Some((last, before)) if last["sight"] == "matched" => (before, Some(last)),
        _ => (none.seen, None),
    };
    let seen_alike_up_to_the_stop = held.seen.get(..alike.len()) == Some(alike)
        && stopped_pass.is_none_or(|cut_short| {
            held.seen
                .get(alike.len())
                .is_some_and(|whole| is_the_same_pass_cut_short(whole, cut_short))
        });
    if !seen_alike_up_to_the_stop {
        return Err("the scans part before the stop".to_owned());
    }
    let lost: Vec<&Value> = held
        .seen
        .get(stopped_at..)
        .unwrap_or_default()
        .iter()
        .collect();
    report_differs_only_by(held.report, none.report, &lost, 0)
}

fn is_the_same_pass_cut_short(whole: &Value, cut_short: &Value) -> bool {
    let without_reads = |line: &Value| {
        let mut line = line.clone();
        if let Some(fields) = line.as_object_mut() {
            fields.remove("reads");
        }
        line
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

fn report_differs_only_by(
    held: &Value,
    none_held: &Value,
    lost: &[&Value],
    objects_naming_the_held_bytes_limit: usize,
) -> Result<(), String> {
    let names = |report: &Value, field: &str| -> Vec<String> {
        report[field]
            .as_array()
            .into_iter()
            .flatten()
            .map(Value::to_string)
            .collect()
    };
    let lost_as = |sight: &str, field: &str| -> Vec<String> {
        lost.iter()
            .filter(|line| line["sight"] == sight)
            .map(|line| line[field].to_string())
            .collect()
    };
    let held_bytes = Value::from(HELD_BYTES_LIMIT).to_string();
    let mut named_only_with_none_held = objects_naming_the_held_bytes_limit;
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
    let every_name_lost =
        names(none_held, "reported").is_empty() && !names(held, "reported").is_empty();
    let the_verdict_left = held["verdict"] == none_held["verdict"]
        || (every_name_lost
            && none_held["verdict"] == "NothingFound"
            && (held["verdict"] == "StrongIndicator" || held["verdict"] == "PotentiallyUnwanted"));
    if !the_verdict_left {
        return Err(format!(
            "the verdict differs from what the lost names leave: {held} {none_held}"
        ));
    }
    Ok(())
}

fn is_the_held_bytes_limit(line: &Value) -> bool {
    line["sight"] == "limit" && line["limit"] == HELD_BYTES_LIMIT
}

fn is_vba_project_text(line: &Value) -> bool {
    line["kind"] == "Script" && line["within"] == "Ole2"
}

fn ancestors(line: &Value) -> &[Value] {
    line["ancestors"].as_array().map_or(&[], Vec::as_slice)
}

fn depth(line: &Value) -> u64 {
    line["depth"].as_u64().unwrap_or_default()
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

fn pdf_with_object_streams_past_eight_mebibytes() -> Outcome<Vec<u8>> {
    let mut document = b"%PDF-1.5\n".to_vec();
    for stream in 1..=OBJECT_STREAMS_PAST_EIGHT_MEBIBYTES {
        let header = format!("{} 0 ", stream.saturating_add(OBJECT_NUMBERS_IN_STREAMS));
        let object: &[u8] = if stream == OBJECT_STREAMS_PAST_EIGHT_MEBIBYTES {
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

fn pdf_with_a_large_stream() -> Outcome<Vec<u8>> {
    let text = b"some text of a page ".repeat(MEBIBYTE / 20);
    pdf_with_one_flate_stream("", &text)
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

    use serde_json::{Value, json};

    use std::path::Path;

    use super::{KnownDifference, spends_the_read_allowance_producing_again};

    fn matched(depth: u32, ancestors: &[&str], within: &str, length: u64) -> Value {
        json!({ "depth": depth, "ancestors": ancestors, "within": within, "kind": within, "sight": "matched", "matched_as": within, "length": length, "reads": [{ "offset": 0, "length": length, "sha256": depth.to_string() }] })
    }

    fn vba_project_text(depth: u32, ancestors: &[&str]) -> Value {
        json!({ "depth": depth, "ancestors": ancestors, "within": "Ole2", "kind": "Script", "sight": "matched", "matched_as": "Script", "length": 7, "reads": [] })
    }

    fn hashed(matched: &Value) -> Value {
        json!({ "depth": matched["depth"], "ancestors": matched["ancestors"], "within": matched["within"], "kind": matched["kind"], "sight": "hashed", "md5": matched["length"] })
    }

    fn the_object_stream_pdf_losing(also_lost: &[usize]) -> (Vec<Value>, Vec<Value>) {
        let pdf = matched(0, &[], "Pdf", 7);
        let page = matched(1, &["Pdf"], "Text", 999);
        let page_view = matched(2, &["Pdf"], "Text", 999);
        let object = matched(1, &["Pdf"], "Text", 17);
        let object_view = matched(2, &["Pdf"], "Text", 17);
        let kept = [
            page.clone(),
            hashed(&page),
            page_view.clone(),
            hashed(&page_view),
        ];
        let held = complete(
            [
                vec![pdf.clone()],
                kept.to_vec(),
                vec![
                    object.clone(),
                    hashed(&object),
                    object_view.clone(),
                    hashed(&object_view),
                    script_fact(0, &[]),
                ],
            ]
            .concat(),
        );
        let still_seen: Vec<Value> = kept
            .iter()
            .enumerate()
            .filter(|(index, _)| !also_lost.contains(index))
            .map(|(_, line)| line.clone())
            .collect();
        let none_held =
            held_bytes_reached([vec![pdf, held_bytes_named(0, &[], "Pdf")], still_seen].concat());
        (held, none_held)
    }

    fn script_fact(depth: u32, ancestors: &[&str]) -> Value {
        json!({ "depth": depth, "ancestors": ancestors, "within": "Pdf", "kind": "Pdf", "sight": "fact", "fact": "Script(JavaScript)" })
    }

    fn held_bytes_named(depth: u32, ancestors: &[&str], within: &str) -> Value {
        json!({ "depth": depth, "ancestors": ancestors, "within": within, "kind": within, "sight": "limit", "limit": "MostProducedBytesHeld" })
    }

    fn ended(mut seen: Vec<Value>, limits: &[&str], ending: Value) -> Vec<Value> {
        seen.push(json!({ "verdict": "NothingFound", "reported": [], "limits": limits }));
        seen.push(ending);
        seen
    }

    fn complete(seen: Vec<Value>) -> Vec<Value> {
        ended(seen, &[], json!({ "ending": "complete" }))
    }

    fn held_bytes_reached(seen: Vec<Value>) -> Vec<Value> {
        ended(
            seen,
            &["MostProducedBytesHeld"],
            json!({ "ending": "limit-reached" }),
        )
    }

    fn read_allowance_spent(seen: Vec<Value>) -> Vec<Value> {
        ended(
            seen,
            &[],
            json!({ "ending": "incomplete", "failure": "scanning read more than the 3355443200 bytes this scan is allowed to read" }),
        )
    }

    #[test]
    fn vba_project_text_left_out_where_the_ole2_names_the_held_bytes_limit_is_the_known_vba_difference()
     {
        let stream = matched(1, &["Ole2"], "BinaryData", 7);
        let document = matched(0, &[], "Ole2", 7);
        let held = complete(vec![
            vba_project_text(1, &[]),
            stream.clone(),
            document.clone(),
        ]);
        let none_held =
            held_bytes_reached(vec![held_bytes_named(0, &[], "Ole2"), stream, document]);

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_ok()
        );
    }

    #[test]
    fn vba_project_text_left_out_where_nothing_names_the_held_bytes_limit_is_not_the_known_vba_difference()
     {
        let document = matched(0, &[], "Ole2", 7);
        let held = complete(vec![document.clone(), vba_project_text(1, &[])]);
        let none_held = complete(vec![document]);

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_pdf_object_and_script_fact_left_out_where_the_pdf_names_the_held_bytes_limit_is_the_known_object_stream_difference()
     {
        let pdf = matched(0, &[], "Pdf", 7);
        let stream = matched(1, &["Pdf"], "Text", 64);
        let object = matched(1, &["Pdf"], "Text", 17);
        let view = matched(2, &["Pdf"], "Text", 17);
        let held = complete(vec![
            pdf.clone(),
            stream.clone(),
            object,
            view,
            script_fact(0, &[]),
        ]);
        let none_held = held_bytes_reached(vec![pdf, held_bytes_named(0, &[], "Pdf"), stream]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_ok()
        );
    }

    #[test]
    fn a_pdf_object_left_out_without_a_script_fact_is_not_the_known_object_stream_difference() {
        let pdf = matched(0, &[], "Pdf", 7);
        let object = matched(1, &["Pdf"], "Text", 17);
        let held = complete(vec![pdf.clone(), object]);
        let none_held = held_bytes_reached(vec![pdf, held_bytes_named(0, &[], "Pdf")]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_limit_named_by_one_pdf_does_not_excuse_what_a_sibling_pdf_leaves_out() {
        let zip = matched(0, &[], "Zip", 7);
        let naming = matched(1, &["Zip"], "Pdf", 7);
        let sibling = matched(1, &["Zip"], "Pdf", 8);
        let its_object = matched(2, &["Pdf", "Zip"], "Text", 9);
        let its_fact = script_fact(1, &["Zip"]);
        let held = complete(vec![
            zip.clone(),
            naming.clone(),
            sibling.clone(),
            its_object,
            its_fact,
        ]);
        let none_held = held_bytes_reached(vec![
            zip,
            naming,
            held_bytes_named(1, &["Zip"], "Pdf"),
            sibling,
        ]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_stop_on_the_read_allowance_that_sees_the_same_up_to_it_is_the_known_read_allowance_difference()
     {
        let archive = matched(0, &[], "Bzip2", 7);
        let member = matched(1, &["Bzip2"], "Text", 7);
        let held = complete(vec![archive.clone(), member]);
        let none_held = read_allowance_spent(vec![archive]);

        assert!(
            KnownDifference::ReadAllowanceSpentProducingAgain
                .shows_in(&held, &none_held)
                .is_ok()
        );
    }

    #[test]
    fn a_stop_on_the_read_allowance_after_the_scans_part_is_not_the_known_read_allowance_difference()
     {
        let archive = matched(0, &[], "Bzip2", 7);
        let held = complete(vec![archive.clone(), matched(1, &["Bzip2"], "Text", 7)]);
        let none_held = read_allowance_spent(vec![archive, matched(1, &["Bzip2"], "Text", 8)]);

        assert!(
            KnownDifference::ReadAllowanceSpentProducingAgain
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_stop_on_any_other_failure_is_not_the_known_read_allowance_difference() {
        let archive = matched(0, &[], "Bzip2", 7);
        let held = complete(vec![
            archive.clone(),
            matched(1, &["Bzip2"], "Text", 70_000),
        ]);
        let none_held = ended(
            vec![archive],
            &[],
            json!({ "ending": "incomplete", "failure": "a read of 131072 bytes at 0 reaches beyond the 70000 bytes of the object" }),
        );

        assert!(
            KnownDifference::ReadAllowanceSpentProducingAgain
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_page_stream_left_out_beside_the_object_stream_object_is_not_the_known_object_stream_difference()
     {
        let pdf = matched(0, &[], "Pdf", 7);
        let page_stream = matched(1, &["Pdf"], "Text", 999);
        let object = matched(1, &["Pdf"], "Text", 17);
        let view = matched(2, &["Pdf"], "Text", 17);
        let held = complete(vec![
            pdf.clone(),
            page_stream,
            object,
            view,
            script_fact(0, &[]),
        ]);
        let none_held = held_bytes_reached(vec![pdf, held_bytes_named(0, &[], "Pdf")]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_changed_sighting_is_never_the_known_vba_difference() {
        let document = matched(0, &[], "Ole2", 7);
        let mut changed = vba_project_text(1, &[]);
        changed["length"] = json!(8);
        let held = complete(vec![vba_project_text(1, &[]), document.clone()]);
        let none_held =
            held_bytes_reached(vec![held_bytes_named(0, &[], "Ole2"), changed, document]);

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_loss_is_charged_to_the_object_it_belongs_to_when_sightings_repeat() {
        let text = vba_project_text(2, &["Zip"]);
        let naming = matched(1, &["Zip"], "Ole2", 7);
        let silent = matched(1, &["Zip"], "Ole2", 8);
        let held = complete(vec![
            text.clone(),
            naming.clone(),
            text.clone(),
            silent.clone(),
        ]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(1, &["Zip"], "Ole2"),
            text,
            naming,
            silent,
        ]);

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn the_object_stream_object_with_its_hash_and_view_is_the_known_object_stream_difference() {
        let (held, none_held) = the_object_stream_pdf_losing(&[]);

        assert_eq!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut.shows_in(&held, &none_held),
            Ok(())
        );
    }

    #[test]
    fn another_part_s_hash_left_out_beside_the_object_stream_object_is_not_the_known_object_stream_difference()
     {
        let (held, none_held) = the_object_stream_pdf_losing(&[1]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn another_part_s_view_left_out_beside_the_object_stream_object_is_not_the_known_object_stream_difference()
     {
        let (held, none_held) = the_object_stream_pdf_losing(&[2, 3]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn an_archive_left_out_inside_an_ole2_is_not_the_known_vba_difference() {
        let archive = matched(1, &["Ole2"], "Zip", 7);
        let member = matched(2, &["Zip", "Ole2"], "Text", 7);
        let stream = matched(1, &["Ole2"], "BinaryData", 7);
        let document = matched(0, &[], "Ole2", 7);
        let held = complete(vec![
            archive,
            member,
            vba_project_text(1, &[]),
            stream.clone(),
            document.clone(),
        ]);
        let none_held =
            held_bytes_reached(vec![held_bytes_named(0, &[], "Ole2"), stream, document]);

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn what_lies_inside_a_part_of_the_pdf_is_not_the_known_object_stream_difference() {
        let pdf = matched(0, &[], "Pdf", 7);
        let object = matched(1, &["Pdf"], "Zip", 17);
        let member = matched(2, &["Zip", "Pdf"], "Text", 7);
        let held = complete(vec![pdf.clone(), object, member, script_fact(0, &[])]);
        let none_held = held_bytes_reached(vec![pdf, held_bytes_named(0, &[], "Pdf")]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_fact_other_than_a_script_left_out_is_not_the_known_object_stream_difference() {
        let pdf = matched(0, &[], "Pdf", 7);
        let object = matched(1, &["Pdf"], "Text", 17);
        let part_fact = json!({ "depth": 1, "ancestors": ["Pdf"], "within": "Text", "kind": "Text", "sight": "fact", "fact": "ExternalLink" });
        let held = complete(vec![pdf.clone(), object, part_fact, script_fact(0, &[])]);
        let none_held = held_bytes_reached(vec![pdf, held_bytes_named(0, &[], "Pdf")]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn one_lost_alert_explains_one_lost_report_not_two() {
        let text = vba_project_text(1, &[]);
        let mut alert = text.clone();
        alert["sight"] = json!("alert");
        alert["name"] = json!("Test.Macro");
        let document = matched(0, &[], "Ole2", 7);
        let mut held = complete(vec![text, alert, document.clone()]);
        let report_at = held.len() - 2;
        held[report_at]["verdict"] = json!("StrongIndicator");
        held[report_at]["reported"] = json!(["Test.Macro", "Test.Macro"]);
        let none_held = held_bytes_reached(vec![held_bytes_named(0, &[], "Ole2"), document]);

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_stop_on_the_read_allowance_in_a_pass_that_read_a_prefix_is_the_known_read_allowance_difference()
     {
        let archive = matched(0, &[], "Bzip2", 7);
        let member = matched(1, &["Bzip2"], "Text", 7);
        let mut cut_short = member.clone();
        cut_short["reads"] = json!([]);
        let held = complete(vec![archive.clone(), member]);
        let none_held = read_allowance_spent(vec![archive, cut_short]);

        assert_eq!(
            KnownDifference::ReadAllowanceSpentProducingAgain.shows_in(&held, &none_held),
            Ok(())
        );
    }

    #[test]
    fn a_stopped_pass_whose_reads_are_not_a_prefix_is_not_the_known_read_allowance_difference() {
        let archive = matched(0, &[], "Bzip2", 7);
        let member = matched(1, &["Bzip2"], "Text", 7);
        let mut cut_short = member.clone();
        cut_short["reads"] = json!([{ "offset": 0, "length": 3, "sha256": "other" }, { "offset": 3, "length": 1, "sha256": "other" }]);
        let held = complete(vec![archive.clone(), member]);
        let none_held = read_allowance_spent(vec![archive, cut_short]);

        assert!(
            KnownDifference::ReadAllowanceSpentProducingAgain
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    fn a_pass_read_in(runs: &[(u64, u64, &str)]) -> Value {
        let mut pass = matched(1, &["Bzip2"], "Text", 7);
        pass["reads"] = runs
            .iter()
            .map(|(offset, length, sha256)| json!({ "offset": offset, "length": length, "sha256": sha256 }))
            .collect();
        pass
    }

    fn stopped_in(whole: &Value, cut_short: &Value) -> Result<(), String> {
        let archive = matched(0, &[], "Bzip2", 7);
        let held = complete(vec![archive.clone(), whole.clone()]);
        let none_held = read_allowance_spent(vec![archive, cut_short.clone()]);
        KnownDifference::ReadAllowanceSpentProducingAgain.shows_in(&held, &none_held)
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
        let stream = matched(1, &["Ole2"], "BinaryData", 7);
        let archive = matched(1, &["Ole2"], "Zip", 7);
        let document = matched(0, &[], "Ole2", 7);
        let held = complete(vec![
            vba_project_text(1, &[]),
            stream.clone(),
            archive.clone(),
            document.clone(),
        ]);
        let none_held = held_bytes_reached(vec![
            held_bytes_named(0, &[], "Ole2"),
            stream,
            archive,
            held_bytes_named(1, &["Ole2"], "Zip"),
            document,
        ]);

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_pdf_s_held_bytes_limit_does_not_borrow_the_vba_loss_of_an_ole2_inside_it() {
        let pdf = matched(0, &[], "Pdf", 7);
        let document = matched(1, &["Pdf"], "Ole2", 7);
        let held = complete(vec![
            pdf.clone(),
            vba_project_text(2, &["Pdf"]),
            document.clone(),
        ]);
        let named_by_the_ole2_alone = held_bytes_reached(vec![
            pdf.clone(),
            held_bytes_named(1, &["Pdf"], "Ole2"),
            document.clone(),
        ]);
        let named_by_the_pdf_too = held_bytes_reached(vec![
            pdf,
            held_bytes_named(0, &[], "Pdf"),
            held_bytes_named(1, &["Pdf"], "Ole2"),
            document,
        ]);

        assert_eq!(
            KnownDifference::VbaProjectTextLeftOut.shows_in(&held, &named_by_the_ole2_alone),
            Ok(())
        );
        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &named_by_the_pdf_too)
                .is_err()
        );
    }

    #[test]
    fn a_second_pdf_naming_the_held_bytes_limit_without_a_loss_of_its_own_is_not_the_known_object_stream_difference()
     {
        let zip = matched(0, &[], "Zip", 7);
        let naming = matched(1, &["Zip"], "Pdf", 7);
        let idle = matched(1, &["Zip"], "Pdf", 8);
        let held = complete(vec![
            zip.clone(),
            naming.clone(),
            matched(2, &["Pdf", "Zip"], "Text", 17),
            script_fact(1, &["Zip"]),
            idle.clone(),
        ]);
        let none_held = held_bytes_reached(vec![
            zip,
            naming,
            held_bytes_named(1, &["Zip"], "Pdf"),
            idle,
            held_bytes_named(1, &["Zip"], "Pdf"),
        ]);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn one_pdf_naming_the_held_bytes_limit_once_per_object_stream_is_the_known_object_stream_difference()
     {
        let pdf = matched(0, &[], "Pdf", 7);
        let stream = matched(1, &["Pdf"], "Text", 64);
        let object = matched(1, &["Pdf"], "Text", 17);
        let held = complete(vec![
            pdf.clone(),
            stream.clone(),
            hashed(&stream),
            object.clone(),
            hashed(&object),
            script_fact(0, &[]),
        ]);
        let none_held = held_bytes_reached(vec![
            pdf,
            held_bytes_named(0, &[], "Pdf"),
            stream.clone(),
            hashed(&stream),
            held_bytes_named(0, &[], "Pdf"),
        ]);

        assert_eq!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut.shows_in(&held, &none_held),
            Ok(())
        );
    }

    #[test]
    fn the_object_stream_pdf_keeping_the_lost_object_s_hash_is_not_the_known_object_stream_difference()
     {
        let (held, mut none_held) = the_object_stream_pdf_losing(&[]);
        let object = matched(1, &["Pdf"], "Text", 17);
        let ending = none_held.split_off(none_held.len() - 2);
        none_held.push(hashed(&object));
        none_held.extend(ending);

        assert!(
            KnownDifference::PdfObjectStreamsPastTheFixedRoomLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn more_held_bytes_limits_reported_than_objects_naming_it_is_not_the_known_vba_difference() {
        let document = matched(0, &[], "Ole2", 7);
        let held = complete(vec![vba_project_text(1, &[]), document.clone()]);
        let none_held = ended(
            vec![held_bytes_named(0, &[], "Ole2"), document],
            &["MostProducedBytesHeld", "MostProducedBytesHeld"],
            json!({ "ending": "limit-reached" }),
        );

        assert!(
            KnownDifference::VbaProjectTextLeftOut
                .shows_in(&held, &none_held)
                .is_err()
        );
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
}
