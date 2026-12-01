use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::Value;

use crate::ole2_document::{Node, ole2_document};
use crate::scan_speed::benchmark_slices;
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
const PDF_STREAM_PRODUCED_AGAIN_EMPTY: &str = "https://github.com/debar-security/debar/issues/97";
const PRODUCED_SHORT_START: &str = "content produced again ended after ";
const PDF_PRODUCER_WINDOW: u64 = 64 * 1024;
const PRODUCED_SHORT_MIDDLE: &str = " of its ";
const PRODUCED_SHORT_END: &str = " bytes";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownDifference {
    VbaProjectTextNotHeld,
    PdfPartsNotHeld,
    PdfObjectStreamsPastEightMebibytes,
    PdfStreamProducedAgainEmpty,
}

impl KnownDifference {
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::VbaProjectTextNotHeld => {
                "audit A1 and A6: VBA project text that cannot be held is never seen"
            }
            Self::PdfPartsNotHeld => {
                "audit A5: a PDF script or object-stream object that cannot be held is never seen"
            }
            Self::PdfObjectStreamsPastEightMebibytes => {
                "audit A2 and A5: objects in PDF object streams past 8 MiB, and the script facts they give, are never seen unless the streams are held"
            }
            Self::PdfStreamProducedAgainEmpty => {
                "a PDF stream produced again ends after its first 64 KiB, and the scan stops"
            }
        }
    }

    #[must_use]
    pub const fn issue(self) -> &'static str {
        match self {
            Self::VbaProjectTextNotHeld
            | Self::PdfPartsNotHeld
            | Self::PdfObjectStreamsPastEightMebibytes => PRODUCERS_ONLY,
            Self::PdfStreamProducedAgainEmpty => PDF_STREAM_PRODUCED_AGAIN_EMPTY,
        }
    }

    pub fn shows_in(self, unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
        match self {
            Self::VbaProjectTextNotHeld => {
                only_dropped(unbounded, none_held, Lost::VbaProjectText).map(|_| ())
            }
            Self::PdfPartsNotHeld => only_dropped(unbounded, none_held, Lost::PdfParts).map(|_| ()),
            Self::PdfObjectStreamsPastEightMebibytes => {
                let lost = only_dropped(unbounded, none_held, Lost::PdfParts)?;
                if lost.iter().any(|line| is_a_script_fact(line)) {
                    Ok(())
                } else {
                    Err("no document fact is lost".to_owned())
                }
            }
            Self::PdfStreamProducedAgainEmpty => {
                stopped_on_a_pdf_stream_produced_short(unbounded, none_held)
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
    for (_, files) in benchmark_slices(&into.join("slices"))? {
        corpus.extend(files.into_iter().map(|path| CorpusFile {
            path,
            known_difference: None,
        }));
    }
    let script = pdf_with_a_script();
    let built_files = [
        (
            "vba-project.doc",
            vba_document(),
            KnownDifference::VbaProjectTextNotHeld,
        ),
        (
            "script.pdf",
            script.clone(),
            KnownDifference::PdfPartsNotHeld,
        ),
        (
            "script-pdf-in-a.zip",
            zip_archive(&[Member::deflated("script.pdf", &script)]),
            KnownDifference::PdfPartsNotHeld,
        ),
        (
            "object-streams-past-8-mib.pdf",
            pdf_with_object_streams_past_eight_mebibytes()?,
            KnownDifference::PdfObjectStreamsPastEightMebibytes,
        ),
        (
            "large-stream.pdf",
            pdf_with_a_large_stream()?,
            KnownDifference::PdfStreamProducedAgainEmpty,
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
    Ok(corpus)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lost {
    VbaProjectText,
    PdfParts,
}

fn only_dropped<'v>(
    unbounded: &'v [Value],
    none_held: &[Value],
    known: Lost,
) -> Result<Vec<&'v Value>, String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    if held.ending != none.ending {
        return Err(format!(
            "the scans end differently: {} {}",
            held.ending, none.ending
        ));
    }
    let mut lost: Vec<usize> = Vec::new();
    let mut found = 0usize;
    for (index, line) in held.seen.iter().enumerate() {
        if none.seen.get(found) == Some(line) {
            found = found.saturating_add(1);
        } else if could_not_be_held(known, held.seen, &lost, index) {
            lost.push(index);
        } else {
            return Err(format!(
                "line {index} held without bound is missing for another cause: {line}"
            ));
        }
    }
    if let Some(left) = none.seen.get(found) {
        return Err(format!("seen only with none held: {left}"));
    }
    let lost: Vec<&Value> = lost
        .iter()
        .filter_map(|index| held.seen.get(*index))
        .collect();
    if lost.is_empty() {
        return Err("nothing differs".to_owned());
    }
    report_differs_only_by(held.report, none.report, &lost)?;
    Ok(lost)
}

fn could_not_be_held(known: Lost, held: &[Value], lost: &[usize], index: usize) -> bool {
    let Some(line) = held.get(index) else {
        return false;
    };
    match known {
        Lost::VbaProjectText => line["kind"] == "Script" && line["within"] == "Ole2",
        Lost::PdfParts => {
            let lost_parts = || {
                lost.iter()
                    .filter_map(|part| held.get(*part).map(|line| (*part, line)))
                    .filter(|(_, line)| is_a_part_of_a_pdf(line))
            };
            let in_a_lost_part = lost_parts().any(|(_, part)| is_inside_the_object(part, line));
            let a_triggered_part = is_a_part_of_a_pdf(line)
                && run_of_the_pdf_holding(held, index).is_some_and(|run| {
                    held.get(run)
                        .unwrap_or_default()
                        .iter()
                        .any(|other| is_a_script_fact(other) && is_the_pdf_holding(line, other))
                });
            let a_script_fact_of_a_pdf_that_lost_a_part = is_a_script_fact(line)
                && lost_parts().any(|(part_index, part)| {
                    is_the_pdf_holding(part, line)
                        && run_of_the_pdf_holding(held, part_index)
                            .is_some_and(|run| run.contains(&index))
                });
            in_a_lost_part || a_triggered_part || a_script_fact_of_a_pdf_that_lost_a_part
        }
    }
}

fn run_of_the_pdf_holding(held: &[Value], part_index: usize) -> Option<std::ops::Range<usize>> {
    let part = held.get(part_index)?;
    let pdf_depth = depth(part).checked_sub(1)?;
    let holders_of_the_pdf = ancestors(part).get(1..)?;
    let start = held.get(..part_index)?.iter().rposition(|line| {
        line["sight"] == "matched"
            && depth(line) == pdf_depth
            && line["within"] == "Pdf"
            && ancestors(line) == holders_of_the_pdf
    })?;
    let mut deeper_seen = false;
    let mut end = held.len();
    for (index, line) in held.iter().enumerate().skip(start.saturating_add(1)) {
        let a_sibling = depth(line) == pdf_depth && deeper_seen && line["sight"] == "matched";
        if depth(line) < pdf_depth || a_sibling {
            end = index;
            break;
        }
        deeper_seen |= depth(line) > pdf_depth;
    }
    Some(start..end)
}

fn report_differs_only_by(held: &Value, none_held: &Value, lost: &[&Value]) -> Result<(), String> {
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
    for (field, sight, lost_field) in [("reported", "alert", "name"), ("limits", "limit", "limit")]
    {
        let mut extra = names(held, field);
        for name in names(none_held, field) {
            let Some(at) = extra.iter().position(|held_name| *held_name == name) else {
                return Err(format!("{field} {name} only with none held"));
            };
            extra.remove(at);
        }
        let lost_names = lost_as(sight, lost_field);
        if let Some(unexplained) = extra.iter().find(|name| !lost_names.contains(name)) {
            return Err(format!(
                "{field} {unexplained} is lost without a lost sighting"
            ));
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

fn stopped_on_a_pdf_stream_produced_short(
    unbounded: &[Value],
    none_held: &[Value],
) -> Result<(), String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    let failure = none.ending["failure"].as_str().unwrap_or_default();
    let Some(stream_length) = produced_short_length(failure) else {
        return Err(format!(
            "the scan with none held ended otherwise: {}",
            none.ending
        ));
    };
    if held.ending["ending"] != "complete" {
        return Err("the scan held without bound did not complete".to_owned());
    }
    let stopped_at = none.seen.len();
    if held.seen.get(..stopped_at) != Some(none.seen) {
        return Err("the scans part before the stop".to_owned());
    }
    let Some((stream, after)) = held.seen.get(stopped_at..).and_then(<[Value]>::split_first) else {
        return Err("nothing held without bound where the scan stopped".to_owned());
    };
    if stream["sight"] != "matched"
        || stream["length"] != stream_length
        || !is_a_part_of_a_pdf(stream)
    {
        return Err(format!(
            "the scan did not stop on a part of a PDF of that length: {stream}"
        ));
    }
    if let Some(outside) = after
        .iter()
        .find(|line| !is_inside_the_outermost_pdf_holding(stream, line))
    {
        return Err(format!(
            "the stop also hides what is not in that PDF: {outside}"
        ));
    }
    let lost: Vec<&Value> = std::iter::once(stream).chain(after).collect();
    report_differs_only_by(held.report, none.report, &lost)
}

fn produced_short_length(failure: &str) -> Option<u64> {
    let rest = failure.strip_prefix(PRODUCED_SHORT_START)?;
    let (produced, rest) = rest.split_once(PRODUCED_SHORT_MIDDLE)?;
    if produced.parse::<u64>().ok()? != PDF_PRODUCER_WINDOW {
        return None;
    }
    rest.strip_suffix(PRODUCED_SHORT_END)?.parse().ok()
}

fn ancestors(line: &Value) -> &[Value] {
    line["ancestors"].as_array().map_or(&[], Vec::as_slice)
}

fn depth(line: &Value) -> u64 {
    line["depth"].as_u64().unwrap_or_default()
}

fn is_a_part_of_a_pdf(line: &Value) -> bool {
    ancestors(line)
        .first()
        .is_some_and(|nearest| nearest == "Pdf")
}

fn is_a_script_fact(line: &Value) -> bool {
    line["within"] == "Pdf"
        && line["sight"] == "fact"
        && line["fact"]
            .as_str()
            .is_some_and(|fact| fact.starts_with("Script("))
}

fn is_the_pdf_holding(part: &Value, line: &Value) -> bool {
    line["within"] == "Pdf"
        && depth(line).saturating_add(1) == depth(part)
        && ancestors(part).get(1..) == Some(ancestors(line))
}

fn is_inside_the_object(object: &Value, line: &Value) -> bool {
    let object_and_its_holders: Vec<Value> = std::iter::once(object["within"].clone())
        .chain(ancestors(object).iter().cloned())
        .collect();
    let a_view_of_it = line["within"] == object["within"] && ancestors(line) == ancestors(object);
    depth(line) > depth(object)
        && (a_view_of_it || ancestors(line).ends_with(&object_and_its_holders))
}

fn is_inside_the_outermost_pdf_holding(part: &Value, line: &Value) -> bool {
    let pdfs_around_the_part = ancestors(part)
        .iter()
        .take_while(|kind| *kind == "Pdf")
        .count();
    let Some(outermost_and_its_holders) = pdfs_around_the_part
        .checked_sub(1)
        .and_then(|outermost| ancestors(part).get(outermost..))
    else {
        return false;
    };
    let holders_of_the_outermost = outermost_and_its_holders.get(1..).unwrap_or_default();
    let is_the_outermost_itself =
        line["within"] == "Pdf" && ancestors(line) == holders_of_the_outermost;
    is_the_outermost_itself || ancestors(line).ends_with(outermost_and_its_holders)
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
    #![allow(clippy::unwrap_used)]

    use serde_json::{Value, json};

    use super::KnownDifference;

    fn matched(depth: u32, ancestors: &[&str], within: &str, length: u64) -> Value {
        json!({ "depth": depth, "ancestors": ancestors, "within": within, "kind": within, "sight": "matched", "matched_as": within, "length": length, "reads": [{ "offset": 0, "length": length, "sha256": depth.to_string() }] })
    }

    fn script_fact(depth: u32, ancestors: &[&str]) -> Value {
        json!({ "depth": depth, "ancestors": ancestors, "within": "Pdf", "kind": "Pdf", "sight": "fact", "fact": "Script(JavaScript)" })
    }

    fn ended(mut seen: Vec<Value>, ending: Value) -> Vec<Value> {
        seen.push(json!({ "verdict": "NothingFound", "reported": [], "limits": [] }));
        seen.push(ending);
        seen
    }

    fn complete(seen: Vec<Value>) -> Vec<Value> {
        ended(seen, json!({ "ending": "complete" }))
    }

    #[test]
    fn a_script_part_of_a_pdf_inside_a_zip_dropped_with_none_held_is_the_known_pdf_difference() {
        let zip = matched(0, &[], "Zip", 7);
        let pdf = matched(1, &["Zip"], "Pdf", 7);
        let script = matched(2, &["Pdf", "Zip"], "Untyped", 7);
        let fact = script_fact(1, &["Zip"]);
        let held = complete(vec![zip.clone(), pdf.clone(), script, fact.clone()]);
        let none_held = complete(vec![zip, pdf, fact]);

        assert!(
            KnownDifference::PdfPartsNotHeld
                .shows_in(&held, &none_held)
                .is_ok()
        );
    }

    #[test]
    fn a_script_in_one_pdf_does_not_excuse_a_sibling_pdf_s_lost_part() {
        let zip = matched(0, &[], "Zip", 7);
        let with_a_script = matched(1, &["Zip"], "Pdf", 7);
        let its_script = matched(2, &["Pdf", "Zip"], "Untyped", 7);
        let its_fact = script_fact(1, &["Zip"]);
        let without_a_script = matched(1, &["Zip"], "Pdf", 8);
        let its_stream = matched(2, &["Pdf", "Zip"], "Untyped", 9);
        let both_kept = vec![zip, with_a_script, its_script, its_fact, without_a_script];
        let held = complete([both_kept.clone(), vec![its_stream]].concat());
        let none_held = complete(both_kept);

        assert!(
            KnownDifference::PdfPartsNotHeld
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_stop_after_other_than_the_first_64_kib_is_not_the_known_pdf_stream_difference() {
        let pdf = matched(0, &[], "Pdf", 7);
        let stream = matched(1, &["Pdf"], "Untyped", 70_000);
        let held = complete(vec![pdf.clone(), stream]);
        let none_held = ended(
            vec![pdf],
            json!({ "ending": "incomplete", "failure": "content produced again ended after 4096 of its 70000 bytes" }),
        );

        assert!(
            KnownDifference::PdfStreamProducedAgainEmpty
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_script_in_a_later_sibling_pdf_does_not_excuse_an_earlier_pdf_s_lost_part() {
        let zip = matched(0, &[], "Zip", 7);
        let without_a_script = matched(1, &["Zip"], "Pdf", 8);
        let its_stream = matched(2, &["Pdf", "Zip"], "Untyped", 9);
        let with_a_script = matched(1, &["Zip"], "Pdf", 7);
        let its_script = matched(2, &["Pdf", "Zip"], "Untyped", 7);
        let its_fact = script_fact(1, &["Zip"]);
        let held = complete(vec![
            zip.clone(),
            without_a_script.clone(),
            its_stream,
            with_a_script.clone(),
            its_script.clone(),
            its_fact.clone(),
        ]);
        let none_held = complete(vec![
            zip,
            without_a_script,
            with_a_script,
            its_script,
            its_fact,
        ]);

        assert!(
            KnownDifference::PdfPartsNotHeld
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_zip_member_inside_a_pdf_attachment_dropped_with_none_held_is_not_the_known_pdf_difference()
    {
        let pdf = matched(0, &[], "Pdf", 7);
        let attachment = matched(1, &["Pdf"], "Zip", 7);
        let member = matched(2, &["Zip", "Pdf"], "Untyped", 7);
        let fact = script_fact(0, &[]);
        let held = complete(vec![pdf.clone(), attachment.clone(), member, fact.clone()]);
        let none_held = complete(vec![pdf, attachment, fact]);

        assert!(
            KnownDifference::PdfPartsNotHeld
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_part_of_a_pdf_without_a_script_dropped_with_none_held_is_not_the_known_pdf_difference() {
        let pdf = matched(0, &[], "Pdf", 7);
        let stream = matched(1, &["Pdf"], "Untyped", 7);
        let held = complete(vec![pdf.clone(), stream]);
        let none_held = complete(vec![pdf]);

        assert!(
            KnownDifference::PdfPartsNotHeld
                .shows_in(&held, &none_held)
                .is_err()
        );
    }

    #[test]
    fn a_stop_on_a_stream_of_a_pdf_inside_a_pdf_may_lose_the_rest_of_both() {
        let outer = matched(0, &[], "Pdf", 7);
        let inner = matched(1, &["Pdf"], "Pdf", 7);
        let stream = matched(2, &["Pdf", "Pdf"], "Untyped", 70_000);
        let later_in_the_outer = matched(1, &["Pdf"], "Untyped", 7);
        let held = complete(vec![
            outer.clone(),
            inner.clone(),
            stream,
            later_in_the_outer,
        ]);
        let none_held = ended(
            vec![outer, inner],
            json!({ "ending": "incomplete", "failure": "content produced again ended after 65536 of its 70000 bytes" }),
        );

        assert!(
            KnownDifference::PdfStreamProducedAgainEmpty
                .shows_in(&held, &none_held)
                .is_ok()
        );
    }

    #[test]
    fn a_stop_on_any_other_short_read_is_not_the_known_pdf_stream_difference() {
        let pdf = matched(0, &[], "Pdf", 7);
        let stream = matched(1, &["Pdf"], "Untyped", 70_000);
        let held = complete(vec![pdf.clone(), stream]);
        let none_held = ended(
            vec![pdf],
            json!({ "ending": "incomplete", "failure": "a read of 131072 bytes at 0 reaches beyond the 70000 bytes of the object" }),
        );

        assert!(
            KnownDifference::PdfStreamProducedAgainEmpty
                .shows_in(&held, &none_held)
                .is_err()
        );
    }
}
