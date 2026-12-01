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
pub const NONE_HELD: &str = "0";

const MEBIBYTE: usize = 1024 * 1024;
const OBJECT_STREAM_BYTES: usize = 63 * 1024;
const OBJECT_STREAMS_PAST_EIGHT_MEBIBYTES: usize = 150;
const OBJECT_NUMBERS_IN_STREAMS: usize = 1000;
const TRAILER: &[u8] = b"trailer\n<</Root 1 0 R>>\n%%EOF\n";
const MODULE_SOURCE: &[u8] = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";
const PRODUCERS_ONLY: &str = "https://github.com/debar-security/debar/issues/92";
const PDF_STREAM_PRODUCED_AGAIN_EMPTY: &str = "https://github.com/debar-security/debar/issues/97";
const EMPTY_READ_START: &str = "a read of ";
const EMPTY_READ_FROM_THE_START: &str = " bytes at 0 reaches beyond the ";
const EMPTY_READ_END: &str = " bytes of the object";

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
                "audit A2 and A5: objects in PDF object streams past 8 MiB, and the document facts they give, are never seen unless the streams are held"
            }
            Self::PdfStreamProducedAgainEmpty => {
                "a PDF stream produced again past its first 64 KiB reads as empty and the scan stops"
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
            Self::VbaProjectTextNotHeld => only_dropped(unbounded, none_held, is_vba_project_text),
            Self::PdfPartsNotHeld => only_dropped(unbounded, none_held, is_part_of_a_pdf),
            Self::PdfObjectStreamsPastEightMebibytes => {
                only_dropped(unbounded, none_held, is_from_a_pdf_object_stream)?;
                let lost_a_document_fact = unbounded
                    .iter()
                    .any(|line| is_a_fact_of_a_pdf(line) && !none_held.contains(line));
                if lost_a_document_fact {
                    Ok(())
                } else {
                    Err("no document fact is lost".to_owned())
                }
            }
            Self::PdfStreamProducedAgainEmpty => {
                stopped_on_an_empty_pdf_stream(unbounded, none_held)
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
        .arg("--produced-bytes-held")
        .arg(held)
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

fn only_dropped(
    unbounded: &[Value],
    none_held: &[Value],
    explained: fn(&Value) -> bool,
) -> Result<(), String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    if held.ending != none.ending {
        return Err(format!(
            "the scans end differently: {} {}",
            held.ending, none.ending
        ));
    }
    let dropped = dropped_while_alike(held.seen, none.seen, explained)?;
    let Some(left) = held.seen.get(dropped.found_through..) else {
        return Err("the walk ran past the end".to_owned());
    };
    if dropped.found < none.seen.len() {
        return Err(format!(
            "seen only with none held: {}",
            none.seen.get(dropped.found).unwrap_or(&Value::Null)
        ));
    }
    if let Some(other) = left.iter().find(|line| !explained(line)) {
        return Err(format!("missing for another cause: {other}"));
    }
    let lost: Vec<&Value> = dropped.lines.into_iter().chain(left).collect();
    if lost.is_empty() {
        return Err("nothing differs".to_owned());
    }
    report_differs_only_by(held.report, none.report, &lost)
}

struct Dropped<'v> {
    lines: Vec<&'v Value>,
    found: usize,
    found_through: usize,
}

fn dropped_while_alike<'v>(
    held: &'v [Value],
    none_held: &[Value],
    explained: fn(&Value) -> bool,
) -> Result<Dropped<'v>, String> {
    let mut dropped = Dropped {
        lines: Vec::new(),
        found: 0,
        found_through: 0,
    };
    for (index, line) in held.iter().enumerate() {
        if dropped.found == none_held.len() {
            break;
        }
        if none_held.get(dropped.found) == Some(line) {
            dropped.found = dropped.found.saturating_add(1);
        } else if explained(line) {
            dropped.lines.push(line);
        } else {
            return Err(format!(
                "line {index} held without bound is missing for another cause: {line}"
            ));
        }
        dropped.found_through = index.saturating_add(1);
    }
    Ok(dropped)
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
    let reports_alike_but_verdict = names(held, "reported") == names(none_held, "reported")
        && names(held, "limits") == names(none_held, "limits");
    if reports_alike_but_verdict && held["verdict"] != none_held["verdict"] {
        return Err(format!("the verdict differs alone: {held} {none_held}"));
    }
    Ok(())
}

fn stopped_on_an_empty_pdf_stream(unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
    let (held, none) = (scanned(unbounded)?, scanned(none_held)?);
    let failure = none.ending["failure"].as_str().unwrap_or_default();
    let Some(stream_length) = empty_read_length(failure) else {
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
        || !is_part_of_a_pdf(stream)
    {
        return Err(format!(
            "the scan did not stop on a part of a PDF of that length: {stream}"
        ));
    }
    if let Some(outside) = after
        .iter()
        .find(|line| !is_inside_the_pdf_holding(stream, line))
    {
        return Err(format!(
            "the stop also hides what is not in that PDF: {outside}"
        ));
    }
    let lost: Vec<&Value> = std::iter::once(stream).chain(after).collect();
    report_differs_only_by(held.report, none.report, &lost)
}

fn empty_read_length(failure: &str) -> Option<u64> {
    let rest = failure.strip_prefix(EMPTY_READ_START)?;
    let (_, rest) = rest.split_once(EMPTY_READ_FROM_THE_START)?;
    rest.strip_suffix(EMPTY_READ_END)?.parse().ok()
}

fn ancestors(line: &Value) -> &[Value] {
    line["ancestors"].as_array().map_or(&[], Vec::as_slice)
}

fn is_vba_project_text(line: &Value) -> bool {
    line["kind"] == "Script" && line["within"] == "Ole2"
}

fn is_part_of_a_pdf(line: &Value) -> bool {
    ancestors(line)
        .first()
        .is_some_and(|nearest| nearest == "Pdf")
}

fn is_a_fact_of_a_pdf(line: &Value) -> bool {
    line["within"] == "Pdf" && line["sight"] == "fact"
}

fn is_from_a_pdf_object_stream(line: &Value) -> bool {
    is_part_of_a_pdf(line) || is_a_fact_of_a_pdf(line)
}

fn is_inside_the_pdf_holding(part: &Value, line: &Value) -> bool {
    let holding_the_pdf = ancestors(part).get(1..).unwrap_or_default();
    let is_the_pdf_itself = line["within"] == "Pdf" && ancestors(line) == holding_the_pdf;
    is_the_pdf_itself || ancestors(line).ends_with(ancestors(part))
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

    fn matched(depth: u32, ancestors: &[&str], within: &str, sha256: &str) -> Value {
        json!({ "depth": depth, "ancestors": ancestors, "within": within, "kind": within, "sight": "matched", "matched_as": within, "length": 7, "sha256": sha256 })
    }

    fn ended(mut seen: Vec<Value>) -> Vec<Value> {
        seen.push(json!({ "verdict": "NothingFound", "reported": [], "limits": [] }));
        seen.push(json!({ "ending": "complete" }));
        seen
    }

    #[test]
    fn a_part_of_a_pdf_inside_a_zip_dropped_with_none_held_is_the_known_pdf_difference() {
        let zip = matched(0, &[], "Zip", "a");
        let pdf = matched(1, &["Zip"], "Pdf", "b");
        let script = matched(2, &["Pdf", "Zip"], "Untyped", "c");
        let held = ended(vec![zip.clone(), pdf.clone(), script]);
        let none_held = ended(vec![zip, pdf]);

        assert!(
            KnownDifference::PdfPartsNotHeld
                .shows_in(&held, &none_held)
                .is_ok()
        );
    }

    #[test]
    fn a_zip_member_inside_a_pdf_attachment_dropped_with_none_held_is_not_the_known_pdf_difference()
    {
        let pdf = matched(0, &[], "Pdf", "a");
        let attachment = matched(1, &["Pdf"], "Zip", "b");
        let member = matched(2, &["Zip", "Pdf"], "Untyped", "c");
        let held = ended(vec![pdf.clone(), attachment.clone(), member]);
        let none_held = ended(vec![pdf, attachment]);

        assert!(
            KnownDifference::PdfPartsNotHeld
                .shows_in(&held, &none_held)
                .is_err()
        );
    }
}
