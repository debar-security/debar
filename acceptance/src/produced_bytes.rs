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
use crate::{Outcome, pinned_databases, release_binaries, run, write_file};

pub const UNBOUNDED: &str = "unbounded";
pub const NONE_HELD: &str = "0";

const MEBIBYTE: usize = 1024 * 1024;
const PAST_THE_OBJECT_STREAMS_HELD: usize = 9 * MEBIBYTE;
const MODULE_SOURCE: &[u8] = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";
const PRODUCERS_ONLY: &str = "https://github.com/debar-security/debar/issues/92";
const PDF_STREAM_PRODUCED_AGAIN_EMPTY: &str = "https://github.com/debar-security/debar/issues/97";
const EMPTY_READ_START: &str = "a read of ";
const EMPTY_READ_END: &str = " bytes of the object";
const EMPTY_READ_FROM_THE_START: &str = " bytes at 0 reaches beyond the ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownDifference {
    VbaProjectTextNotHeld,
    PdfPartsNotHeld,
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
            Self::PdfStreamProducedAgainEmpty => {
                "a PDF stream produced again past what is held reads as empty and the scan stops (this also hides audit A2)"
            }
        }
    }

    #[must_use]
    pub const fn issue(self) -> &'static str {
        match self {
            Self::VbaProjectTextNotHeld | Self::PdfPartsNotHeld => PRODUCERS_ONLY,
            Self::PdfStreamProducedAgainEmpty => PDF_STREAM_PRODUCED_AGAIN_EMPTY,
        }
    }

    pub fn shows_in(self, unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
        match self {
            Self::VbaProjectTextNotHeld => only_dropped(unbounded, none_held, is_vba_project_text),
            Self::PdfPartsNotHeld => only_dropped(unbounded, none_held, is_part_of_a_pdf),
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
    let built_files = [
        (
            "vba-project.doc",
            vba_document(),
            KnownDifference::VbaProjectTextNotHeld,
        ),
        (
            "script.pdf",
            pdf_with_a_script(),
            KnownDifference::PdfPartsNotHeld,
        ),
        (
            "large-object-stream.pdf",
            pdf_with_a_large_object_stream()?,
            KnownDifference::PdfStreamProducedAgainEmpty,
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

fn only_dropped(
    unbounded: &[Value],
    none_held: &[Value],
    explained: fn(&Value) -> bool,
) -> Result<(), String> {
    let mut still_to_find = none_held.iter().peekable();
    let mut dropped = 0usize;
    for (index, line) in unbounded.iter().enumerate() {
        if still_to_find.peek() == Some(&line) {
            still_to_find.next();
        } else if explained(line) {
            dropped = dropped.saturating_add(1);
        } else {
            return Err(format!(
                "line {index} held without bound is missing for another cause: {line}"
            ));
        }
    }
    if let Some(left) = still_to_find.next() {
        return Err(format!("seen only with none held: {left}"));
    }
    if dropped == 0 {
        return Err("nothing differs".to_owned());
    }
    Ok(())
}

fn stopped_on_an_empty_pdf_stream(unbounded: &[Value], none_held: &[Value]) -> Result<(), String> {
    let [before @ .., unreadable, ending] = none_held else {
        return Err("too little was seen with none held".to_owned());
    };
    let failure = ending["failure"].as_str().unwrap_or_default();
    let empty_read = ending["ending"] == "incomplete"
        && failure.starts_with(EMPTY_READ_START)
        && failure.contains(EMPTY_READ_FROM_THE_START)
        && failure.ends_with(EMPTY_READ_END);
    if !empty_read
        || unreadable["unreadable"].as_str() != Some(failure)
        || !is_inside_a_pdf(unreadable)
    {
        return Err(format!(
            "the scan with none held ended otherwise: {unreadable} {ending}"
        ));
    }
    if unbounded
        .last()
        .is_none_or(|last| last["ending"] != "complete")
    {
        return Err("the scan held without bound did not complete".to_owned());
    }
    let stopped_at = before.len();
    let counterpart = unbounded
        .get(stopped_at)
        .ok_or("no counterpart held without bound")?;
    let same_place = [
        "depth",
        "ancestors",
        "within",
        "kind",
        "sight",
        "matched_as",
        "length",
    ]
    .iter()
    .all(|field| counterpart[field] == unreadable[field]);
    if unbounded.get(..stopped_at) != Some(before) || !same_place {
        return Err(format!(
            "the scans part before the empty stream: {counterpart}"
        ));
    }
    let after = unbounded
        .get(stopped_at.saturating_add(1)..)
        .unwrap_or_default();
    let (ending_held, rest) = after.split_last().ok_or("no ending held without bound")?;
    if let Some(other) = rest.iter().find(|line| !is_inside_a_pdf(line)) {
        return Err(format!(
            "the stop also hides what is not inside the PDF: {other} {ending_held}"
        ));
    }
    Ok(())
}

fn is_vba_project_text(line: &Value) -> bool {
    line["kind"] == "Script" && line["within"] == "Ole2"
}

fn is_part_of_a_pdf(line: &Value) -> bool {
    line["ancestors"]
        .as_array()
        .and_then(|ancestors| ancestors.last())
        .is_some_and(|nearest| nearest == "Pdf")
}

fn is_inside_a_pdf(line: &Value) -> bool {
    line["within"] == "Pdf" || is_part_of_a_pdf(line)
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

fn pdf_with_a_large_object_stream() -> Outcome<Vec<u8>> {
    let object = b"<</S/JavaScript/JS(app.alert\\(1\\))>>";
    let header = b"2 0 ";
    let mut decoded = header.to_vec();
    decoded.extend_from_slice(object);
    decoded.resize(PAST_THE_OBJECT_STREAMS_HELD, b' ');
    let dictionary = format!("/Type/ObjStm/N 1/First {}", header.len());
    pdf_with_one_flate_stream(&dictionary, &decoded)
}

fn pdf_with_a_large_stream() -> Outcome<Vec<u8>> {
    let text = b"some text of a page ".repeat(MEBIBYTE / 20);
    pdf_with_one_flate_stream("", &text)
}

fn pdf_with_one_flate_stream(dictionary: &str, decoded: &[u8]) -> Outcome<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(decoded)?;
    let stream = encoder.finish()?;
    let mut document = b"%PDF-1.5\n1 0 obj\n".to_vec();
    document.extend_from_slice(
        format!(
            "<<{dictionary}/Filter/FlateDecode/Length {}>>\nstream\n",
            stream.len()
        )
        .as_bytes(),
    );
    document.extend_from_slice(&stream);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF\n");
    Ok(document)
}

fn pdf_with_a_script() -> Vec<u8> {
    b"%PDF-1.4\n\
1 0 obj\n<</Type/Catalog/OpenAction 2 0 R>>\nendobj\n\
2 0 obj\n<</S/JavaScript/JS(app.alert\\('a script of the document'\\))>>\nendobj\n\
trailer\n<</Root 1 0 R>>\n%%EOF\n"
        .to_vec()
}
