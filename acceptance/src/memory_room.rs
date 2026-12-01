use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::ole2_document::{Node, ole2_document};
use crate::scan_speed::benchmark_slices;
use crate::vba_project::{Module, compressed, dir_stream, minimal_vba_project_stream};
use crate::{Outcome, pinned_databases, release_binaries, run, write_file};

pub const UNBOUNDED_ROOM: &str = "unbounded";
pub const NO_ROOM: &str = "0";

const MEBIBYTE: usize = 1024 * 1024;
const PAST_THE_OBJECT_STREAMS_HELD: usize = 9 * MEBIBYTE;
const MODULE_SOURCE: &[u8] = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";

const PRODUCERS_ONLY: &str = "https://github.com/debar-security/debar/issues/92";
const PDF_STREAM_REGENERATED_EMPTY: &str = "https://github.com/debar-security/debar/issues/97";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownDifference {
    VbaProjectPastTheRoom,
    PdfObjectStreamPastEightMebibytes,
    PdfScriptPastTheRoom,
    PdfStreamRegeneratedEmpty,
}

impl KnownDifference {
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::VbaProjectPastTheRoom => {
                "audit A1 and A6: an OLE2 dir stream or module source past the room gives no project text"
            }
            Self::PdfObjectStreamPastEightMebibytes => {
                "audit A2 and A5: a PDF object stream decoding past 8 MiB is held only when the room fits it, and its stream reads as empty when regenerated"
            }
            Self::PdfScriptPastTheRoom => {
                "audit A5: a PDF script or object-stream object past the room is dropped"
            }
            Self::PdfStreamRegeneratedEmpty => {
                "a PDF stream decoded past the room reads as empty when regenerated, and the scan stops"
            }
        }
    }

    #[must_use]
    pub const fn issues(self) -> &'static [&'static str] {
        match self {
            Self::VbaProjectPastTheRoom | Self::PdfScriptPastTheRoom => &[PRODUCERS_ONLY],
            Self::PdfObjectStreamPastEightMebibytes => {
                &[PRODUCERS_ONLY, PDF_STREAM_REGENERATED_EMPTY]
            }
            Self::PdfStreamRegeneratedEmpty => &[PDF_STREAM_REGENERATED_EMPTY],
        }
    }
}

pub struct CorpusFile {
    pub path: PathBuf,
    pub known_difference: Option<KnownDifference>,
}

pub fn room_corpus(into: &Path) -> Outcome<Vec<CorpusFile>> {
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
            Some(KnownDifference::VbaProjectPastTheRoom),
        ),
        (
            "large-object-stream.pdf",
            pdf_with_a_large_object_stream()?,
            Some(KnownDifference::PdfObjectStreamPastEightMebibytes),
        ),
        (
            "script.pdf",
            pdf_with_a_script(),
            Some(KnownDifference::PdfScriptPastTheRoom),
        ),
        (
            "large-stream.pdf",
            pdf_with_a_large_stream()?,
            Some(KnownDifference::PdfStreamRegeneratedEmpty),
        ),
    ];
    for (name, contents, known_difference) in built_files {
        let path = built.join(name);
        write_file(&path, &contents)?;
        corpus.push(CorpusFile {
            path,
            known_difference,
        });
    }
    Ok(corpus)
}

pub fn matched_content(image: &Path, input: &Path, room: &str) -> Outcome<Vec<String>> {
    let output = run(Command::new(&release_binaries()?.debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg("--produced-bytes-room")
        .arg(room)
        .arg(input))?;
    Ok(String::from_utf8_lossy(&output)
        .lines()
        .map(str::to_owned)
        .collect())
}

#[must_use]
pub fn first_difference(unbounded: &[String], no_room: &[String]) -> Option<String> {
    let longest = unbounded.len().max(no_room.len());
    (0..longest).find_map(|index| {
        let here = unbounded.get(index);
        let there = no_room.get(index);
        (here != there).then(|| {
            format!(
                "line {index}: unbounded room {}, no room {}",
                here.map_or("nothing", String::as_str),
                there.map_or("nothing", String::as_str)
            )
        })
    })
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
