#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::vba_project::{Module, compressed, dir_stream, minimal_vba_project_stream};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const OBJECT_BODY: &[u8] = b"HELDOBJECTBODY";
const STREAM_SCRIPT_BODY: &[u8] = b"HELDSTREAMSCRIPTBODY";
const DOCUMENT_SCRIPT_BODY: &[u8] = b"HELDDOCUMENTSCRIPTBODY";
const MODULE_BODY: &[u8] = b"heldmodulebodytext";
const MIB: usize = 1 << 20;
const ARCHIVE_DECODED_BYTES: usize = 20 * MIB;
const PDF_BYTES: usize = 13 * MIB;
const LARGER_THAN_THE_ROOM_LEFT_IN_THE_PDF: usize = 3 * MIB + MIB / 2;
const OLE2_FILLER_BYTES: usize = 5 * MIB;
const LARGER_THAN_THE_ROOM_LEFT_IN_THE_OLE2_DOCUMENT: usize = 10 * MIB + MIB / 2;

fn databases(test: &str) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let bodies: String = [
        ("Test.HeldObject", OBJECT_BODY),
        ("Test.HeldStreamScript", STREAM_SCRIPT_BODY),
        ("Test.HeldDocumentScript", DOCUMENT_SCRIPT_BODY),
        ("Test.HeldModule", MODULE_BODY),
    ]
    .iter()
    .map(|(name, body)| [name, ":0:*:", lowercase_hex(body).as_str(), "\n"].concat())
    .collect();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", bodies.as_str())] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8]) -> Vec<Value> {
    let input = directory.join("input.tar.gz");
    write_file(&input, contents).unwrap();
    comparison_report_objects(image, &["--every-match"], &input, directory).unwrap()
}

fn text_of(length: usize, body: &[u8], line: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(length);
    while text.len() + line.len() + body.len() < length {
        text.extend_from_slice(line);
    }
    text.extend_from_slice(body);
    text.extend(line.iter().cycle().take(length - text.len()));
    text
}

fn gzip_of_a_tar_decoding_past_the_held_room(member_name: &str, member: &[u8]) -> Vec<u8> {
    let filler_bytes = ARCHIVE_DECODED_BYTES - member.len();
    let filler = text_of(filler_bytes, b"", b"filler member, line after line.\n");
    let archive = tar_archive(&[
        Entry::file(member_name, member),
        Entry::file("filler", &filler),
    ]);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::none());
    encoder.write_all(&archive).unwrap();
    encoder.finish().unwrap()
}

fn pdf(objects: &[Vec<u8>], length: usize) -> Vec<u8> {
    let mut document = b"%PDF-1.4\n".to_vec();
    for (number, object) in (1..).zip(objects) {
        document.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
        document.extend_from_slice(object);
        document.extend_from_slice(b"\nendobj\n");
    }
    let trailer = b"trailer\n<< /Root 1 0 R >>\n%%EOF\n";
    let filler = length - document.len() - trailer.len();
    document.extend(b"% filler comment line\n".iter().cycle().take(filler));
    document.extend_from_slice(trailer);
    document
}

fn raw_stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    [
        format!("<< {dictionary} /Length {}>>\nstream\n", data.len()).as_bytes(),
        data,
        b"\nendstream",
    ]
    .concat()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn the_object_holding<'v>(found: &'v [Value], kind: &str) -> &'v Value {
    found.iter().find(|object| object["type"] == kind).unwrap()
}

fn below<'v>(found: &'v [Value], ancestor: &Value) -> Vec<&'v Value> {
    let mut ids = vec![ancestor["id"].clone()];
    let mut descendants = Vec::new();
    while let Some(id) = ids.pop() {
        for object in found.iter().filter(|object| object["parent"] == id) {
            ids.push(object["id"].clone());
            descendants.push(object);
        }
    }
    descendants
}

fn detected_as<'v>(objects: &[&'v Value], name: &str) -> Vec<&'v Value> {
    let name = format!("{name}.UNOFFICIAL");
    objects
        .iter()
        .copied()
        .filter(|object| detections(object).contains(&name))
        .collect()
}

#[test]
fn a_pdf_held_from_a_large_archive_still_scans_objects_and_scripts_larger_than_the_room_it_leaves()
{
    let (directory, compiled) = databases("held-pdf-past-the-room");
    let script = text_of(
        LARGER_THAN_THE_ROOM_LEFT_IN_THE_PDF,
        STREAM_SCRIPT_BODY,
        b"var words = 'more words';\n",
    );
    let in_stream_script = [b"<< /S /JavaScript /JS (".as_slice(), &script, b") >>"].concat();
    let in_stream_object = [
        b"<< /S /Launch /Filler (".as_slice(),
        &text_of(
            LARGER_THAN_THE_ROOM_LEFT_IN_THE_PDF,
            OBJECT_BODY,
            b"more filler words\n",
        ),
        b") >>",
    ]
    .concat();
    let pairs = format!("7 0 8 {} ", in_stream_script.len());
    let object_stream = [pairs.as_bytes(), &in_stream_script, &in_stream_object].concat();
    let document_script = text_of(
        LARGER_THAN_THE_ROOM_LEFT_IN_THE_PDF,
        DOCUMENT_SCRIPT_BODY,
        b"var other = 'other words';\n",
    );
    let document = pdf(
        &[
            b"<< /Type /Catalog >>".to_vec(),
            raw_stream(
                &format!("/Type/ObjStm /N 2 /First {}", pairs.len()),
                &object_stream,
            ),
            [
                b"<< /S /JavaScript /JS (".as_slice(),
                &document_script,
                b") >>",
            ]
            .concat(),
        ],
        PDF_BYTES,
    );

    let found = objects(
        &directory,
        &compiled.image,
        &gzip_of_a_tar_decoding_past_the_held_room("document.pdf", &document),
    );

    let inside = below(&found, the_object_holding(&found, "CL_TYPE_PDF"));
    let objects_found = detected_as(&inside, "Test.HeldObject");
    assert_eq!(objects_found.len(), 2, "the object stream and its object");
    assert!(
        objects_found
            .iter()
            .any(|object| object["sha256"] == sha256(&in_stream_object)),
        "{objects_found:?}"
    );
    assert_eq!(
        detected_as(&inside, "Test.HeldStreamScript").len(),
        2,
        "the object stream and its script"
    );
    assert_eq!(detected_as(&inside, "Test.HeldDocumentScript").len(), 1);
}

#[test]
fn an_ole2_document_held_from_a_large_archive_still_scans_project_text_larger_than_the_room_it_leaves()
 {
    let (directory, compiled) = databases("held-ole2-past-the-room");
    let source = text_of(
        LARGER_THAN_THE_ROOM_LEFT_IN_THE_OLE2_DOCUMENT,
        MODULE_BODY,
        b"sub filler()\r\n' more words in a comment\r\nend sub\r\n",
    );
    let module = Module {
        name: "Module1".to_owned(),
        source: source.clone(),
    };
    let document = ole2_document(&[
        Node::stream(
            "Filler",
            &text_of(OLE2_FILLER_BYTES, b"", b"filler stream words\n"),
        ),
        Node::storage(
            "VBA",
            vec![
                Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
                Node::stream("dir", &compressed(&dir_stream("VBAProject", &[module]))),
                Node::stream("Module1", &compressed(&source)),
            ],
        ),
    ]);

    let found = objects(
        &directory,
        &compiled.image,
        &gzip_of_a_tar_decoding_past_the_held_room("document.doc", &document),
    );

    let document = the_object_holding(&found, "CL_TYPE_MSOLE2");
    let project_texts_matched = detections(document)
        .iter()
        .filter(|name| name.as_str() == "Test.HeldModule.UNOFFICIAL")
        .count();
    assert_eq!(
        project_texts_matched, 2,
        "a view's detection is reported on its document, once for each folder above the project"
    );
}
