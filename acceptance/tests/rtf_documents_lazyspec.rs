#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::process::Command;

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::produced_bytes::seen_by_signatures;
use acceptance::rtf_document::{
    embedding, hex, ole1_header, ole1_object, package, package_declaring,
};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:7b5c7274:RTF:CL_TYPE_ANY:CL_TYPE_RTF
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const IN_RTF: &str =
    "Test.InRtf;Engine:51-255,Container:CL_TYPE_RTF,Target:0;0;4d454d424552424f4459\n";
const BLOCK: usize = 8192;

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    databases_typing_with(test, FILE_TYPES)
}

fn databases_typing_with(
    test: &str,
    file_types: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    databases_holding(test, &[("types.ftm", file_types)])
}

fn databases_holding(
    test: &str,
    more: &[(&str, &str)],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![
        ("types.ftm", FILE_TYPES),
        ("local.ndb", BODIES),
        ("local.ldb", IN_RTF),
    ];
    for &(name, contents) in more {
        files.retain(|&(already, _)| already != name);
        files.push((name, contents));
    }
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8]) -> Vec<Value> {
    objects_with(directory, image, contents, &[])
}

fn objects_with(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn limits_of(object: &Value) -> Vec<String> {
    let mut limits: Vec<String> = object["limits"].as_array().map_or_else(Vec::new, |limits| {
        limits
            .iter()
            .filter_map(|limit| limit.as_str().map(str::to_owned))
            .collect()
    });
    limits.sort();
    limits.dedup();
    limits
}

fn found_with_limits(
    directory: &Path,
    image: &Path,
    contents: &[u8],
) -> (Vec<String>, Vec<String>) {
    let found = objects(directory, image, contents);
    let hashes = children(&found)
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect();
    (hashes, limits_of(&found[0]))
}

fn children(found: &[Value]) -> Vec<&Value> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect()
}

fn child_hashes(directory: &Path, image: &Path, contents: &[u8]) -> Vec<String> {
    let found = objects(directory, image, contents);
    children(&found)
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn text_holding(body: &[u8], tag: &str, length: usize) -> Vec<u8> {
    let mut text = [
        format!("plain text of {tag} .... ").as_bytes(),
        body,
        b" ....\n".as_slice(),
    ]
    .concat();
    let mut filler = b"more plain text, line after line.\n".iter().cycle();
    while text.len() < length {
        text.push(*filler.next().unwrap());
    }
    text
}

fn packaged(payload: &[u8]) -> Vec<u8> {
    ole1_object(b"Package\0", &package("payload.txt", payload))
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names.dedup();
    names
}

#[test]
fn an_rtf_documents_embedded_objects_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str =
        "An RTF Document's Embedded Objects Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("rtf-embedded-objects");
    let payload = text_holding(b"MEMBERBODY", "a packaged file", 300);
    let inner = text_holding(b"INNERBODYTEXT", "a stream", 600);
    let document = ole2_document(&[Node::stream("Contents", &inner)]);
    let rtf = [
        embedding(&hex(&packaged(&payload))),
        embedding(&hex(&ole1_object(b"Word.Document.8\0", &document))),
    ]
    .concat();

    let found = objects(&directory, &compiled.image, &rtf);

    assert_eq!(found[0]["type"], "CL_TYPE_RTF", "{REQUIREMENT}");
    let embedded = children(&found);
    let hashes: Vec<&str> = embedded
        .iter()
        .map(|object| object["sha256"].as_str().unwrap())
        .collect();
    assert_eq!(
        hashes,
        [sha256(&payload), sha256(&document)],
        "{REQUIREMENT}"
    );
    for object in &embedded {
        assert_eq!(object["depth"], 1, "{REQUIREMENT}");
    }
    assert_eq!(embedded[1]["type"], "CL_TYPE_MSOLE2", "{REQUIREMENT}");
    assert_eq!(
        distinct(embedded[0]),
        ["Test.InRtf.UNOFFICIAL", "Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let streams = children_of(&found, &embedded[1]["id"]);
    assert_eq!(streams.len(), 1, "{REQUIREMENT}");
    assert_eq!(
        distinct(streams[0]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    let holding_no_file = [b"\x02\x00".as_slice(), b"a label with no end"].concat();
    let found = objects(
        &directory,
        &compiled.image,
        &embedding(&hex(&ole1_object(b"Package\0", &holding_no_file))),
    );
    assert!(
        children(&found).is_empty(),
        "{REQUIREMENT}: a packaged object holding no file"
    );
    assert_eq!(limits_of(&found[0]), ["damaged-structure"], "{REQUIREMENT}");

    let matching_nothing = text_holding(b"nothing", "a file in another class", 300);
    let in_another_class = embedding(&hex(&ole1_object(
        b"Equation.3\0",
        &package("payload.txt", &matching_nothing),
    )));
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &in_another_class),
        (
            vec![sha256(&matching_nothing)],
            vec!["not-built".to_owned()]
        ),
        "{REQUIREMENT}: native data of another class is read as a package, and named as not read as itself"
    );
    assert_eq!(
        native_verdict(&directory, &compiled.image, &in_another_class),
        (json!("NotWhollyScanned"), json!(["NotBuilt"])),
        "{REQUIREMENT}"
    );

    let mut shifted = b" ".to_vec();
    shifted.extend_from_slice(&embedding(&hex(&packaged(&payload))));
    let found = objects(&directory, &compiled.image, &shifted);
    assert!(
        found
            .iter()
            .all(|object| object["sha256"] != sha256(&payload).as_str()),
        "{REQUIREMENT}"
    );

    bytes_past_the_declared_size_leave_the_kind_alone(&directory, &compiled.image, REQUIREMENT);
    content_outside_object_data_is_named(&directory, &compiled.image, REQUIREMENT);
    a_document_not_opened_is_named(&object_data_holding_nothing(), REQUIREMENT);

    let (directory, compiled) = databases_typing_with(
        "rtf-typed-past-its-signature",
        "0:1:7b5c7274:RTF after a space:CL_TYPE_ANY:CL_TYPE_RTF\n",
    );
    let found = objects(&directory, &compiled.image, &shifted);
    assert_eq!(found[0]["type"], "CL_TYPE_RTF", "{REQUIREMENT}");
    assert!(
        children(&found).is_empty(),
        "{REQUIREMENT}: an RTF typed without its signature at the start is not opened"
    );
}

fn native_result(directory: &Path, image: &Path, rtf: &[u8]) -> (Value, Vec<Value>) {
    let input = directory.join("native-result-input");
    write_file(&input, rtf).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg(&input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let not_scanned = record["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] == "not-scanned" && finding.get("what").is_some())
        .map(|finding| finding["what"].clone())
        .collect();
    (record["verdict"].clone(), not_scanned)
}

fn object_data_holding_nothing() -> String {
    hex(&packaged(&text_holding(
        b"nothing",
        "a file in object data",
        300,
    )))
}

fn a_document_not_opened_is_named(object_data: &str, requirement: &str) {
    let (directory, compiled) = databases_holding(
        "rtf-reading-switched-off",
        &[("daily.cfg", "DOCUMENT:0x7FD\n")],
    );
    assert_eq!(
        native_result(&directory, &compiled.image, &embedding(object_data)),
        (json!("incomplete"), vec![json!("rtf-document")]),
        "{requirement}: databases that switch RTF reading off"
    );
}

const DESTINATIONS_LEFT_UNEXTRACTED: [&str; 11] = [
    "\\pict\\pngblip",
    "\\bin4",
    "\\*\\datastore",
    "\\result",
    "\\*\\datafield",
    "\\*\\fontemb",
    "\\*\\fontfile",
    "\\*\\themedata",
    "\\*\\colorschememapping",
    "\\*\\objalias",
    "\\*\\objsect",
];

fn content_outside_object_data_is_named(directory: &Path, image: &Path, requirement: &str) {
    let matching_nothing = text_holding(b"nothing", "a file in object data", 300);
    let object_data = hex(&packaged(&matching_nothing));
    let holding_a_form_field = embedding(&format!(
        "{object_data}}}}}{{\\field{{\\*\\fldinst {{\\*\\datafield 0000000000000000}}}}"
    ));
    assert_eq!(
        native_result(directory, image, &holding_a_form_field),
        (
            json!("incomplete"),
            vec![json!("rtf-content-outside-object-data")]
        ),
        "{requirement}: a document holding a form field's data in \\datafield"
    );
    for destination in DESTINATIONS_LEFT_UNEXTRACTED {
        let holding_it = embedding(&format!("{object_data}}}}}{{{destination} 41424344"));
        assert_eq!(
            native_result(directory, image, &holding_it),
            (
                json!("incomplete"),
                vec![json!("rtf-content-outside-object-data")]
            ),
            "{requirement}: a document holding {destination}"
        );
    }
    assert_eq!(
        native_result(directory, image, &embedding(&object_data)),
        (json!("clean"), vec![]),
        "{requirement}: a document holding only object data"
    );
    for object_data_not_started in [
        "{\\rtf1{\\*\\objdata 41424344}}",
        "{\\rtf1{\\object{\\*\\objdata\n41424344}}}",
        "{\\rtf1{\\object{\\*\\objdata0 41424344}}}",
    ] {
        assert_eq!(
            native_result(directory, image, object_data_not_started.as_bytes()),
            (
                json!("incomplete"),
                vec![json!("rtf-content-outside-object-data")]
            ),
            "{requirement}: {object_data_not_started:?}, whose hex is not read as object data"
        );
    }
    let (first_half, second_half) = object_data.split_at(object_data.len() / 2);
    assert_eq!(
        native_result(
            directory,
            image,
            &embedding(&format!("{first_half}{{\\pict 41}}{second_half}"))
        ),
        (json!("clean"), vec![]),
        "{requirement}: a picture group inside object data is inside it"
    );
    assert_eq!(
        native_result(
            directory,
            image,
            &embedding(&format!("{first_half}\\bin0 {second_half}"))
        ),
        (json!("clean"), vec![]),
        "{requirement}: a binary run interrupting object data is inside it"
    );
}

fn bytes_past_the_declared_size_leave_the_kind_alone(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let one_native_byte = hex(&ole1_object(b"Package\0", &[0xd0]));
    for past_the_declared_size in ["cf", "00"] {
        let rtf = embedding(&format!("{one_native_byte}{past_the_declared_size}"));
        assert_eq!(
            found_with_limits(directory, image, &rtf),
            (vec![], vec!["damaged-structure".to_owned()]),
            "{requirement}: a package of one native byte followed by {past_the_declared_size}"
        );
        assert_eq!(
            native_verdict(directory, image, &rtf),
            (json!("NotWhollyScanned"), json!(["DamagedStructure"])),
            "{requirement}: a package of one native byte followed by {past_the_declared_size}"
        );
    }
}

fn native_verdict(directory: &Path, image: &Path, rtf: &[u8]) -> (Value, Value) {
    let input = directory.join("native-input");
    write_file(&input, rtf).unwrap();
    let seen = seen_by_signatures(image, &input, "1MiB").unwrap();
    let report = &seen[seen.len() - 2];
    (report["verdict"].clone(), report["limits"].clone())
}

fn children_of<'v>(found: &'v [Value], parent: &Value) -> Vec<&'v Value> {
    found
        .iter()
        .filter(|object| object["parent"] == *parent)
        .collect()
}

fn a_word_dropped_by_its_parameter_is_named(directory: &Path, image: &Path, requirement: &str) {
    let dropped_by_its_parameter = format!(
        "{{\\rtf1{{\\object9999999999999999999{{\\*\\objdata {}}}}}}}",
        hex(&packaged(&text_holding(
            b"nothing",
            "after a dropped word",
            300
        )))
    );
    assert_eq!(
        found_with_limits(directory, image, dropped_by_its_parameter.as_bytes()),
        (vec![], vec!["damaged-structure".to_owned()]),
        "{requirement}: a word dropped by an overflowing parameter"
    );
    assert_eq!(
        native_verdict(directory, image, dropped_by_its_parameter.as_bytes()),
        (json!("NotWhollyScanned"), json!(["DamagedStructure"])),
        "{requirement}: a word dropped by an overflowing parameter"
    );
}

fn a_word_ends_object_data_only_after_text(
    directory: &Path,
    image: &Path,
    data: &str,
    child: &[String],
    requirement: &str,
) {
    assert_eq!(
        child_hashes(
            directory,
            image,
            format!("{{\\rtf1{{\\object{{\\*\\objdata \\object0 {data}}}}}}}").as_bytes()
        ),
        child,
        "{requirement}: a word before any text leaves object data on"
    );
    assert!(
        child_hashes(
            directory,
            image,
            format!("{{\\rtf1{{\\object{{\\*\\objdata x\\object0 {data}}}}}}}").as_bytes()
        )
        .is_empty(),
        "{requirement}: a word after text ends the object data of its group"
    );
}

#[test]
fn rtf_object_data_starts_only_where_the_reference_starts_it() {
    const REQUIREMENT: &str = "RTF Object Data Starts Only Where The Reference Starts It";
    let (directory, compiled) = databases("rtf-object-data-starts");
    let payload = text_holding(b"MEMBERBODY", "a packaged file", 300);
    let data = hex(&packaged(&payload));
    let found_in = |rtf: String| child_hashes(&directory, &compiled.image, rtf.as_bytes());
    let child = vec![sha256(&payload)];

    assert_eq!(
        found_in(format!("{{\\rtf1{{\\object0{{\\*\\objdata {data}}}}}}}")),
        child,
        "{REQUIREMENT}"
    );
    assert_eq!(
        found_in(format!("{{\\rtf1{{\\OBJECT\\ObjData {data}}}}}")),
        child,
        "{REQUIREMENT}"
    );
    assert_eq!(
        found_in(format!("{{\\rtf1{{\\object}}{{\\*\\objdata {data}}}}}")),
        child,
        "{REQUIREMENT}"
    );
    assert_eq!(
        found_in(format!("{{\\rtf1{{\\object{{\\*\\objdata  {data}}}}}}}")),
        child,
        "{REQUIREMENT}: the first of two spaces ends the word, and the second is skipped"
    );
    a_word_ends_object_data_only_after_text(
        &directory,
        &compiled.image,
        &data,
        &child,
        REQUIREMENT,
    );
    for without_a_start in [
        format!("{{\\rtf1{{\\object{{\\*\\objdata\n{data}}}}}}}"),
        format!("{{\\rtf1{{\\object{{\\*\\objdata0 {data}}}}}}}"),
        format!("{{\\rtf1{{\\object {{\\*\\objdata {data}}}}}}}"),
        format!("{{\\rtf1{{\\objectx{{\\*\\objdata {data}}}}}}}"),
        format!("{{\\rtf1{{\\*\\objdata {data}}}}}"),
        format!("{{\\rtf1{{\\object}}}}}}{{\\*\\objdata {data}}}"),
    ] {
        assert!(found_in(without_a_start).is_empty(), "{REQUIREMENT}");
    }

    a_word_dropped_by_its_parameter_is_named(&directory, &compiled.image, REQUIREMENT);

    let matching_nothing = text_holding(b"nothing", "before an over-long word", 300);
    let over_long_word = embedding(&format!(
        "{}\\{}0",
        hex(&packaged(&matching_nothing)),
        "x".repeat(33)
    ));
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &over_long_word),
        (
            vec![sha256(&matching_nothing)],
            vec!["damaged-structure".to_owned()]
        ),
        "{REQUIREMENT}: a control word of 33 letters is dropped at its 32nd and named"
    );
    assert_eq!(
        native_verdict(&directory, &compiled.image, &over_long_word),
        (json!("NotWhollyScanned"), json!(["DamagedStructure"])),
        "{REQUIREMENT}: a control word of 33 letters"
    );
    let package_hex = hex(&packaged(&matching_nothing));
    let (front, back) = package_hex.split_at(package_hex.len() / 4 * 2);
    let over_long_word_inside_the_hex = embedding(&format!("{front}\\{}1{back}", "x".repeat(33)));
    let (_, limits) =
        found_with_limits(&directory, &compiled.image, &over_long_word_inside_the_hex);
    assert!(
        limits.contains(&"damaged-structure".to_owned()),
        "{REQUIREMENT}: a control word of 33 letters and a digit inside the hex: {limits:?}"
    );
    assert_eq!(
        native_verdict(&directory, &compiled.image, &over_long_word_inside_the_hex).0,
        json!("NotWhollyScanned"),
        "{REQUIREMENT}: a control word of 33 letters and a digit inside the hex"
    );

    for (after_the_32nd_letter, limits) in [
        (" ", vec![]),
        ("\\par ", vec![]),
        ("0", vec!["damaged-structure".to_owned()]),
        ("-", vec!["damaged-structure".to_owned()]),
    ] {
        let a_word_of_32_letters = embedding(&format!(
            "{}\\{}{after_the_32nd_letter}",
            hex(&packaged(&matching_nothing)),
            "x".repeat(32)
        ));
        assert_eq!(
            found_with_limits(&directory, &compiled.image, &a_word_of_32_letters),
            (vec![sha256(&matching_nothing)], limits),
            "{REQUIREMENT}: a control word of 32 letters followed by {after_the_32nd_letter:?}"
        );
    }
}

#[test]
fn rtf_object_data_is_read_through_whatever_interrupts_its_hex() {
    const REQUIREMENT: &str = "RTF Object Data Is Read Through Whatever Interrupts Its Hex";
    let (directory, compiled) = databases("rtf-object-data-interrupted");
    let payload = text_holding(b"MEMBERBODY", "a packaged file", 300);
    let second = text_holding(b"INNERBODYTEXT", "a second packaged file", 400);
    let data = hex(&packaged(&payload)).to_uppercase();
    let (header, body) = data.split_at(200);
    let interrupted = format!(
        "{header}{}zz\r\n g{}\\'{}{{\\foo 4142434445}}{}\\par {}",
        &body[..1],
        &body[1..2],
        &body[2..4],
        &body[4..44],
        &body[44..],
    );

    assert_eq!(
        child_hashes(&directory, &compiled.image, &embedding(&interrupted)),
        [sha256(&payload)],
        "{REQUIREMENT}"
    );

    let outer = hex(&packaged(&payload));
    let nested = format!(
        "{}{{\\objdata {}}}{}",
        &outer[..600],
        hex(&packaged(&second)),
        &outer[600..]
    );
    assert_eq!(
        child_hashes(&directory, &compiled.image, &embedding(&nested)),
        [sha256(&second), sha256(&payload)],
        "{REQUIREMENT}"
    );

    let two = [packaged(&payload), packaged(&second)].concat();
    assert_eq!(
        child_hashes(&directory, &compiled.image, &embedding(&hex(&two))),
        [sha256(&payload), sha256(&second)],
        "{REQUIREMENT}"
    );
}

#[test]
fn an_rtf_object_cut_short_is_scanned_as_far_as_it_goes() {
    const REQUIREMENT: &str = "An RTF Object Cut Short Is Scanned As Far As It Goes";
    let (directory, compiled) = databases("rtf-objects-cut-short");
    let found_in = |rtf: &[u8]| child_hashes(&directory, &compiled.image, rtf);

    let compound = [
        [0xd0, 0xcf].as_slice(),
        &text_holding(b"MEMBERBODY", "compound data", 3000),
    ]
    .concat();
    let declared_beyond = u32::try_from(compound.len() * 2).unwrap();
    let cut = [
        ole1_header(b"Word.Document.8\0", declared_beyond),
        compound.clone(),
    ]
    .concat();
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &embedding(&hex(&cut))),
        (
            vec![sha256(&compound)],
            vec!["damaged-structure".to_owned()]
        ),
        "{REQUIREMENT}: an object ended before its declared size"
    );
    let whole_blocks = text_holding(b"nothing", "exactly one block", BLOCK);
    let cut_at_a_block = [ole1_header(b"Package\0", 20_000), whole_blocks.clone()].concat();
    assert_eq!(
        found_with_limits(
            &directory,
            &compiled.image,
            &embedding(&hex(&cut_at_a_block))
        ),
        (
            vec![sha256(&whole_blocks)],
            vec!["damaged-structure".to_owned()]
        ),
        "{REQUIREMENT}: an object ended before its declared size at a whole block"
    );
    assert_eq!(
        found_in(&embedding(&hex(&cut))),
        [sha256(&compound)],
        "{REQUIREMENT}"
    );
    let mut ended_by_the_file = b"{\\rtf1{\\object{\\*\\objdata ".to_vec();
    ended_by_the_file.extend_from_slice(hex(&cut).as_bytes());
    assert_eq!(
        found_in(&ended_by_the_file),
        [sha256(&compound)],
        "{REQUIREMENT}"
    );
    let ended_by_a_word = format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {}\\object\\par {}}}}}}}",
        hex(&cut),
        hex(b"ignored after the word")
    );
    assert_eq!(
        found_in(ended_by_a_word.as_bytes()),
        [sha256(&compound)],
        "{REQUIREMENT}"
    );

    let native = text_holding(b"MEMBERBODY", "native data", 10_000);
    let truncated = [ole1_header(b"Paint\0", 20_000), native.clone()].concat();
    assert_eq!(
        found_in(&embedding(&hex(&truncated))),
        [sha256(&native[..BLOCK])],
        "{REQUIREMENT}"
    );
    let short = [ole1_header(b"Paint\0", 20_000), native[..30].to_vec()].concat();
    assert!(
        found_in(&embedding(&hex(&short))).is_empty(),
        "{REQUIREMENT}"
    );

    let payload = text_holding(b"MEMBERBODY", "a long packaged file", 9_000);
    let overlong = ole1_object(
        b"Package\0",
        &package_declaring("payload.txt", &payload, 50_000),
    );
    assert_eq!(
        found_in(&embedding(&hex(&overlong))),
        [sha256(&payload[..BLOCK])],
        "{REQUIREMENT}"
    );

    let header = ole1_header(b"Package\0", 400);
    let before_the_size = &header[..header.len() - 2];
    assert!(
        found_in(&embedding(&hex(before_the_size))).is_empty(),
        "{REQUIREMENT}"
    );

    a_tail_cut_from_whole_blocks_is_not_wholly_scanned(&directory, &compiled.image, REQUIREMENT);
}

fn a_tail_cut_from_whole_blocks_is_not_wholly_scanned(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let matching_nothing = text_holding(b"nothing", "content no signature matches", 10_000);
    let cut_short_matching_nothing =
        [ole1_header(b"Package\0", 20_000), matching_nothing.clone()].concat();
    let run_past_matching_nothing = ole1_object(
        b"Package\0",
        &package_declaring("payload.txt", &matching_nothing, 50_000),
    );
    for (case, rtf) in [
        (
            "an object cut short",
            embedding(&hex(&cut_short_matching_nothing)),
        ),
        (
            "a packaged file run past its object",
            embedding(&hex(&run_past_matching_nothing)),
        ),
    ] {
        assert_eq!(
            native_verdict(directory, image, &rtf),
            (json!("NotWhollyScanned"), json!(["DamagedStructure"])),
            "{requirement}: {case} loses its tail past whole blocks, so it is not wholly scanned"
        );
    }

    let declaring_a_file_absent = embedding(&hex(&ole1_object(
        b"Package\0",
        &package_declaring("payload.txt", &[], 300),
    )));
    assert_eq!(
        found_with_limits(directory, image, &declaring_a_file_absent),
        (vec![], vec!["damaged-structure".to_owned()]),
        "{requirement}: a package ending at its length field, declaring a file"
    );
    assert_eq!(
        native_verdict(directory, image, &declaring_a_file_absent),
        (json!("NotWhollyScanned"), json!(["DamagedStructure"])),
        "{requirement}: a package ending at its length field, declaring a file"
    );
    let one_block = text_holding(b"nothing", "a whole block of a longer file", BLOCK);
    let declaring_past_a_block = embedding(&hex(&ole1_object(
        b"Package\0",
        &package_declaring("payload.txt", &one_block, 20_000),
    )));
    assert_eq!(
        found_with_limits(directory, image, &declaring_past_a_block),
        (
            vec![sha256(&one_block)],
            vec!["damaged-structure".to_owned()]
        ),
        "{requirement}: a packaged file declared past a whole block of what is there"
    );
}

#[test]
fn an_rtf_object_header_is_read_only_as_the_reference_reads_it() {
    const REQUIREMENT: &str = "An RTF Object Header Is Read Only As The Reference Reads It";
    let (directory, compiled) = databases("rtf-object-headers");
    let found_in = |rtf: &[u8]| child_hashes(&directory, &compiled.image, rtf);
    let payload = text_holding(b"MEMBERBODY", "a packaged file", 300);
    let native = package("payload.txt", &payload);

    let long_class = [b'C'; 65];
    let at_most = [b'C'; 64];
    let after_a_long_class = [ole1_object(&long_class, &native), packaged(&payload)].concat();
    assert!(
        found_in(&embedding(&hex(&after_a_long_class))).is_empty(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        found_in(&embedding(&hex(&ole1_object(&at_most, &native)))),
        [sha256(&payload)],
        "{REQUIREMENT}"
    );

    let damaged = vec!["damaged-structure".to_owned()];
    assert_eq!(
        found_with_limits(
            &directory,
            &compiled.image,
            &embedding(&hex(&after_a_long_class))
        ),
        (vec![], damaged.clone()),
        "{REQUIREMENT}"
    );

    let object = hex(&packaged(&payload));
    let class_end = 2 * (8 + 4 + b"Package\0".len());
    let split = format!(
        "{}\\par {}",
        &object[..class_end + 4],
        &object[class_end + 4..]
    );
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &embedding(&split)),
        (vec![], damaged.clone()),
        "{REQUIREMENT}"
    );
    let before = format!("{}\\par {}", &object[..class_end], &object[class_end..]);
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &embedding(&before)),
        (vec![sha256(&payload)], vec![]),
        "{REQUIREMENT}"
    );

    let opening = b"{\\rtf1 ";
    let object_start = b"{\\object{\\*\\objdata ";
    let at_the_boundary = |hex_before_the_boundary: usize| {
        let padding = 8192 - opening.len() - object_start.len() - hex_before_the_boundary;
        [
            opening.as_slice(),
            &vec![b'x'; padding],
            object_start,
            object.as_bytes(),
            b"}}}",
        ]
        .concat()
    };
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &at_the_boundary(class_end + 4)),
        (vec![], damaged.clone()),
        "{REQUIREMENT}: the eight bytes cut by the 8,192-byte boundary"
    );
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &at_the_boundary(class_end)),
        (vec![sha256(&payload)], vec![]),
        "{REQUIREMENT}: the eight bytes after the 8,192-byte boundary"
    );

    let compound_start = format!(
        "{}d0\\par cf{}",
        hex(&ole1_header(b"Word.Document.8\0", 300)),
        hex(&text_holding(b"MEMBERBODY", "after a lone first byte", 298))
    );
    let (_, limits) = found_with_limits(&directory, &compiled.image, &embedding(&compound_start));
    assert_eq!(
        limits,
        ["damaged-structure", "not-built"],
        "{REQUIREMENT}: a lone first byte leaves the native data read as a package"
    );

    let declaring_nothing = format!(
        "{}{}",
        hex(&ole1_object(b"Package\0", &[])),
        hex(&packaged(&payload))
    );
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &embedding(&declaring_nothing)),
        (vec![sha256(&payload)], vec![]),
        "{REQUIREMENT}: an object declaring no native data yields nothing and names nothing"
    );
}

#[test]
fn rtf_objects_waiting_in_outer_groups_share_the_room_left_to_scan() {
    const REQUIREMENT: &str = "RTF Objects Waiting In Outer Groups Share The Room Left To Scan";
    let (directory, compiled) = databases("rtf-objects-sharing-the-room");
    let outer = [
        [0xd0, 0xcf].as_slice(),
        &text_holding(b"nothing", "an outer object", 1_200_000),
    ]
    .concat();
    let inner = [
        [0xd0, 0xcf].as_slice(),
        &text_holding(b"MEMBERBODY", "an inner object", 20_000),
    ]
    .concat();
    let outer_hex = hex(&ole1_object(b"Word.Document.8\0", &outer));
    let (first, rest) = outer_hex.split_at(2 * 1_150_000);
    let object_data = format!(
        "{first}{{\\objdata {}}}{rest}",
        hex(&ole1_object(b"Word.Document.8\0", &inner))
    );
    let rtf = embedding(&object_data);
    let room_left_to_scan = 60_000;
    let scan_size = (rtf.len() + room_left_to_scan).to_string();

    let found = objects_with(
        &directory,
        &compiled.image,
        &rtf,
        &["--max-scan-size", &scan_size],
    );

    assert!(children(&found).is_empty(), "{REQUIREMENT}");
    assert_eq!(limits_of(&found[0]), ["scan-size"], "{REQUIREMENT}");

    a_partly_kept_object_names_scan_size(&directory, &compiled.image, REQUIREMENT);
    a_packaged_file_past_what_was_kept_names_scan_size(&directory, &compiled.image, REQUIREMENT);
    a_waiting_objects_room_is_not_given_to_others(&directory, &compiled.image, REQUIREMENT);
    the_bookkeeping_of_many_pieces_is_held_too(&directory, &compiled.image, REQUIREMENT);
    the_bytes_held_across_pulls_stop_at_the_room_plus_one_allowance(
        &directory,
        &compiled.image,
        REQUIREMENT,
    );
    descendants_spend_the_room_a_waiting_object_is_left(&directory, &compiled.image, REQUIREMENT);
    group_records_refused_within_the_file_size_name_it(&directory, &compiled.image, REQUIREMENT);

    let alone = embedding(&hex(&ole1_object(b"Word.Document.8\0", &inner)));
    let scan_size = (alone.len() + room_left_to_scan).to_string();
    let found = objects_with(
        &directory,
        &compiled.image,
        &alone,
        &["--max-scan-size", &scan_size],
    );
    assert_eq!(
        children(&found)
            .iter()
            .map(|object| object["sha256"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [sha256(&inner)],
        "{REQUIREMENT}"
    );
}

fn group_records_refused_within_the_file_size_name_it(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let groups = 400_000;
    let rtf = format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {}}}}}}}",
        "{\\objdata ".repeat(groups)
    );
    let input = directory.join("group-records-input");
    write_file(&input, rtf.as_bytes()).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--limits.scan-size=unbounded")
        .arg(format!("--limits.file-size={}B", rtf.len()))
        .arg(format!("--limits.rtf-object-data-depth={}", groups + 1))
        .arg(&input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let limits: Vec<&str> = record["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["limit"].as_str())
        .collect();
    assert_eq!(
        (record["verdict"].as_str(), limits),
        (Some("incomplete"), vec!["file-size"]),
        "{requirement}: group records under an unbounded scan size"
    );
}

fn a_partly_kept_object_names_scan_size(directory: &Path, image: &Path, requirement: &str) {
    let room_left_to_scan = 60_000;
    let payload = text_holding(b"MEMBERBODY", "a packaged file before much else", 300);
    let mut native = package("payload.txt", &payload);
    native.extend_from_slice(&text_holding(
        b"nothing",
        "after the packaged file",
        1_200_000,
    ));
    let partly_kept = embedding(&hex(&ole1_object(b"Package\0", &native)));
    let scan_size = (partly_kept.len() + room_left_to_scan).to_string();
    let found = objects_with(
        directory,
        image,
        &partly_kept,
        &["--max-scan-size", &scan_size, "--alert-exceeds-max"],
    );
    assert_eq!(
        children(&found)
            .iter()
            .map(|object| object["sha256"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [sha256(&payload)],
        "{requirement}: a packaged file within what was kept"
    );
    assert_eq!(limits_of(&found[0]), ["scan-size"], "{requirement}");
    assert!(
        detections(&found[0])
            .iter()
            .all(|name| !name.starts_with("Heuristics.Limits")),
        "{requirement}"
    );
}

fn a_waiting_objects_room_is_not_given_to_others(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let waiting = [
        [0xd0, 0xcf].as_slice(),
        &text_holding(b"nothing", "an object waiting outside", 61_000),
    ]
    .concat();
    let waiting_hex = hex(&ole1_object(b"Word.Document.8\0", &waiting));
    let (written_first, written_after) = waiting_hex.split_at(waiting_hex.len() - 2_000);
    let inside = [
        [0xd0, 0xcf].as_slice(),
        &text_holding(
            b"MEMBERBODY",
            "an object scanned while another waits",
            50_000,
        ),
    ]
    .concat();
    let holding_the_room = embedding(&format!(
        "{written_first}{{\\objdata {}}}{written_after}",
        hex(&ole1_object(b"Word.Document.8\0", &inside))
    ));
    let scan_size = (holding_the_room.len() + 100_000).to_string();
    let found = objects_with(
        directory,
        image,
        &holding_the_room,
        &["--max-scan-size", &scan_size],
    );
    assert_eq!(
        children(&found)
            .iter()
            .map(|object| object["sha256"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [sha256(&waiting)],
        "{requirement}: the room a waiting object holds is not given to an object scanned meanwhile"
    );
    assert_eq!(limits_of(&found[0]), ["scan-size"], "{requirement}");
}

#[test]
fn rtf_object_data_nested_deeper_than_its_setting_ends_the_reading() {
    const REQUIREMENT: &str = "RTF Object Data Nested Deeper Than Its Setting Ends The Reading";
    let (directory, compiled) = databases("rtf-object-data-nested-deep");
    let outer = [
        [0xd0, 0xcf].as_slice(),
        &text_holding(b"INNERBODYTEXT", "an open outer object", 400),
    ]
    .concat();
    let outer_hex = hex(&ole1_header(b"Word.Document.8\0", 4000)) + &hex(&outer);
    let payload = text_holding(b"MEMBERBODY", "a packaged file", 300);
    let nested_so_deep = |groups: usize| {
        format!(
            "{{\\rtf1{{\\object{{\\*\\objdata {outer_hex}{}{}{}}}}}}}",
            "{\\objdata ".repeat(groups),
            hex(&packaged(&payload)),
            "}".repeat(groups)
        )
        .into_bytes()
    };

    assert_eq!(
        found_with_limits(&directory, &compiled.image, &nested_so_deep(65_536)),
        (
            vec![sha256(&payload), sha256(&outer)],
            vec!["damaged-structure".to_owned()]
        ),
        "{REQUIREMENT}: the outer object ends before its declared size"
    );
    assert_eq!(
        found_with_limits(&directory, &compiled.image, &nested_so_deep(65_537)),
        (
            vec![sha256(&outer)],
            vec!["rtf-object-data-depth".to_owned()]
        ),
        "{REQUIREMENT}"
    );
}

fn sha256s(found: &[Value]) -> Vec<String> {
    children(found)
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn package_with_a_long_label(label_bytes: usize, payload: &[u8]) -> Vec<u8> {
    [
        b"\x02\x00".as_slice(),
        &vec![b'L'; label_bytes],
        b"\x00C:\\source\x00\x00\x00\x03\x00\x00\x00\x00\x00C:\\temp\x00",
        &u32::try_from(payload.len()).unwrap().to_le_bytes(),
        payload,
    ]
    .concat()
}

fn the_bookkeeping_of_many_pieces_is_held_too(directory: &Path, image: &Path, requirement: &str) {
    const ROOM_LEFT_TO_SCAN: usize = 50_000;
    const ONE_ALLOWANCE: usize = 1 << 20;
    let between_pieces = format!(
        "{{\\objdata {}}}",
        hex(&ole1_object(b"Tiny\0", &TINY_NATIVE))
    );
    let pieces_if_every_byte_opened_one =
        (ROOM_LEFT_TO_SCAN + ONE_ALLOWANCE) / BOOKKEEPING_PER_PIECE + 1;
    let hex_per_piece = 2 + between_pieces.len();
    let window_boundaries_each_dropping_at_most_one_tiny_object =
        (pieces_if_every_byte_opened_one * hex_per_piece).div_ceil(WINDOW_BYTES) + 1;
    let pieces = pieces_if_every_byte_opened_one
        + window_boundaries_each_dropping_at_most_one_tiny_object
        + BYTES_JOINING_AN_OPEN_PIECE_ONCE_NO_TINY_OBJECT_FITS;
    let outer = [[0xd0, 0xcf].as_slice(), &vec![BINARY_FILLER; pieces]].concat();
    let outer_hex = hex(&ole1_object(b"Word.Document.8\0", &outer));
    let header_hex = 2 * (8 + 4 + b"Word.Document.8\0".len() + 8 + 4) + 4;
    let (header, filler) = outer_hex.split_at(header_hex);
    let mut interleaved = header.to_owned();
    for byte in filler.as_bytes().chunks(2) {
        interleaved.push_str(std::str::from_utf8(byte).unwrap());
        interleaved.push_str(&between_pieces);
    }
    let rtf = embedding(&interleaved);
    let scan_size = (rtf.len() + ROOM_LEFT_TO_SCAN).to_string();

    let found = objects_with(directory, image, &rtf, &["--max-scan-size", &scan_size]);

    assert!(
        !sha256s(&found).contains(&sha256(&outer)),
        "{requirement}: an object kept in many tiny pieces is held with each piece's bookkeeping"
    );
    assert!(
        limits_of(&found[0]).contains(&"scan-size".to_owned()),
        "{requirement}: an object kept in many tiny pieces is held with each piece's bookkeeping"
    );
}

fn the_bytes_held_across_pulls_stop_at_the_room_plus_one_allowance(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    const ROOM_LEFT_TO_SCAN: usize = 60_000;
    const ONE_ALLOWANCE: usize = 1 << 20;
    const SCANNED_BETWEEN_PULLS: [usize; 1] = [1_000];
    const REFUSED_BETWEEN_PULLS: [usize; 3] = [400_000, 800_000, 1_090_000];
    let tiny = [[0xd0, 0xcf].as_slice(), &[BINARY_FILLER; 14]].concat();
    let payload = text_holding(b"MEMBERBODY", "a packaged file at the bound", 300);
    let outer_pieces = 1 + SCANNED_BETWEEN_PULLS.len() + REFUSED_BETWEEN_PULLS.len();
    let most_held =
        ROOM_LEFT_TO_SCAN + ONE_ALLOWANCE - tiny.len() - outer_pieces * BOOKKEEPING_PER_PIECE;
    let ending_at = |native_length: usize| {
        let label = native_length - package_with_a_long_label(0, &payload).len();
        let object_hex = hex(&ole1_object(
            b"Package\0",
            &package_with_a_long_label(label, &payload),
        ));
        let header_hex = 2 * (8 + 4 + b"Package\0".len() + 8 + 4);
        let mut rtf_hex = String::new();
        let mut taken = 0;
        for decoded in SCANNED_BETWEEN_PULLS.iter().chain(&REFUSED_BETWEEN_PULLS) {
            let at = header_hex + 2 * decoded;
            rtf_hex.push_str(&object_hex[taken..at]);
            rtf_hex.push_str("{\\objdata ");
            rtf_hex.push_str(&hex(&ole1_object(b"Tiny\0", &tiny)));
            rtf_hex.push('}');
            taken = at;
        }
        rtf_hex.push_str(&object_hex[taken..]);
        let rtf = embedding(&rtf_hex);
        let scan_size = (rtf.len() + ROOM_LEFT_TO_SCAN).to_string();
        objects_with(directory, image, &rtf, &["--max-scan-size", &scan_size])
    };

    let found = ending_at(most_held);
    assert_eq!(
        sha256s(&found),
        [sha256(&tiny), sha256(&payload)],
        "{requirement}: every byte up to the room plus one allowance is kept across pulls"
    );
    assert_eq!(limits_of(&found[0]), ["scan-size"], "{requirement}");

    let found = ending_at(most_held + 1);
    assert_eq!(
        sha256s(&found),
        [sha256(&tiny)],
        "{requirement}: no pull grants a byte past the room plus one allowance"
    );
    assert_eq!(limits_of(&found[0]), ["scan-size"], "{requirement}");
}

fn descendants_spend_the_room_a_waiting_object_is_left(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let waiting = [[0xd0, 0xcf].as_slice(), &vec![BINARY_FILLER; 50_000]].concat();
    let with_descendants = ole2_document(&[
        Node::stream("First", &vec![BINARY_FILLER; 15_000]),
        Node::stream("Second", &vec![BINARY_FILLER; 15_000]),
    ]);
    let without_descendants = [
        [0xd0, 0xcf].as_slice(),
        &vec![BINARY_FILLER; with_descendants.len() - 2],
    ]
    .concat();
    let around = |inner: &[u8]| {
        let waiting_hex = hex(&ole1_object(b"Word.Document.8\0", &waiting));
        let (first, rest) = waiting_hex.split_at(waiting_hex.len() - 2 * 20_000);
        embedding(&format!(
            "{first}{{\\objdata {}}}{rest}",
            hex(&ole1_object(b"Word.Document.8\0", inner))
        ))
    };
    let scanned_within = |rtf: &[u8]| {
        let scan_size = (rtf.len() + 100_000).to_string();
        objects_with(directory, image, rtf, &["--max-scan-size", &scan_size])
    };

    let found = scanned_within(&around(&with_descendants));
    assert_eq!(
        sha256s(&found),
        [sha256(&with_descendants)],
        "{requirement}: the room its descendants spent is not left for the waiting object"
    );
    let inner = children(&found)[0]["id"].clone();
    assert_eq!(children_of(&found, &inner).len(), 2, "{requirement}");
    assert_eq!(limits_of(&found[0]), ["scan-size"], "{requirement}");

    let found = scanned_within(&around(&without_descendants));
    assert_eq!(
        sha256s(&found),
        [sha256(&without_descendants), sha256(&waiting)],
        "{requirement}: without descendants the waiting object fits what is left"
    );
    assert!(limits_of(&found[0]).is_empty(), "{requirement}");
}

const BINARY_FILLER: u8 = 0x01;
const BOOKKEEPING_PER_PIECE: usize = 128;
const WINDOW_BYTES: usize = 8192;
const TINY_NATIVE: [u8; 5] = [0xd0, 0xcf, 0x41, 0x41, 0x41];
const BYTES_JOINING_AN_OPEN_PIECE_ONCE_NO_TINY_OBJECT_FITS: usize =
    BOOKKEEPING_PER_PIECE + TINY_NATIVE.len();

fn a_packaged_file_past_what_was_kept_names_scan_size(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let cut_before_its_length = package_with_a_long_label(1_150_000, b"MEMBERBODY");
    let fitting_once_released = package_with_a_long_label(
        1_100_000,
        &text_holding(b"MEMBERBODY", "a file reaching past what was kept", 150_000),
    );
    for (case, native, room_left_to_scan) in [
        (
            "its length field past what was kept",
            cut_before_its_length,
            60_000,
        ),
        (
            "its file past what was kept",
            fitting_once_released,
            200_000,
        ),
    ] {
        let rtf = embedding(&hex(&ole1_object(b"Package\0", &native)));
        let scan_size = (rtf.len() + room_left_to_scan).to_string();
        let found = objects_with(
            directory,
            image,
            &rtf,
            &["--max-scan-size", &scan_size, "--alert-exceeds-max"],
        );
        assert!(children(&found).is_empty(), "{requirement}: {case}");
        assert_eq!(limits_of(&found[0]), ["scan-size"], "{requirement}: {case}");
        assert!(
            detections(&found[0])
                .iter()
                .all(|name| !name.starts_with("Heuristics.Limits")),
            "{requirement}: {case} is named without a limit alert"
        );
    }
}
