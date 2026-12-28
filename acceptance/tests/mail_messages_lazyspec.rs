#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use base64ct::{Base64, Encoding as _};
use flate2::Compression;
use flate2::write::GzEncoder;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::root_trusted_executable::RootTrustedExecutable;
use acceptance::signed_executable::unsigned_executable;
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_scan,
    release_binaries, scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:5375626a6563743a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:28546869732066696c65206d75737420626520636f6e76657274656420776974682042696e48657820342e3029:BinHex:CL_TYPE_ANY:CL_TYPE_BINHEX
0:0:52656365697665643a20:Raw mail:CL_TYPE_ANY:CL_TYPE_MAIL
1:0,1024:0a(46|66)726f6d3a20{-2048}0a(43|63)6f6e74656e742d(54|74)7970653a20:Mail file:CL_TYPE_ANY:CL_TYPE_MAIL
";
const BOUNCE_HEADER_LINE_LENGTH: u64 = 28;
const SIGNATURES: &str = "\
Test.InPart:0:*:50415254424f4459
Test.ForMail:4:*:4d41494c424f4459
";

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", SIGNATURES)] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    comparison_report_objects(image, &["--every-match"], &input, directory).unwrap()
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names.dedup();
    names
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn children_of<'v>(found: &'v [Value], parent: &Value) -> Vec<&'v Value> {
    found
        .iter()
        .filter(|object| object["parent"] == parent["id"])
        .collect()
}

fn sorted_hashes(objects: &[&Value]) -> Vec<String> {
    let mut hashes: Vec<String> = objects
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect();
    hashes.sort();
    hashes
}

fn sorted_sha256(contents: &[&[u8]]) -> Vec<String> {
    let mut hashes: Vec<String> = contents.iter().map(|bytes| sha256(bytes)).collect();
    hashes.sort();
    hashes
}

#[test]
fn a_mail_messages_parts_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A Mail Message's Parts Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("mail-parts");
    let message = b"From: a@b.c\r\n\
Content-Type: multipart/mixed; boundary=\"outer\"\r\n\
\r\n\
preamble\r\n\
--outer\r\n\
Content-Type: text/plain\r\n\
\r\n\
Hello plain part.\r\n\
--outer\r\n\
Content-Type: multipart/alternative; boundary=inner\r\n\
\r\n\
--inner\r\n\
Content-Type: text/html\r\n\
\r\n\
<html><body>Hi there</body></html>\r\n\
--inner--\r\n\
--outer\r\n\
Content-Type: application/octet-stream; name=\"a.bin\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
YW4gYXR0YWNobWVudCBjYXJyeWluZyBQQVJUQk9EWSBpbnNpZGUK\r\n\
--outer--\r\n";

    let found = objects(&directory, &compiled.image, message);

    assert_eq!(found[0]["type"], "CL_TYPE_MAIL", "{REQUIREMENT}");
    assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}");
    let parts = children_of(&found, &found[0]);
    let attachment: &[u8] = b"an attachment carrying PARTBODY inside\n";
    assert_eq!(
        sorted_hashes(&parts),
        sorted_sha256(&[
            b"Hello plain part.\n",
            b"<html><body>Hi there</body></html>\n",
            attachment,
        ]),
        "{REQUIREMENT}"
    );
    for part in &parts {
        assert_eq!(part["depth"], 1, "{REQUIREMENT}");
    }
    let detected = parts
        .iter()
        .find(|part| part["sha256"] == sha256(attachment))
        .unwrap();
    assert_eq!(
        distinct(detected),
        ["Test.InPart.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    let single = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nContent-Type: text/html\n\n<p>one body</p>\n",
    );
    assert_eq!(
        sorted_hashes(&children_of(&single, &single[0])),
        sorted_sha256(&[b"<p>one body</p>\n"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_mail_part_is_scanned_as_its_decoded_bytes() {
    const REQUIREMENT: &str = "A Mail Part Is Scanned As Its Decoded Bytes";
    let (directory, compiled) = databases("mail-decoded");

    let quoted = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
Soft =\nbreak and =3D equals =41=42 end\nnext line\n",
    );
    assert_eq!(
        sorted_hashes(&children_of(&quoted, &quoted[0])),
        sorted_sha256(&[b"Soft break and = equals AB end\nnext line\n"]),
        "{REQUIREMENT}"
    );

    let lines = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nContent-Type: text/html\r\rfirst line   \r\nsecond line",
    );
    assert_eq!(
        sorted_hashes(&children_of(&lines, &lines[0])),
        sorted_sha256(&[b"first line   \nsecond line\n"]),
        "{REQUIREMENT}"
    );

    let named = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nContent-Type: multipart/mixed; boundary=q\n\n--q\n\
Content-Type: text/plain\nContent-Transfer-Encoding: 7bit\n\
Content-Disposition: attachment; filename=\"t.txt\"\n\n\
c2V2ZW4gYml0IHBsYWluIHdvcmRzIGhlcmUK\n--q--\n",
    );
    assert_eq!(
        sorted_hashes(&children_of(&named, &named[0])),
        sorted_sha256(&[
            b"c2V2ZW4gYml0IHBsYWluIHdvcmRzIGhlcmUK\n",
            b"seven bit plain words here\n",
        ]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_message_attached_to_a_message_is_scanned_as_a_message_of_its_own() {
    const REQUIREMENT: &str = "A Message Attached To A Message Is Scanned As A Message Of Its Own";
    let (directory, compiled) = databases("mail-attached");
    let inner: &[u8] = b"From: x@y.z\nContent-Type: application/octet-stream\n\
Content-Transfer-Encoding: base64\n\n\
aW5uZXIgYXR0YWNobWVudCBvZiB0aGUgYXR0YWNoZWQgbWVzc2FnZQo=\n";
    let message = [
        b"From: a@b.c\nContent-Type: multipart/mixed; boundary=b1\n\n--b1\n\
Content-Type: message/rfc822\n\n"
            .as_slice(),
        inner,
        b"--b1--\n",
    ]
    .concat();

    let found = objects(&directory, &compiled.image, &message);

    let attached = children_of(&found, &found[0]);
    assert_eq!(
        sorted_hashes(&attached),
        sorted_sha256(&[inner]),
        "{REQUIREMENT}"
    );
    assert_eq!(attached[0]["type"], "CL_TYPE_MAIL", "{REQUIREMENT}");
    assert_eq!(
        sorted_hashes(&children_of(&found, attached[0])),
        sorted_sha256(&[b"inner attachment of the attached message\n"]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        children_of(&found, attached[0])[0]["depth"],
        2,
        "{REQUIREMENT}"
    );

    let encoded_with_another_first_header = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nContent-Type: multipart/mixed; boundary=b1\n\n--b1\n\
Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n\
WC1GaXJzdDogd29yZHMKRnJvbTogeEB5LnoKCndvcmRzCg==\n--b1--\n",
    );
    let message: &[u8] = b"X-First: words\nFrom: x@y.z\n\nwords\n";
    assert!(
        encoded_with_another_first_header
            .iter()
            .any(|object| object["sha256"] == sha256(message) && object["type"] == "CL_TYPE_MAIL"),
        "{REQUIREMENT}"
    );

    let without_an_encoding = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nContent-Type: multipart/mixed; boundary=b1\n\n--b1\n\
Content-Type: message/rfc822\n\nFrom: x@y.z\nContent-Type: text/html\n\n<p>words</p>\n--b1--\n",
    );
    assert_eq!(
        sorted_hashes(&children_of(&without_an_encoding, &without_an_encoding[0])),
        sorted_sha256(&[b"<p>words</p>"]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_message_without_a_content_header_or_sender_yields_no_parts() {
    const REQUIREMENT: &str = "A Message Without A Content Header Or Sender Yields No Parts";
    let (directory, compiled) = databases("mail-no-headers");

    let found = objects(
        &directory,
        &compiled.image,
        b"Subject: plain note\n\nhello PARTBODY in the body\n",
    );

    assert_eq!(found[0]["type"], "CL_TYPE_MAIL", "{REQUIREMENT}");
    assert_eq!(found.len(), 1, "{REQUIREMENT}");
    assert_eq!(
        distinct(&found[0]),
        ["Test.InPart.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn each_message_of_a_mailbox_is_opened() {
    const REQUIREMENT: &str = "Each Message Of A Mailbox Is Opened";
    let (directory, compiled) = databases("mail-mailbox");
    let mailbox = b"From someone@x Sat Jan  3 01:05:34 1996\n\
From: a@b.c\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n\
Zmlyc3QgbWFpbGJveCBhdHRhY2htZW50IFBBUlRCT0RZCg==\n\n\
From other@y Sat Jan  3 01:05:34 1996\n\
From: c@d.e\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n\
c2Vjb25kIG1haWxib3ggYXR0YWNobWVudAo=\n";

    let found = objects(&directory, &compiled.image, mailbox);

    assert_eq!(
        sorted_hashes(&children_of(&found, &found[0])),
        sorted_sha256(&[
            b"first mailbox attachment PARTBODY\n",
            b"second mailbox attachment\n",
        ]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_uuencoded_block_in_a_message_body_is_scanned_as_its_decoded_bytes() {
    const REQUIREMENT: &str = "A Uuencoded Block In A Message Body Is Scanned As Its Decoded Bytes";
    let (directory, compiled) = databases("mail-uuencoded");

    let found = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nContent-Type: text/plain\n\nsome text before\nbegin 644 f.txt\n\
>=75E;F-O9&5D('!A>6QO860@;V8@=&AI<G1Y(&(N\n`\nend\nafter text\n",
    );

    assert_eq!(
        sorted_hashes(&children_of(&found, &found[0])),
        sorted_sha256(&[
            b"some text before\nend\nafter text\n",
            b"uuencoded payload of thirty b.",
        ]),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_bounced_message_in_a_messages_text_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str =
        "A Bounced Message In A Message's Text Is Scanned As An Object Of Its Own";
    let (directory, compiled) = databases("mail-typed-bounce");
    let bounced_lines: &[u8] = b"Received: from x by y\n\
Content-Type: application/octet-stream\n\n\
bounced MAILBODY PARTBODY\n";
    let message = [
        b"From: a@b.c\nSubject: bounce\n\nHello\n".as_slice(),
        bounced_lines,
    ]
    .concat();

    let found = objects(&directory, &compiled.image, &message);

    let bounces: Vec<&Value> = children_of(&found, &found[0])
        .into_iter()
        .filter(|object| object["type"] == "CL_TYPE_MAIL")
        .collect();
    assert_eq!(bounces.len(), 1, "{REQUIREMENT}");
    let bounce = bounces[0];
    assert_eq!(
        bounce["size"],
        size_of_bounce_of(bounced_lines),
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(bounce),
        ["Test.ForMail.UNOFFICIAL", "Test.InPart.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let inside: &[u8] = b"bounced MAILBODY PARTBODY\n";
    let carried = children_of(&found, bounce);
    assert!(
        carried
            .iter()
            .any(|object| object["sha256"] == sha256(inside)
                && distinct(object) == ["Test.InPart.UNOFFICIAL"]),
        "{REQUIREMENT}"
    );

    let first: &[u8] = b"Received: from one\nContent-Type: application/x-a\n\nbody one\n";
    let second: &[u8] = b"Subject: second\nContent-Type: application/x-b\n\nbody two\n";
    let two = objects(
        &directory,
        &compiled.image,
        &[
            b"From: a@b.c\nSubject: two\n\nintro\n".as_slice(),
            first,
            second,
        ]
        .concat(),
    );
    let mut sizes: Vec<u64> = children_of(&two, &two[0])
        .iter()
        .filter(|object| object["type"] == "CL_TYPE_MAIL")
        .map(|object| object["size"].as_u64().unwrap())
        .collect();
    sizes.sort_unstable();
    let mut expected = [first, second].map(size_of_bounce_of);
    expected.sort_unstable();
    assert_eq!(sizes, expected, "{REQUIREMENT}");

    let plain_only = objects(
        &directory,
        &compiled.image,
        b"From: a@b.c\nSubject: bounce\n\nHello\nReceived: from x by y\n\
Content-Type: text/plain\n\nbounced MAILBODY\n",
    );
    assert!(
        children_of(&plain_only, &plain_only[0])
            .iter()
            .all(|object| object["type"] != "CL_TYPE_MAIL"),
        "{REQUIREMENT}"
    );

    the_first_non_empty_line_below_a_header_starts_the_next_bounce(
        &directory,
        &compiled.image,
        REQUIREMENT,
    );
    a_quoted_printable_line_that_decodes_to_different_bytes_ends_in_two_line_feeds(
        &directory,
        &compiled.image,
        REQUIREMENT,
    );
}

fn bounce_sizes(found: &[Value]) -> Vec<u64> {
    let mut sizes: Vec<u64> = children_of(found, &found[0])
        .into_iter()
        .filter(|object| object["type"] == "CL_TYPE_MAIL")
        .map(|object| object["size"].as_u64().unwrap())
        .collect();
    sizes.sort_unstable();
    sizes
}

fn size_of_bounce_of(lines: &[u8]) -> u64 {
    BOUNCE_HEADER_LINE_LENGTH + u64::try_from(lines.len()).unwrap()
}

fn the_first_non_empty_line_below_a_header_starts_the_next_bounce(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let found = objects(
        directory,
        image,
        b"From: a@b.c\nSubject: g03\n\nintro\nReceived: someone\nContent-Type: application/x-a\n\n\
body one\nmore body\nSubject: second\nContent-Type: application/x-b\n\nbody two\n",
    );
    let mut expected = [
        &b"Received: someone\nContent-Type: application/x-a\n\nbody one\nmore body\n"[..],
        &b"body one\nmore body\nSubject: second\nContent-Type: application/x-b\n\nbody two\n"[..],
    ]
    .map(size_of_bounce_of);
    expected.sort_unstable();
    assert_eq!(bounce_sizes(&found), expected, "{requirement}");
}

fn a_quoted_printable_line_that_decodes_to_different_bytes_ends_in_two_line_feeds(
    directory: &Path,
    image: &Path,
    requirement: &str,
) {
    let found = objects(
        directory,
        image,
        b"From: a@b.c\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
Hello\nSubject: q=40p\nContent-Type: application/x\n\nbody =3D g07\n",
    );
    assert_eq!(
        bounce_sizes(&found),
        [size_of_bounce_of(
            b"Subject: q@p\n\nContent-Type: application/x\n\nbody = g07\n\n"
        )],
        "{requirement}"
    );
}

#[test]
fn text_found_to_be_mail_is_matched_as_mail() {
    const REQUIREMENT: &str = "Text Found To Be Mail Is Matched As Mail";
    let (directory, compiled) = databases("mail-found-in-text");
    let filler = "filler words here ".repeat(62);
    let text = format!(
        "preface line one\nsome more text\nFrom: a@b.c\n{filler}\n\
Content-Type: text/plain\n\nthe body says MAILBODY\n"
    );

    let found = objects(&directory, &compiled.image, text.as_bytes());

    assert_eq!(found[0]["type"], "CL_TYPE_MAIL", "{REQUIREMENT}");
    assert_eq!(
        distinct(&found[0]),
        ["Test.ForMail.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        sorted_hashes(&children_of(&found, &found[0])),
        sorted_sha256(&[b"the body says MAILBODY\n"]),
        "{REQUIREMENT}"
    );
}

const PART_IN_BASE64: &str = "Content-Type: multipart/mixed; boundary=b\n\n--b\n\
Content-Transfer-Encoding: base64\n\nYW4gYXR0YWNobWVudCBjYXJyeWluZyBQQVJUQk9EWSBpbnNpZGUK\n--b--\n";
const DECODED_PART: &[u8] = b"an attachment carrying PARTBODY inside\n";

#[test]
fn a_message_the_databases_do_not_type_as_mail_has_its_parts_scanned_as_extra_content() {
    const REQUIREMENT: &str =
        "A Message The Databases Do Not Type As Mail Has Its Parts Scanned As Extra Content";
    let (directory, compiled) = databases("mail-not-typed-as-mail");
    let opened = |contents: &[u8]| {
        let found = objects(&directory, &compiled.image, contents);
        let top = found[0]["type"].as_str().unwrap().to_owned();
        assert_ne!(top, "CL_TYPE_MAIL", "{REQUIREMENT}");
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}");
        let parts = children_of(&found, &found[0]);
        for part in &parts {
            assert_eq!(part["depth"], 1, "{REQUIREMENT}");
        }
        (top, sorted_hashes(&parts))
    };

    for before in [
        "DKIM-Signature: v=1;\n b=abc\n",
        "MIME-Version: 1.0\n",
        "X-Mailer: words\nmime-version: 1.0\nno field\n",
        "\u{feff}X-Mailer: words\n",
        "\n\nX-Mailer: words\n",
        "\u{feff}",
        "",
    ] {
        for line_end in ["\n", "\r\n", "\r"] {
            let message = format!("{before}{PART_IN_BASE64}").replace('\n', line_end);
            let (_, parts) = opened(message.as_bytes());
            assert_eq!(
                parts,
                sorted_sha256(&[DECODED_PART]),
                "{REQUIREMENT}: {message:?}"
            );
        }
    }
    for text in [
        format!("words\n{PART_IN_BASE64}"),
        format!("name: value\n\n{PART_IN_BASE64}"),
        format!("name: value\nno field\n{PART_IN_BASE64}"),
        "2026-12-23 10:00:01 INFO started\n2026-12-23 10:00:02 INFO done\n".to_owned(),
        "name: value\nContent-Type: text/plain\nContent-Transfer-Encoding: 7bit\n\nwords\n"
            .to_owned(),
        format!("two words: value\n{PART_IN_BASE64}"),
        "\"\"\"From: x\nContent-Type: multipart/x\n\"\"\"\nprint(1)\n".to_owned(),
    ] {
        let (_, parts) = opened(text.as_bytes());
        assert!(parts.is_empty(), "{REQUIREMENT}: {text:?}");
    }

    let message = format!("X-Mailer: words\n{PART_IN_BASE64}");
    let carrier = format!(
        "From: a@b.c\nContent-Type: application/octet-stream\n\
         Content-Transfer-Encoding: quoted-printable\n\n{}",
        message.replace('=', "=3D")
    );
    let found = objects(&directory, &compiled.image, carrier.as_bytes());
    let nested = found
        .iter()
        .find(|object| object["sha256"] == sha256(DECODED_PART))
        .unwrap();
    assert_eq!(nested["depth"], 2, "{REQUIREMENT}");
    assert_eq!(
        distinct(nested),
        ["Test.InPart.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    let input = directory.join("without-extra-content");
    write_file(&input, message.as_bytes()).unwrap();
    let output = std::process::Command::new(&release_binaries().unwrap().debar)
        .args([
            "scan",
            "--output.format=json-lines",
            "--limits.extra-content-objects=0",
        ])
        .arg("--image")
        .arg(&compiled.image)
        .arg(&input)
        .output()
        .unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(
        said.contains("\"incomplete\"") && said.contains("extra-content-objects"),
        "{REQUIREMENT}: {said}"
    );
}

fn text_naming_a_sender_over(body: &str) -> String {
    format!("Report: words\nFROM: June\nTO: July\n\n{body}")
}

fn quoting(message: &str) -> String {
    text_naming_a_sender_over(&format!(
        "words\nReceived: from x by y with words\n{message}"
    ))
}

fn texts_that_hold_no_part() -> Vec<String> {
    let trains = repeated(|number| format!("Train: {number}\nFrom: Sydney\nTo: Perth\n\n"));
    let calls = repeated(|number| {
        format!("Name: call {number}\nContent-Type: multipart/form-data\nReturns: words\n\n")
    });
    let requests = repeated(|number| {
        format!("Host: {number}.test\nContent-Type: multipart/form-data; boundary=x\n\n")
    });
    let calls_in = |encoding| {
        repeated(|number| {
            format!(
                "Name: call {number}\nContent-Transfer-Encoding: {encoding}\nReturns: words\n\n"
            )
        })
    };
    vec![
        text_naming_a_sender_over("PARTBODY of a table\n"),
        text_naming_a_sender_over(&"words of a table\n".repeat(200_000)),
        text_naming_a_sender_over(&trains),
        quoting("Subject: s\nFrom: a@b\n\nPARTBODY\n"),
        quoting("Content-Type: application/x-a\n\nPARTBODY\n"),
        quoting("FROM: a@b.c\nContent-Type: application/x-a\n\nPARTBODY\n"),
        quoting("Content-Type: multipart/x; boundary=x\n\nContent-Type: a/b\nPARTBODY\n"),
        "Host: a.test\nContent-Type: multipart/mixed; boundary=x\n\n\
         (This file must be converted with BinHex 4.0)\n\n:PARTBODY:\n"
            .to_owned(),
        "Host: a.test\nContent-Type: message/rfc822\n\nName: x\nContent-Type: text/html\n\nPARTBODY\n".to_owned(),
        text_naming_a_sender_over("Content-Transfer-Encoding: 8bit\n\nPARTBODY\n"),
        text_naming_a_sender_over("Content-Transfer-Encoding: chunked\n\nPARTBODY\n"),
        "X-Odd: 1\nContent-Transfer-Encoding: chunked\n\nPARTBODY\n".to_owned(),
        "Accept: words\nContent-Type: the type of the message\n\nPARTBODY\n".to_owned(),
        format!(
            "Accept: words\nContent-Type: the type of the message\n\n{}",
            "words of a manual\n".repeat(200_000)
        ),
        "Host: a.test\nContent-Transfer-Encoding: quoted-printable\n\nPARTBODY as it is\n"
            .to_owned(),
        "Host: a.test\nContent-Type: multipart/form-data\n\nPARTBODY\n".to_owned(),
        "Host: a.test\nContent-Type: multipart/mixed; boundary=\"\"\n\n----\n\nPARTBODY\n".to_owned(),
        "Host: a.test\nContent-Type: message/rfc822\n\nPARTBODY of a text\n".to_owned(),
        "Host: a.test\nContent-Type: message/rfc822\n\nFrom: a@b\nTo: c@d\n\nPARTBODY\n".to_owned(),
        "Host: a.test\nContent-Type: message/http\n\nPARTBODY of a text\n".to_owned(),
        calls,
        calls_in("quoted-printable"),
        text_naming_a_sender_over(&calls_in("base64")),
        requests,
    ]
}

fn under(encoding: &str, body: &str) -> String {
    format!("X-Odd: 1\nContent-Transfer-Encoding: {encoding}\n\n{body}")
}

fn texts_that_hold_one_part() -> [(&'static str, String); 13] {
    let in_parts = "Content-Type: multipart/mixed; boundary=b\n\n\
        --b\nContent-Type: application/x-a\n\nPARTBODY\n--b--\n";
    let in_a_message = "Content-Type: message/rfc822\n\nFrom: a@b\nTo: c@d\n\
        Content-Transfer-Encoding: base64\n\nUEFSVEJPRFkK\n";
    let uuencoded = text_naming_a_sender_over("words\nbegin 644 a\n(4$%25$)/1%D \n`\nend\n");
    let after_a_line = text_naming_a_sender_over(
        "words\nContent-Transfer-Encoding: base64\n\nUEFSVEJPRFkgaW5zaWRlCg==\n",
    );
    let words = "words\n".repeat(300);
    let with_an_encoded_message =
        text_naming_a_sender_over(&format!("{words}From: a@b\nSubject: s\n{PART_IN_BASE64}"));
    let with_a_message_of_parts = quoting(in_parts);
    let with_an_encoded_bounce = quoting(
        "Content-Type: application/x-a\nContent-Transfer-Encoding: base64\n\nUEFSVEJPRFkK\n",
    );
    [
        ("parts", format!("X-Odd: 1\n{in_parts}")),
        ("a message", format!("X-Odd: 1\n{in_a_message}")),
        ("a uuencoded block", uuencoded),
        ("what follows a line stating an encoding", after_a_line),
        ("an encoded message", with_an_encoded_message),
        ("a message of parts", with_a_message_of_parts),
        ("an encoded bounce", with_an_encoded_bounce),
        (
            "a name before other words",
            under("\"BASE64\"; words", "UEFSVEJPRFkK\n"),
        ),
        (
            "a known name beside an unknown one",
            under("base64\nContent-Transfer-Encoding: x-odd", "UEFSVEJPRFkK\n"),
        ),
        (
            "base64 behind what a decoder passes over",
            under("base64", "-\n> UEFS VEJP,RFkK\n"),
        ),
        (
            "a part that names its encoding as no mail reader knows it",
            "X-Odd: 1\nContent-Type: multipart/x; boundary=b\n\n--b\n\
             Content-Transfer-Encoding: base64.\n\nUEFSVEJPRFkK\n--b--\n"
                .to_owned(),
        ),
        (
            "a file in a message attached as a part",
            "X-Odd: 1\nContent-Type: multipart/x; boundary=b\n\n--b\n\
             Content-Type: message/rfc822\n\nSubject: s\nContent-Type: application/x-a\n\n\
             PARTBODY\n--b--\n"
                .to_owned(),
        ),
        (
            "a later part of a signed message, of another disposition",
            "X-Odd: 1\nContent-Type: multipart/signed; boundary=b\n\n--b\n\n--b\n\
             Content-Type: text/plain\nContent-Disposition: x\n\nPARTBODY\n--b--\n"
                .to_owned(),
        ),
    ]
}

fn texts_with_a_place_in_doubt() -> [(&'static str, String, bool); 5] {
    let sections = "X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n";
    let a_part = "--abcd\nContent-Type: a/b\n\nwords\n";
    let another_case = "--ABCD\n\nwords\n";
    let a_body = format!("X-Odd: 1\n{PART_IN_BASE64}");
    let undeclared = "--efgh\nContent-Type: a/b\n\nwords\n";
    [
        ("only the doubt", format!("{sections}{another_case}"), false),
        (
            "a part before the doubt",
            format!("{sections}{a_part}{another_case}"),
            true,
        ),
        (
            "a part behind the doubt",
            format!("{sections}{another_case}{a_part}"),
            true,
        ),
        (
            "an encoded body before the doubt",
            format!("{a_body}\n{undeclared}"),
            true,
        ),
        (
            "a text before the doubt",
            format!("X-Odd: 1\nContent-Transfer-Encoding: base64\n\nsome words\n{undeclared}"),
            false,
        ),
    ]
}

#[test]
fn outside_mail_only_encoded_content_and_parts_that_are_found_are_opened() {
    const REQUIREMENT: &str =
        "Outside Mail Only Encoded Content And Parts That Are Found Are Opened";
    let (directory, compiled) = databases("mail-text-as-written");
    let scanned = |contents: &str| {
        let found = objects(&directory, &compiled.image, contents.as_bytes());
        assert_ne!(found[0]["type"], "CL_TYPE_MAIL", "{REQUIREMENT}");
        assert_eq!(limits(&found[0]), Vec::<String>::new(), "{REQUIREMENT}");
        found
    };
    let parts_of = |contents: &str| {
        let found = scanned(contents);
        sorted_hashes(&children_of(&found, &found[0]))
    };
    for as_written in texts_that_hold_no_part() {
        assert_eq!(
            parts_of(&as_written),
            Vec::<String>::new(),
            "{REQUIREMENT}: {}",
            as_written.get(..120).unwrap_or(&as_written)
        );
    }

    for (holding, contents) in texts_that_hold_one_part() {
        let found = scanned(&contents);
        let handed_on = children_of(&found, &found[0]);
        assert_eq!(handed_on.len(), 1, "{REQUIREMENT}: {holding}: {found:?}");
        let mut detected: Vec<String> = found.iter().skip(1).flat_map(detections).collect();
        detected.dedup();
        assert_eq!(
            detected,
            ["Test.InPart.UNOFFICIAL"],
            "{REQUIREMENT}: {holding}"
        );
    }

    let broken_off = "X-Odd: 1\nContent-Type: multipart/x; boundary=b\n\n--b\n\
                      Content-Type: application/x-a\nno field\n\nPARTBODY\n--b--\n";
    assert_eq!(
        parts_of(broken_off),
        sorted_sha256(&[b"PARTBODY", b"no field\n\nPARTBODY"]),
        "{REQUIREMENT}"
    );

    let within_two_parts = "X-Odd: 1\nContent-Type: multipart/x; boundary=\"----\"\n\n\
                            ------\nContent-Type: application/x-a\n\nwords\n\
                            ------\nContent-Type: application/x-b\n\nmore words\n\
                            ------\nContent-Transfer-Encoding: base64\n\nUEFSVEJPRFk=\n";
    assert_eq!(
        parts_of(within_two_parts),
        sorted_sha256(&[b"PARTBODY"]),
        "{REQUIREMENT}"
    );

    for (holding, contents, named) in texts_with_a_place_in_doubt() {
        let found = objects(&directory, &compiled.image, contents.as_bytes());
        assert_eq!(
            limits(&found[0]).contains(&"damaged-structure".to_owned()),
            named,
            "{REQUIREMENT}: {holding}: {found:?}"
        );
    }
}

fn repeated(record: impl Fn(u32) -> String) -> String {
    (0..40).map(record).collect()
}

fn limits(object: &Value) -> Vec<String> {
    object["limits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

#[test]
fn what_a_header_states_to_be_an_attached_message_is_read_as_one_whatever_it_begins_with() {
    const REQUIREMENT: &str =
        "Outside Mail Only Encoded Content And Parts That Are Found Are Opened";
    let (directory, compiled) = databases("mail-attached-behind-a-line-of-words");
    for begins in ["", "words\n", "words\nmore words\n", "-- \n", "X Odd: 1\n"] {
        let attached = format!("{begins}{PART_IN_BASE64}");
        for (encoding, body) in [
            ("base64", Base64::encode_string(attached.as_bytes()) + "\n"),
            (
                "base64",
                [begins, PART_IN_BASE64]
                    .map(|padded| Base64::encode_string(padded.as_bytes()) + "\n")
                    .concat(),
            ),
            ("quoted-printable", attached.replace('=', "=3D")),
            (
                "quoted-printable",
                attached.replace("boundary=b", "boundary=\"b\""),
            ),
        ] {
            let part = format!(
                "Content-Type: message/rfc822\nContent-Transfer-Encoding: {encoding}\n\n{body}"
            );
            for message in [
                format!("X-Odd: 1\n{part}"),
                format!(
                    "X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n\
--abcd\n{part}\n--abcd--\n"
                ),
            ] {
                let found = objects(&directory, &compiled.image, message.as_bytes());
                assert!(
                    found
                        .iter()
                        .any(|object| object["sha256"] == sha256(DECODED_PART)),
                    "{REQUIREMENT}: {message:?}: {found:?}"
                );
            }
        }
    }
}

#[test]
fn a_file_a_header_states_to_be_an_attached_message_is_still_opened_as_the_file_it_is() {
    const REQUIREMENT: &str =
        "Outside Mail Only Encoded Content And Parts That Are Found Are Opened";
    let (directory, compiled) = databases("mail-attached-file-stated-to-be-a-message");
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(DECODED_PART).unwrap();
    let body = Base64::encode_string(&encoder.finish().unwrap());
    let part = format!("Content-Transfer-Encoding: base64\n\n{body}\n");
    for message in [
        format!("X-Odd: 1\nContent-Type: message/rfc822\n{part}"),
        format!(
            "X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n\
--abcd\nContent-Type: message/rfc822\n{part}\n--abcd--\n"
        ),
        format!(
            "X-Odd: 1\nContent-Type: multipart/digest; boundary=abcd\n\n\
--abcd\n{part}\n--abcd--\n"
        ),
    ] {
        let found = objects(&directory, &compiled.image, message.as_bytes());
        assert!(
            found
                .iter()
                .any(|object| object["sha256"] == sha256(DECODED_PART)),
            "{REQUIREMENT}: {message:?}: {found:?}"
        );
    }
}

#[test]
fn a_file_a_part_states_to_be_an_attached_message_is_an_object_of_its_own_encoded_or_not() {
    const REQUIREMENT: &str =
        "Outside Mail Only Encoded Content And Parts That Are Found Are Opened";
    const FILES: [&str; 4] = [
        "{\\rtf1 a file that is no message}",
        "#!/bin/sh\nPATH=/bin:/usr/bin\necho a file whose second line reads as a field",
        "$c=[Text.Encoding]::ASCII\niex $c",
        "one:line\ntwo:lines",
    ];
    let (directory, compiled) = databases("mail-attached-file-not-encoded");
    for (begins, holding, stated, encodings) in [
        (
            "X-Odd: 1",
            "mixed",
            "Content-Type: message/rfc822\n",
            &["7bit", "quoted-printable", "base64"][..],
        ),
        (
            "X-Odd: 1",
            "mixed",
            "Content-Type: message/global\n",
            &["7bit", "quoted-printable", "base64"][..],
        ),
        (
            "X-Odd: 1",
            "digest",
            "",
            &["7bit", "quoted-printable", "base64"][..],
        ),
        (
            "From: a",
            "mixed",
            "Content-Type: message/rfc822\n",
            &["7bit", "quoted-printable"],
        ),
    ] {
        for (encoding, file) in encodings
            .iter()
            .flat_map(|encoding| FILES.map(|file| (encoding, file)))
        {
            let message = format!(
                "{begins}\nContent-Type: multipart/{holding}; boundary=abcd\n\n\
--abcd\n{stated}Content-Transfer-Encoding: {encoding}\n\n{file}\n--abcd--\n"
            );
            let found = objects(&directory, &compiled.image, message.as_bytes());
            assert!(
                found
                    .iter()
                    .any(|object| object["sha256"] == sha256(file.as_bytes())),
                "{REQUIREMENT}: {message:?}: {found:?}"
            );
        }
    }
}

#[test]
fn a_message_inside_the_part_of_another_not_typed_as_mail_is_opened_too() {
    let (directory, compiled) = databases("mail-in-extra-content");
    let inner = format!("X-Mailer: words\n{PART_IN_BASE64}");
    let outer = format!(
        "X-Odd: 1\nContent-Type: application/octet-stream\n\
         Content-Transfer-Encoding: quoted-printable\n\n{}",
        inner.replace('=', "=3D")
    );

    let found = objects(&directory, &compiled.image, outer.as_bytes());

    let parts: Vec<&Value> = found
        .iter()
        .filter(|object| object["sha256"] == sha256(DECODED_PART))
        .collect();
    assert!(parts.iter().any(|part| part["depth"] == 2), "{found:?}");
    for part in parts {
        assert_eq!(distinct(part), ["Test.InPart.UNOFFICIAL"]);
    }
}

#[test]
fn a_header_search_that_extra_content_work_ends_leaves_the_file_incomplete_naming_it() {
    let (directory, compiled) = databases("mail-search-out-of-time");
    let input = directory.join("input");
    for (contents, limits) in [
        (format!("X-Mailer: words\n{PART_IN_BASE64}"), 1),
        ("words of a text\nand no field\n".to_owned(), 0),
    ] {
        write_file(&input, contents.as_bytes()).unwrap();
        let settings = ["--limits.extra-content-work=0s"];
        let result = native_scan(&compiled.image, &settings, &input).unwrap();
        let named: Vec<&Value> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["limit"] == "extra-content-work")
            .collect();
        assert_eq!(named.len(), limits, "{result}");
        assert_eq!(result["verdict"] == "incomplete", limits == 1, "{result}");
    }
}

#[test]
fn an_executable_its_signature_trusts_is_not_read_again_as_a_message() {
    const HEADER: &[u8] = b"MZ:\nContent-Transfer-Encoding: base64\n\nUEFSVEJPRFkgaW4=\n";
    let directory = scratch_directory("mail-in-a-trusted-executable").unwrap();
    let mut unsigned = unsigned_executable();
    unsigned[..HEADER.len()].copy_from_slice(HEADER);
    let trusted = RootTrustedExecutable::signing(unsigned, &directory).unwrap();
    let mut changed = std::fs::read(trusted.executable()).unwrap();
    changed[0x400] ^= 1;
    let changed_at = directory.join("changed");
    write_file(&changed_at, &changed).unwrap();
    let of_the_changed = trusted.objects_scanned(&changed_at, &directory).unwrap();
    let of_the_trusted = trusted
        .objects_scanned(trusted.executable(), &directory)
        .unwrap();

    let sizes_below = |found: &[Value]| -> Vec<u64> {
        let below = found.iter().filter(|object| object["depth"] != 0);
        below.filter_map(|object| object["size"].as_u64()).collect()
    };
    let parts = sizes_below(&of_the_changed);
    assert!(!parts.is_empty(), "{of_the_changed:?}");
    assert_eq!(of_the_trusted[0]["verdict"], "trusted");
    assert!(
        sizes_below(&of_the_trusted)
            .iter()
            .all(|size| !parts.contains(size)),
        "{of_the_trusted:?}"
    );
}

const ENCODED_PARTBODY: &str = "Content-Type: application/octet-stream; name=a.bin\n\
Content-Transfer-Encoding: base64\n\nYW4gYXR0YWNobWVudCBjYXJyeWluZyBQQVJUQk9EWSBpbnNpZGUK\n";
const HARMLESS_TEXT: &str = "Content-Type: text/plain\n\nharmless words\n";
const UUENCODED_PARTBODY: &str = r#"begin 644 a.bin
<=75E;F-O9&5D(%!!4E1"3T19(&EN<VED92!I=   
`
end
"#;
const UNREADABLE_SECTION: &str = "Content-Type: multipart/signed; boundary=u\n\n--u\n\
Content-Type: message/unknown\n\nfragment\n--u--\n";

fn multipart(subtype: &str, parts: &[&str]) -> String {
    let mut section = format!("Content-Type: multipart/{subtype}; boundary=b\n\n");
    for part in parts {
        write!(section, "--b\n{part}").unwrap();
    }
    section + "--b--\n"
}

fn mail(entity: &str) -> String {
    format!("From: a@b.c\nSubject: words\nMIME-Version: 1.0\n{entity}")
}

fn mailbox(messages: &[String]) -> String {
    messages.iter().fold(String::new(), |mailbox, message| {
        mailbox + "From someone@x Sat Jan  3 01:05:34 1996\n" + message + "\n"
    })
}

fn yenc_block(content: &[u8], header: &[u8]) -> Vec<u8> {
    let shifted: Vec<u8> = content.iter().map(|byte| byte.wrapping_add(42)).collect();
    [header, shifted.as_slice(), b"\n=yend size=8\n"].concat()
}

fn messages_with_a_block_or_a_section_gone_past() -> Vec<(String, Vec<u8>)> {
    [
            (
                "a block behind the opening line of another",
                mail(&format!(
                    "Content-Type: text/plain\n\nbegin 644 b\n=ybegin line=1 size=1 name=b\n{UUENCODED_PARTBODY}"
                )),
            ),
            (
                "a block among what looks like headers",
                mail(&multipart(
                    "mixed",
                    &[&format!("words\n{UUENCODED_PARTBODY}Note: words\n\nwords\n")],
                )),
            ),
            (
                "a block in the encoded text after the parts",
                mail(&format!(
                    "Content-Transfer-Encoding: quoted-printable\n{}{}",
                    multipart("mixed", &[HARMLESS_TEXT]),
                    UUENCODED_PARTBODY.replace('=', "=3D").replace('M', "=4D")
                )),
            ),
            (
                "a section of no subtype",
                mail(&multipart("mixed", &[HARMLESS_TEXT, ENCODED_PARTBODY]))
                    .replace("multipart/mixed", "multipart"),
            ),
    ]
    .map(|(name, message): (&str, String)| (name.to_owned(), message.into_bytes()))
    .into()
}

fn a_bounced_message_whose_content_headers_only_decoding_shows() -> String {
    mail(&format!(
        "Content-Transfer-Encoding: quoted-printable\n\nwords=20\n\nReceived: from x\n{}",
        mail(&multipart("mixed", &[HARMLESS_TEXT, ENCODED_PARTBODY]))
            .replace('=', "=3D")
            .replace("Content-T", "=43ontent-T")
    ))
}

fn messages_with_an_encoded_partbody_gone_past() -> Vec<(String, Vec<u8>)> {
    let mut messages: Vec<(String, Vec<u8>)> = [
        "html", "plain", "enriched", "richtext", "signed", "parallel",
    ]
    .iter()
    .map(|subtype| {
        let message = mail(&multipart(subtype, &[HARMLESS_TEXT, ENCODED_PARTBODY]));
        (format!("multipart/{subtype}"), message.into_bytes())
    })
    .collect();
    let with_disposition = ENCODED_PARTBODY
        .replace("application/octet-stream", "text/plain")
        .replace("\n\n", "\nContent-Disposition: unknown\n\n");
    let with_no_blank_line = ENCODED_PARTBODY.replace("\n\n", "\n");
    let past_its_blank_line = ENCODED_PARTBODY.replace("base64\n\n", "base64;\n\n");
    let unreadable_message = mail("Content-Type: message/unknown\n\nwords\n");
    let uuencoded_text = format!("Content-Type: text/plain\n\nwords\n{UUENCODED_PARTBODY}");
    messages.extend(
        [
            (
                "a part with an unknown disposition",
                mail(&multipart("mixed", &[HARMLESS_TEXT, &with_disposition])),
            ),
            (
                "a part after a section that cannot be read",
                mail(&multipart(
                    "mixed",
                    &[HARMLESS_TEXT, UNREADABLE_SECTION, ENCODED_PARTBODY],
                )),
            ),
            (
                "a bounced message whose content headers only decoding shows",
                a_bounced_message_whose_content_headers_only_decoding_shows(),
            ),
            (
                "a mailbox whose last message cannot be read",
                mailbox(&[mail(&uuencoded_text), unreadable_message]),
            ),
            (
                "a message of an unknown subtype",
                mail(&format!(
                    "Content-Type: message/unknown\n\n{}",
                    mail(ENCODED_PARTBODY)
                )),
            ),
            (
                "content before another encoding's line",
                mail(&format!(
                    "{ENCODED_PARTBODY}Content-Transfer-Encoding: 8bit\nwords\n"
                ))
                .replace("application/octet-stream; name=a.bin", "text/plain"),
            ),
            (
                "content before a yEnc block",
                mail(&multipart(
                    "mixed",
                    &[&format!(
                        "{ENCODED_PARTBODY}=ybegin line=128 size=1 name=x\nkk\n=yend size=1\n"
                    )],
                )),
            ),
            (
                "a part whose headers have no blank line after them",
                mail(&multipart("mixed", &[HARMLESS_TEXT, &with_no_blank_line])),
            ),
            (
                "a message whose headers go on past their blank line",
                mail(&past_its_blank_line),
            ),
            (
                "a message without a content header or sender",
                format!("Subject: words\n\nwords\n{UUENCODED_PARTBODY}"),
            ),
        ]
        .map(|(name, message)| (name.to_owned(), message.into_bytes())),
    );
    messages.extend(messages_a_mail_reader_reads_otherwise());
    messages.extend(messages_with_a_block_outside_a_body());
    let text = mail("Content-Type: text/plain\n\nwords\n").into_bytes();
    for (name, header) in [
        ("a yEnc block", &b"=ybegin line=128 size=8 name=a.bin\n"[..]),
        (
            "one part of a yEnc file",
            b"=ybegin part=1 line=128 size=8 name=a.bin\n=ypart begin=1 end=8\n",
        ),
        (
            "a second yEnc block",
            b"=ybegin line=128 size=1 name=x\nkk\n=yend size=1\n=ybegin line=128 size=8 name=a\n",
        ),
    ] {
        messages.push((
            name.to_owned(),
            [text.as_slice(), &yenc_block(b"PARTBODY", header)].concat(),
        ));
    }
    messages
}

fn messages_with_a_block_outside_a_body() -> Vec<(String, Vec<u8>)> {
    let block = format!(
        "words\nbegin-base64 644 a.bin\n{}\n====\n",
        Base64::encode_string(b"an attachment carrying PARTBODY inside")
    );
    let in_a_section = |before: &str, after: &str| {
        mail(&format!(
            "Content-Type: multipart/mixed; boundary=b\n\n{before}--b\n{HARMLESS_TEXT}--b--\n{after}"
        ))
    };
    let encoded = |encoding: &str, text: &str| {
        mail(&format!(
            "Content-Type: text/plain\nContent-Transfer-Encoding: {encoding}\n\n{text}\n"
        ))
    };
    [
        (
            "a block before the first delimiter",
            in_a_section(&block, ""),
        ),
        ("a block after the last delimiter", in_a_section("", &block)),
        (
            "a block in a text sent as base64",
            encoded("base64", &Base64::encode_string(block.as_bytes())),
        ),
        (
            "a block in a text sent as quoted-printable",
            encoded("quoted-printable", &block.replace('=', "=3D")),
        ),
    ]
    .map(|(name, message)| (name.to_owned(), message.into_bytes()))
    .into()
}

fn messages_a_mail_reader_reads_otherwise() -> Vec<(String, Vec<u8>)> {
    let page =
        "Content-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\n<p>=20</p>\n";
    let whole = mail(&multipart("mixed", &[page, ENCODED_PARTBODY]));
    let stated = "Content-Type: multipart/mixed; boundary=b\n";
    let stating = |another: &str| whole.replacen(stated, another, 1);
    let start_of_the_second_part = "\n--b\nContent-Type: application";
    let delimited = |another: &str| whole.replacen(start_of_the_second_part, another, 1);
    let base64_from = |line: &str| {
        mail(&multipart(
            "mixed",
            &[
                page,
                &ENCODED_PARTBODY.replace("\n\nYW4g", &format!("\n\n{line}YW4g")),
            ],
        ))
    };
    let quoted_printable = "Content-Type: text/html\n\
Content-Transfer-Encoding: quoted-printable\n\nPART=  \t\n=42ODY\n";
    let messages = [
        (
            "a line of filler dropped from base64",
            base64_from(&format!("{}\n", "?".repeat(1_100))),
        ),
        (
            "a delimiter and a tab",
            delimited("\n--b\t\nContent-Type: application"),
        ),
        (
            "a delimiter and other text",
            delimited("\n--bjunk\nContent-Type: application"),
        ),
        (
            "an indented delimiter",
            delimited("\n --b\nContent-Type: application"),
        ),
        (
            "a boundary that extends the one around it",
            mail(&multipart(
                "mixed",
                &[
                    page,
                    &multipart("mixed", &[page, ENCODED_PARTBODY])
                        .replace("boundary=b", "boundary=b--i")
                        .replace("--b\n", "--b--i\n")
                        .replace("--b--\n", "--b--i--\n"),
                ],
            )),
        ),
        (
            "a second content type",
            stating(&format!("{stated}Content-Type: text/plain\n")),
        ),
        (
            "a first content type",
            stating(&format!("Content-Type: text/plain\n{stated}")),
        ),
        (
            "two boundaries",
            stating("Content-Type: multipart/mixed; boundary=z; boundary=b\n"),
        ),
        (
            "a boundary in pieces",
            whole
                .replace("boundary=b", "boundary*0=\"b\"; boundary*1=c")
                .replace("--b", "--bc"),
        ),
        (
            "a blank before a colon",
            whole.replace("Encoding: base64", "Encoding : base64"),
        ),
        ("carriage returns alone", whole.replace('\n', "\r")),
        (
            "a mailbox with carriage returns alone",
            mailbox(std::slice::from_ref(&whole)).replace('\n', "\r"),
        ),
        (
            "a mailbox line holding a NUL",
            mailbox(&[mail(&ENCODED_PARTBODY.replace("YW4gYXR0", "YW4g\0YXR0"))]),
        ),
        ("base64 after padding", base64_from("YWI=\n")),
        ("base64 after padding on its line", base64_from("YWI=")),
        (
            "a soft break and blanks",
            mail(&multipart("mixed", &[page, quoted_printable])),
        ),
        (
            "uuencoding begun otherwise",
            mail(&format!(
                "Content-Type: text/plain\n\n{}",
                UUENCODED_PARTBODY.replace("begin 644", "Begin 0644")
            )),
        ),
    ];
    messages
        .into_iter()
        .map(|(name, message)| (name.to_owned(), message.into_bytes()))
        .collect()
}

fn native_results(directory: &Path, image: &Path, files: &[(String, Vec<u8>)]) -> Vec<Value> {
    let mut command = Command::new(&release_binaries().unwrap().debar);
    command
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--output.format=json-lines");
    for (index, (_, contents)) in files.iter().enumerate() {
        let path = directory.join(format!("{index:03}.eml"));
        write_file(&path, contents).unwrap();
        command.arg(path);
    }
    let output = command.output().unwrap();
    let mut results: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    results.sort_by_key(|result| result["path"].as_str().unwrap().to_owned());
    assert_eq!(results.len(), files.len());
    results
}

#[test]
fn every_part_of_a_mail_message_is_scanned_or_the_message_is_not_clean() {
    const REQUIREMENT: &str = "Every Part Of A Mail Message Is Scanned Or The Message Is Not Clean";
    let (directory, compiled) = databases("mail-every-part");

    let mut gone_past = messages_with_an_encoded_partbody_gone_past();
    gone_past.extend(messages_with_a_block_or_a_section_gone_past());
    for ((name, contents), result) in
        gone_past
            .iter()
            .zip(native_results(&directory, &compiled.image, &gone_past))
    {
        assert!(
            !contents.windows(8).any(|window| window == b"PARTBODY"),
            "{REQUIREMENT}: {name}: the encoded content is not in the message as written"
        );
        assert_eq!(
            result["verdict"], "detected",
            "{REQUIREMENT}: {name}: {result}"
        );
    }

    let kept = objects(
        &directory,
        &compiled.image,
        mail(&multipart("signed", &[ENCODED_PARTBODY, HARMLESS_TEXT])).as_bytes(),
    );
    assert_eq!(
        sorted_hashes(&children_of(&kept, &kept[0])),
        sorted_sha256(&[
            b"harmless words\n",
            b"an attachment carrying PARTBODY inside\n",
        ]),
        "{REQUIREMENT}"
    );

    for encoding in ["quoted-printable", "x-uuencode", "chunked"] {
        let within_one_another = |levels: usize| {
            let headers = format!("From: a@b.c\nContent-Transfer-Encoding: {encoding}\n\n");
            objects(
                &directory,
                &compiled.image,
                (headers.repeat(levels) + "words PARTBODY words\n").as_bytes(),
            )
        };
        let found = within_one_another(8);
        assert!(
            found.len() <= 8 * 4,
            "{REQUIREMENT}: {encoding}: {} objects",
            found.len()
        );
        assert_eq!(
            within_one_another(4).len() - within_one_another(3).len(),
            within_one_another(5).len() - within_one_another(4).len(),
            "{REQUIREMENT}: {encoding}"
        );
    }

    let not_scanned = [
        content_that_cannot_be_scanned().as_slice(),
        damaged_blocks_only_decoding_shows().as_slice(),
        uuencoded_files_no_reading_decodes().as_slice(),
        &[data_ended_by_a_delimiter_no_header_declares()],
        &a_part_only_the_text_as_written_shows(),
        &[data_only_the_text_as_written_goes_on_to_give()],
        &[two_documents_attached_with_a_malformed_escape_before_them()],
    ]
    .concat();
    let files: Vec<(String, Vec<u8>)> = not_scanned
        .iter()
        .map(|(named, message)| ((*named).to_owned(), message.clone().into_bytes()))
        .collect();
    for ((named, _), result) in
        not_scanned
            .iter()
            .zip(native_results(&directory, &compiled.image, &files))
    {
        assert_eq!(
            result["verdict"], "incomplete",
            "{REQUIREMENT}: {named}: {result}"
        );
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| { finding["limit"] == *named || finding["what"] == *named }),
            "{REQUIREMENT}: {named}: {result}"
        );
    }
}

fn damaged_blocks_only_decoding_shows() -> [(&'static str, String); 2] {
    [
        "=62egin-base64 644 a.bin\nd29yZHMg\nzz!z\nd29yZHMK\n=3D=3D=3D=3D\n",
        "=62egin 644 a.bin\n#86)C\nzz\n#86)C\n`\nend\n",
    ]
    .map(|block| {
        (
            "damaged-structure",
            mail(&format!(
                "Content-Transfer-Encoding: quoted-printable\n\nwords=20\n\n{block}"
            )),
        )
    })
}

fn uuencoded_files_no_reading_decodes() -> Vec<(&'static str, String)> {
    const DECODED_AS_IT_STANDS: &str = "begin 644 a.txt\n,=V]R9',@/2!W;W)D\n`\nend\n";
    let gone_past = |text: &str| {
        mail(&multipart(
            "html",
            &[&format!(
                "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{}\n",
                Base64::encode_string(text.as_bytes())
            )],
        ))
    };
    let looks_encoded = "Content-Transfer-Encoding: quoted-printable\n\n";
    let full_line = format!("M{}\n", "86%A".repeat(15));
    let with_a_mode_of_four_digits = format!("begin 0644 a.bin\n{full_line}`\nend\n");
    let quoted = format!("> begin 644 a.bin\n> {full_line}> `\n> end\n");
    let attached = |text: &str| {
        mail(&multipart(
            "mixed",
            &[&format!(
                "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{}",
                mail(&format!("Content-Type: text/plain\n\n{text}"))
            )],
        ))
    };
    let decoded_once_attached = DECODED_AS_IT_STANDS.replace('=', "=3D");
    [
        attached(&format!("words\n{decoded_once_attached}words\n{quoted}")),
        gone_past(&format!(
            "{looks_encoded}====\n{with_a_mode_of_four_digits}"
        )),
        gone_past(&format!(
            "\u{feff}{looks_encoded}====\n{with_a_mode_of_four_digits}"
        )),
        gone_past(&format!(
            "{looks_encoded}{DECODED_AS_IT_STANDS}words\n{quoted}"
        )),
        attached(&format!("words =zz words\n\n{quoted}")),
    ]
    .into_iter()
    .map(|message| ("uuencoded-file", message))
    .collect()
}

fn data_ended_by_a_delimiter_no_header_declares() -> (&'static str, String) {
    (
        "damaged-structure",
        mail(
            "Content-Transfer-Encoding: base64\n\nd29yZHMg\n--undeclared\n\
Content-Type: text/plain\n\nwords\n",
        ),
    )
}

fn content_that_cannot_be_scanned() -> [(&'static str, String); 21] {
    let nested_too_deep = String::from_utf8(nested_multiparts(70))
        .unwrap()
        .replace("PARTBODY", "words words");
    let text = |body: &str| mail(&format!("Content-Type: text/plain\n\n{body}"));
    let section = |stated: &str| {
        mail(&format!(
            "Content-Type: multipart/mixed{stated}\n\n--b\n{HARMLESS_TEXT}--b--\n"
        ))
    };
    [
        ("depth", mailbox(&[nested_too_deep, text("words\n")])),
        ("damaged-structure", section("")),
        ("damaged-structure", section("; boundary=another")),
        ("damaged-structure", section("; boundary=\"\"")),
        (
            "damaged-structure",
            mail(&multipart("signed", &[HARMLESS_TEXT, HARMLESS_TEXT])).replacen(
                "Content-Type",
                "words\nmore words\nContent-Type",
                1,
            ),
        ),
        (
            "damaged-structure",
            text("begin 644 a.bin\n#86)C\nzz\n#86)C\n`\nend\n"),
        ),
        (
            "binhex-file",
            text("words\n(This file must be converted with BinHex 4.0)\n\n:#(0PF'0[FQP`Eh*TE#!:\n"),
        ),
        (
            "uuencoded-file",
            text(&format!("> {}", UUENCODED_PARTBODY.replace('\n', "\n> "))),
        ),
        (
            "uuencoded-file",
            text("> begin-base64 644 a.bin\n> d29yZHM=\n> ====\n"),
        ),
        (
            "uuencoded-file",
            text("> =ybegin line=128 size=1 name=a\n> k\n> =yend size=1\n"),
        ),
        (
            "encrypted-mail-part",
            text("-----BEGIN PGP MESSAGE-----\nVersion: words\n\nwords\n"),
        ),
        (
            "encrypted-mail-part",
            text("> -----BEGIN PGP MESSAGE-----\n>\n> words\n"),
        ),
        (
            "encrypted-mail-part",
            text("-----BEGIN PGP MESSAGE-----\n\nwords\n-----END PGP MESSAGE-----\n"),
        ),
        (
            "damaged-structure",
            mail(&format!(
                "Content-Type: multipart/mixed; boundary=b\n\n--b\n{HARMLESS_TEXT}--bjunk\nwords\n--b--\n"
            )),
        ),
        (
            "damaged-structure",
            mail(&multipart("mixed", &[HARMLESS_TEXT, HARMLESS_TEXT])).replacen("--b", "--B", 1),
        ),
        (
            "damaged-structure",
            text("begin 644 a.bin\nM:&%R\nM:&%R\n`\nend\n"),
        ),
        (
            "damaged-structure",
            text("begin-base64 644 a.bin\nd29yZHM=\nwords, not an end\n"),
        ),
        (
            "mail-message-fragment",
            mail("Content-Type: message/partial; id=a; number=2; total=3\n\nd29yZHM=\n"),
        ),
        (
            "s-mime-message",
            mail(
                "Content-Type: application/pkcs7-mime; name=smime.p7m\n\
Content-Transfer-Encoding: base64\n\nMIAGCSqGSIb3DQEHAqCA\n",
            ),
        ),
        (
            "encrypted-mail-part",
            mail(&multipart("encrypted", &[HARMLESS_TEXT, HARMLESS_TEXT])),
        ),
        (
            "damaged-structure",
            mail(&multipart(
                "html",
                &["Content-Type: multipart/mixed\n\n--c\nwords\n--c--\n"],
            )),
        ),
    ]
}

fn catalogues_whose_texts_follow_the_header_at_once() -> [(String, Vec<u8>); 3] {
    ["8bit", "8-bit", "16bit"].map(|encoding| {
        (
            format!("a catalogue of translations in {encoding}"),
            format!(
                "From: a@b.c\nContent-Type: text/plain; charset=UTF-8\n\
Content-Transfer-Encoding: {encoding}\nNo account\n<b>Account:</b> %s\n\
<b>Status:</b> %s\nThe picture could not be read\n\nNo memory\n"
            )
            .into_bytes(),
        )
    })
}

fn ordinary_text_that_holds_a_line_like_a_separator() -> Vec<(String, Vec<u8>)> {
    let words = mail(HARMLESS_TEXT);
    let without_blank_lines = mailbox(&[words.clone(), words.clone(), words])
        .replace("\n\nFrom someone@x", "\nFrom someone@x");
    let like_a_separator = "From my experience of mail we went on.\n\nwords\n";
    [
        ("a mailbox of no blank lines", without_blank_lines),
        ("a text file", like_a_separator.to_owned()),
        (
            "a body",
            mail(&format!("Content-Type: text/plain\n\n{like_a_separator}")),
        ),
        (
            "a part",
            mail(&multipart(
                "mixed",
                &[&format!("Content-Type: text/plain\n\n{like_a_separator}")],
            )),
        ),
    ]
    .map(|(name, message)| (name.to_owned(), message.into_bytes()))
    .into()
}

fn ordinary_mail_longer_than_the_extra_content_held() -> [(String, Vec<u8>); 3] {
    const LONGER_THAN_THE_EXTRA_CONTENT_HELD: usize = 4_500_000;
    const MESSAGES: usize = 200;
    const LINE: &str = "Words and more words, one line of a letter like any other.\n";
    let letter = |length: usize| {
        mail(&format!(
            "Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n{}-- \nA. Name\n",
            LINE.repeat(length / LINE.len())
        ))
    };
    let letters = vec![letter(LONGER_THAN_THE_EXTRA_CONTENT_HELD / MESSAGES); MESSAGES];
    let encoded = Base64::encode_string(
        LINE.repeat(LONGER_THAN_THE_EXTRA_CONTENT_HELD / LINE.len())
            .as_bytes(),
    );
    let lines: String = encoded
        .as_bytes()
        .chunks(76)
        .flat_map(|line| [std::str::from_utf8(line).unwrap(), "\n"])
        .collect();
    [
        (
            "a mailbox of letters with a signature line".to_owned(),
            mailbox(&letters).into_bytes(),
        ),
        (
            "a long letter with a signature line".to_owned(),
            letter(LONGER_THAN_THE_EXTRA_CONTENT_HELD).into_bytes(),
        ),
        (
            "a long base64 text with the footer of a list".to_owned(),
            mail(&format!(
                "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{lines}\n\
_______________\nA list\n"
            ))
            .into_bytes(),
        ),
    ]
}

fn ordinary_mail_with_an_uuencoded_file() -> Vec<(String, Vec<u8>)> {
    const FILE: &str = "begin 644 a.txt\n,=V]R9',@/2!W;W)D\n`\nend\n";
    let as_quoted_printable = |text: &str| text.replace('=', "=3D");
    let mut messages = Vec::new();
    for blank_lines in ["\n", "\n\n", "\n\n\n\n"] {
        let body = format!("words{blank_lines}{FILE}\nwords\n");
        let plain = format!("Content-Type: text/plain\n\n{body}");
        let encoded = format!(
            "Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n{}",
            as_quoted_printable(&body)
        );
        let attached = format!("Content-Type: message/rfc822\n\n{}", mail(&plain));
        let attached_encoded = format!(
            "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{}",
            as_quoted_printable(&mail(&plain))
        );
        for (name, message) in [
            ("a body", mail(&plain)),
            ("an encoded body", mail(&encoded)),
            (
                "a part",
                mail(&multipart("mixed", &[HARMLESS_TEXT, &plain])),
            ),
            ("an encoded part", mail(&multipart("mixed", &[&encoded]))),
            (
                "a part gone past",
                mail(&multipart("html", &[&encoded, &plain])),
            ),
            (
                "an attached message",
                mail(&multipart("mixed", &[&attached])),
            ),
            (
                "an attached message in quoted-printable",
                mail(&multipart("mixed", &[&attached_encoded])),
            ),
            ("a mailbox", mailbox(&[mail(&encoded), mail(&plain)])),
        ] {
            messages.push((
                format!("an uuencoded file in {name}, behind {blank_lines:?}"),
                message.into_bytes(),
            ));
        }
    }
    messages
}

fn a_zip_of(contents: &[u8]) -> Vec<u8> {
    zip_archive(&[Member::stored("a.txt", contents)])
}

fn zip_attached(archive: &[u8]) -> String {
    format!(
        "Content-Type: application/zip\nContent-Transfer-Encoding: base64\n\n{}\n",
        Base64::encode_string(archive)
    )
}

fn a_part_only_the_text_as_written_shows() -> [(&'static str, String); 2] {
    let mut archive = a_zip_of(&b"words ".repeat(20));
    archive.truncate(80);
    let shown = zip_attached(&archive);
    let hidden_by_a_soft_break = shown.replace("zip\n", "zip\nSubject: words =\n");
    let other_data_once_decoded = shown.replace("UEsDBB", "UEsD\n=BB");
    [hidden_by_a_soft_break, other_data_once_decoded].map(|part| {
        let attached = format!(
            "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{}",
            mail(&part)
        );
        ("damaged-structure", mail(&multipart("mixed", &[&attached])))
    })
}

fn two_documents_attached_with_a_malformed_escape_before_them() -> (&'static str, String) {
    let sections = multipart(
        "mixed",
        &[
            &zip_attached(&a_zip_of(b"wor")),
            &zip_attached(&a_zip_of(b"words")),
        ],
    )
    .replace('=', "=3D")
    .replacen("--b\n", "words =zz words\n--b\n", 1);
    (
        "bytes-in-use",
        mail(&format!(
            "Content-Type: multipart/mixed; boundary=outer\n\n--outer\n{HARMLESS_TEXT}\n--outer\n\
Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{}\n\n--outer--\n",
            mail(&sections)
        )),
    )
}

fn data_only_the_text_as_written_goes_on_to_give() -> (&'static str, String) {
    const ENDS_ITS_LAST_GROUP: &str = "AAA";
    let longer_than_the_extra_content_held = vec![0u8; 20_000_000];
    let archive = zip_archive(&[Member::deflated(
        "a.txt",
        &longer_than_the_extra_content_held,
    )]);
    let message = mail(&format!(
        "Content-Type: application/zip\n\
X-A: b=0AContent-Type: multipart/mixed; boundary=3Dabcd=0A=0A--abcd=0AX-B: c\n\
Content-Transfer-Encoding: base64\n\nd29yZHMgd29y\n--abcd\n\
Content-Transfer-Encoding: base64\n\n{ENDS_ITS_LAST_GROUP}{}\n",
        Base64::encode_string(&archive)
    ));
    let attached = format!(
        "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{message}"
    );
    ("extra-content", mail(&multipart("mixed", &[&attached])))
}

fn ordinary_messages_attached_in_quoted_printable() -> Vec<(String, Vec<u8>)> {
    const LONG_TYPE: &str =
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    const PADDED_BASE64: &str =
        "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\nd29yZHMgd29yZA==\n";
    const LONGER_THAN_THE_EXTRA_CONTENT_HELD: usize = 5_000_000;
    const LINE: &str = "Words and more words, one line of a letter like any other.\n";
    let attached = |message: &str| {
        let encoded = message.replace('=', "=3D");
        mail(&format!(
            "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{encoded}"
        ))
        .into_bytes()
    };
    let attached_beside_a_text = |message: &str| {
        let encoded = message
            .replace('=', "=3D")
            .replace("wordprocessingml", "wordprocessing=\nml");
        mail(&format!(
            "Content-Type: multipart/mixed; boundary=outer\n\n--outer\n{HARMLESS_TEXT}\n--outer\n\
Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{encoded}\n\n--outer--\n"
        ))
        .into_bytes()
    };
    let document = |stated: &str, contents: &[u8]| {
        format!(
            "Content-Type: {stated}\nMIME-Version: 1.0\nContent-Transfer-Encoding: base64\n\
Content-Disposition: attachment; filename=\"a.docx\"\n\n{}\n\n",
            Base64::encode_string(&a_zip_of(contents))
        )
    };
    let parts = mail(&multipart(
        "mixed",
        &[
            HARMLESS_TEXT,
            "Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\na=20b\n",
        ],
    ))
    .replace("boundary=b", "boundary=\"--=_b\"")
    .replace("--b", "----=_b");
    let letter = |head: &str| {
        mail(&format!(
            "{head}\n{}",
            LINE.repeat(LONGER_THAN_THE_EXTRA_CONTENT_HELD / LINE.len())
        ))
    };
    vec![
        ("a message of parts, attached".to_owned(), attached(&parts)),
        (
            "a message of two documents, attached".to_owned(),
            attached_beside_a_text(&mail(&multipart(
                "mixed",
                &[
                    &zip_attached(&a_zip_of(b"w")),
                    &zip_attached(&a_zip_of(b"words")),
                ],
            ))),
        ),
        (
            "a message of two documents of whole groups, attached".to_owned(),
            attached_beside_a_text(&mail(&multipart(
                "mixed",
                &[
                    &zip_attached(&a_zip_of(b"wor")),
                    &zip_attached(&a_zip_of(b"words")),
                ],
            ))),
        ),
        (
            "a message that states its type first, attached".to_owned(),
            attached_beside_a_text(&format!(
                "Content-Type: multipart/mixed; boundary=b\nFrom: a@b.c\nSubject: s\n\n\
--b\n{PADDED_BASE64}\n--b\n{PADDED_BASE64}\n--b\n{PADDED_BASE64}\n--b--\n"
            )),
        ),
        (
            "a message of a text and three documents, attached".to_owned(),
            attached_beside_a_text(&mail(
                &multipart(
                    "mixed",
                    &[
                        "Content-Type: text/plain; charset=\"utf-8\"\nMIME-Version: 1.0\n\
Content-Transfer-Encoding: quoted-printable\n\nwords =C3=A9 and =\nwords\n",
                        &document("application/pdf", b"words"),
                        &document(LONG_TYPE, b"word"),
                        &document(LONG_TYPE, b"words of"),
                    ],
                )
                .replace("boundary=b", "boundary=\"----=_Next_Part\"")
                .replace("--b", "------=_Next_Part"),
            )),
        ),
        ("a long letter, attached".to_owned(), attached(&letter(""))),
        (
            "a long letter that states its type, attached".to_owned(),
            attached(&letter("Content-Type: text/plain\n")),
        ),
    ]
}

fn ordinary_uuencoded_files_encoded_again_with_each_forward() -> Vec<(String, Vec<u8>)> {
    const FILE: &str = "begin 644 a.txt\n,4$=/2D5.251/4T-6\n \nend\n";
    let as_quoted_printable = |text: &str| text.replace('=', "=3D").replace("\n \n", "\n=20\n");
    let mut message = mail(&multipart(
        "mixed",
        &[
            HARMLESS_TEXT,
            &format!("Content-Type: text/plain\n\nThe file:\n{FILE}"),
        ],
    ))
    .replace("boundary=b", "boundary=\"b0\"")
    .replace("--b", "--b0");
    let mut messages = Vec::new();
    for forwards in 1..=3 {
        let boundary = format!("b{forwards}");
        message = mail(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\n\n\
--{boundary}\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
a =3D b\n\n--{boundary}\nContent-Type: message/rfc822\n\
Content-Transfer-Encoding: quoted-printable\n\n{}\n--{boundary}--\n",
            as_quoted_printable(&message)
        ));
        for (line_ends, contents) in [
            ("LF", message.clone()),
            ("CR LF", message.replace('\n', "\r\n")),
        ] {
            messages.push((
                format!("an uuencoded file forwarded {forwards} times, with {line_ends}"),
                contents.into_bytes(),
            ));
        }
    }
    messages
}

fn ordinary_mailboxes(page: &str, attachment: &str) -> [(String, Vec<u8>); 2] {
    [
        (
            "a mailbox with a section that never closes".to_owned(),
            mailbox(&[
                mail(&multipart("mixed", &[page, attachment])).replace("--b--\n", ""),
                mail(HARMLESS_TEXT),
            ])
            .into_bytes(),
        ),
        (
            "a mailbox beginning with a quoted-printable message that quotes a header".to_owned(),
            mailbox(&[
                mail(
                    "Content-Transfer-Encoding: quoted-printable\n\n\
words=20\n--zz\nContent-Transfer-Encoding: base64\n",
                ),
                mail(&multipart("mixed", &[HARMLESS_TEXT, attachment])),
            ])
            .into_bytes(),
        ),
    ]
}

#[test]
fn an_ordinary_mail_message_with_nothing_detected_is_clean() {
    const REQUIREMENT: &str = "An Ordinary Mail Message With Nothing Detected Is Clean";
    const HTML: &str = "Content-Type: text/html; charset=utf-8\n\
Content-Transfer-Encoding: quoted-printable\n\n<p>words =3D words</p>\n";
    const PICTURE: &str = "Content-Type: image/gif; name=\"a.gif\"\n\
Content-Transfer-Encoding: base64\nContent-ID: <a@b>\n\
Content-Disposition: inline; filename=\"a.gif\"\n\nR0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7\n";
    const ATTACHMENT: &str = "Content-Type: text/csv; name=\"a.csv\"\n\
Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"a.csv\"\n\nYSxiCjEsMgo=\n";
    const SMIME_SIGNATURE: &str = "Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\n\
Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"smime.p7s\"\n\nMIAGCSqGSIb3DQEHAqCA\n";
    const PGP_SIGNATURE: &str = "Content-Type: application/pgp-signature; name=\"signature.asc\"\n\n\
-----BEGIN PGP SIGNATURE-----\n\niQEzBAEBCAAdFiEE\n=abcd\n-----END PGP SIGNATURE-----\n";
    const CALENDAR: &str = "Content-Type: text/calendar; charset=utf-8; method=REQUEST\n\n\
BEGIN:VCALENDAR\nMETHOD:REQUEST\nEND:VCALENDAR\n";
    const DELIVERY_STATUS: &str =
        "Content-Type: message/delivery-status\n\nReporting-MTA: dns; b.c\n\nAction: failed\n";
    const RECEIPT: &str = "Content-Type: message/disposition-notification\n\n\
Reporting-UA: b.c\nDisposition: manual-action/MDN-sent-manually; displayed\n";
    let (directory, compiled) = databases("mail-ordinary");
    let inner = |subtype: &str, parts: &[&str]| {
        multipart(subtype, parts)
            .replace("b\n", "c\n")
            .replace("--b", "--c")
    };
    let alternative = inner("alternative", &[HARMLESS_TEXT, HTML]);
    let attached = format!("Content-Type: message/rfc822\n\n{}", mail(HARMLESS_TEXT));
    let attached_page = format!("Content-Type: message/rfc822\n\n{}", mail(HTML));
    let mut messages: Vec<(String, Vec<u8>)> = [
        (
            "signed with S/MIME",
            multipart("signed", &[&alternative, SMIME_SIGNATURE]),
        ),
        (
            "signed with PGP",
            multipart("signed", &[HARMLESS_TEXT, PGP_SIGNATURE]),
        ),
        (
            "with a message attached",
            multipart("mixed", &[HARMLESS_TEXT, &attached, &attached_page]),
        ),
        (
            "a calendar invitation",
            multipart("alternative", &[HARMLESS_TEXT, HTML, CALENDAR]),
        ),
        (
            "a bounce",
            multipart("report", &[HARMLESS_TEXT, DELIVERY_STATUS, &attached]),
        ),
        (
            "a read receipt",
            multipart("report", &[HARMLESS_TEXT, RECEIPT]),
        ),
        (
            "a newsletter",
            multipart("alternative", &[HARMLESS_TEXT, HTML]),
        ),
        (
            "with attachments",
            multipart("mixed", &[&alternative, ATTACHMENT]),
        ),
        ("with a picture", multipart("related", &[HTML, PICTURE])),
    ]
    .iter()
    .flat_map(|(name, entity)| {
        let message = mail(entity);
        let from_the_network = message.replace('\n', "\r\n");
        [
            ((*name).to_owned(), message.into_bytes()),
            (format!("{name}, with CR LF"), from_the_network.into_bytes()),
        ]
    })
    .collect();
    messages.push((
        "a catalogue of translations, whose texts are set apart by zeros".to_owned(),
        b"\xde\x12\x04\x95\0\0\0\0\x01\0\0\0not found\0Project-Id-Version: x 1.0\n\
Language: de\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\
Content-Transfer-Encoding: 8bit\n\0nicht gefunden\0ja\0"
            .to_vec(),
    ));
    messages.extend(catalogues_whose_texts_follow_the_header_at_once());
    messages.extend(ordinary_text_that_holds_a_line_like_a_separator());
    messages.extend(ordinary_mail_longer_than_the_extra_content_held());
    messages.extend(ordinary_mail_with_an_uuencoded_file());
    messages.extend(ordinary_messages_attached_in_quoted_printable());
    messages.extend(ordinary_uuencoded_files_encoded_again_with_each_forward());
    messages.extend(ordinary_mailboxes(HTML, ATTACHMENT));
    for ((name, _), result) in
        messages
            .iter()
            .zip(native_results(&directory, &compiled.image, &messages))
    {
        assert_eq!(
            result["verdict"], "clean",
            "{REQUIREMENT}: {name}: {result}"
        );
    }
}

const CONTAINER_SIGNATURES: &str = "\
Test.Named:CL_TYPE_MAIL:*:^invoice__1_\\.exe$:*:*:*:*:*:*
Test.AnyContainer:*:*:^invoice__1_\\.exe$:7:7:0:0:77:*
Test.NoName:CL_TYPE_MAIL:*:^attachment$:3-5:4:*:*:*:*
Test.HighestBitLost:CL_TYPE_MAIL:*:^cafC_$:*:*:*:*:*:*
Test.PercentEncoded:CL_TYPE_MAIL:*:^caf__$:*:*:*:*:*:*
Test.CutAtTheEr:CL_TYPE_MAIL:*:^_P_P_P3P_P2P_Q$:*:*:*:*:*:*
Test.CutAtTheDash:CL_TYPE_MAIL:*:^_Rechnungb$:*:*:*:*:*:*
Test.CutAtAByteOfNoBits:CL_TYPE_MAIL:*:^ab$:*:*:*:*:*:*
Test.Dash:CL_TYPE_MAIL:*:^x_y$:*:*:*:*:*:*
Test.EmptyPart:CL_TYPE_MAIL:*:^empty$:0:0:*:*:*:*
Test.HeadersNameIt:CL_TYPE_MAIL:*:^stated$:*:*:*:*:*:*
Test.Unknown:CL_TYPE_MAIL:*:^unknown$:*:*:*:*:*:*
Test.Shown:CL_TYPE_MAIL:*:^mixedtextportion$:*:*:*:*:*:*
Test.Attached:CL_TYPE_MAIL:*:^textportion$:*:*:*:*:*:*
Test.Bounced:CL_TYPE_MAIL:*:^bounce$:*:*:*:*:*:*
Test.Yenc:CL_TYPE_MAIL:*:^y_1\\.bin$:3:3:*:*:*:*
Test.Large:CL_TYPE_MAIL:*:*:3000-3000:*:*:*:*:*
Test.OtherSize:CL_TYPE_MAIL:*:^invoice__1_\\.exe$:8-0:*:*:*:*:*
Test.Archive:CL_TYPE_ZIP:*:^invoice__1_\\.exe$:*:*:*:*:*:*
Test.LaterPosition:CL_TYPE_MAIL:*:*:*:*:*:1:*:*
Test.Encrypted:CL_TYPE_MAIL:*:*:*:*:1:*:*:*
";

const AN_ATTACHED_MESSAGE_WITH_A_FILE: &str = "Content-Type: message/rfc822\n\nFrom: c@d.e\nContent-Type: application/x; name=\"invoice (1).exe\"\nContent-Transfer-Encoding: base64\n\nQUJDREVGRw==\n";

type NamedPart = (&'static str, Vec<u8>, Vec<&'static str>);

fn with_an_attachment(headers: &str, body: &str) -> Vec<u8> {
    mail(&multipart(
        "mixed",
        &[&format!(
            "Content-Type: application/octet-stream{headers}\n\n{body}\n"
        )],
    ))
    .into_bytes()
}

fn messages_with_a_name_stated_in_each_way() -> Vec<NamedPart> {
    vec![
        (
            "a quoted name",
            with_an_attachment(
                "; name=\"invoice (1).exe\"\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.AnyContainer.UNOFFICIAL", "Test.Named.UNOFFICIAL"],
        ),
        (
            "an encoded name",
            with_an_attachment(
                "\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"=?utf-8?B?aW52b2ljZSAoMSkuZXhl?=\"",
                "QUJDREVGRw==",
            ),
            vec!["Test.AnyContainer.UNOFFICIAL", "Test.Named.UNOFFICIAL"],
        ),
        (
            "a name before other quoted words, on a line folded into none",
            mail(&multipart(
                "mixed",
                &["\tfilename=\"invoice (1).exe\"; size=7; x=\"y\"\nContent-Type: application/x\nContent-Transfer-Encoding: base64\n\nQUJDREVGRw==\n"],
            ))
            .into_bytes(),
            vec!["Test.AnyContainer.UNOFFICIAL", "Test.Named.UNOFFICIAL"],
        ),
        (
            "a name beside a disposition without one",
            with_an_attachment(
                "; name=\"invoice (1).exe\"\nContent-Disposition: attachment\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.Unknown.UNOFFICIAL"],
        ),
        (
            "a name outside ASCII, written as it is",
            with_an_attachment(
                "; name=\"caf\u{e9}\"\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.HighestBitLost.UNOFFICIAL"],
        ),
        (
            "a name outside ASCII, percent-encoded",
            with_an_attachment(
                "\nContent-Disposition: attachment; filename*=utf-8''caf%C3%A9\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.PercentEncoded.UNOFFICIAL"],
        ),
        (
            "a name outside ASCII, in an encoded word",
            with_an_attachment(
                "; name=\"=?utf-8?B?Y2Fmw6k=?=\"\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.HighestBitLost.UNOFFICIAL"],
        ),
        (
            "a Cyrillic name, in an encoded word",
            with_an_attachment(
                "\nContent-Disposition: attachment; filename=\"=?UTF-8?B?0JTQvtCz0L7QstC+0YAuZXhl?=\"\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.CutAtTheEr.UNOFFICIAL"],
        ),
        (
            "a name with a dash of typography, written as it is",
            with_an_attachment(
                "\nContent-Disposition: attachment; filename=\"Rechnung\u{2013}2024.exe\"\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.CutAtTheDash.UNOFFICIAL"],
        ),
        (
            "a percent-encoded name with a byte of no bits",
            with_an_attachment(
                "\nContent-Disposition: attachment; filename*=utf-8''ab%00.exe\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.CutAtAByteOfNoBits.UNOFFICIAL"],
        ),
        (
            "a name with a dash",
            with_an_attachment(
                "; name=\"x-y\"\nContent-Transfer-Encoding: base64",
                "QUJDREVGRw==",
            ),
            vec!["Test.Dash.UNOFFICIAL"],
        ),
    ]
}

fn messages_with_named_parts() -> Vec<NamedPart> {
    let large = Base64::encode_string(&[b'a'; 3000]);
    let yenc_named = |headers: &str| {
        mail(&multipart("mixed", &[&format!(
            "Content-Type: application/octet-stream{headers}\n\n=ybegin line=128 size=3 name=y 1.bin\t \nKKK\n=yend size=3\n"
        )]))
        .into_bytes()
    };
    vec![
        (
            "a text message attached without an encoding",
            mail(&multipart(
                "mixed",
                &["Content-Type: message/rfc822\n\nFrom: c@d.e\nContent-Type: text/plain\n\nwords\n"],
            ))
            .into_bytes(),
            vec![],
        ),
        (
            "no name",
            with_an_attachment("\nContent-Transfer-Encoding: base64", "QUJDRA=="),
            vec!["Test.NoName.UNOFFICIAL"],
        ),
        (
            "a page shown in the message",
            mail(&multipart(
                "mixed",
                &["Content-Type: text/html; name=page.html\n\n<p>hello</p>\n"],
            ))
            .into_bytes(),
            vec!["Test.Shown.UNOFFICIAL"],
        ),
        (
            "a message attached in base64",
            mail(&multipart(
                "mixed",
                &["Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\nRnJvbTogYUBiLmMK\n"],
            ))
            .into_bytes(),
            vec!["Test.Attached.UNOFFICIAL"],
        ),
        (
            "a yEnc file",
            yenc_named("; name=stated\nContent-Transfer-Encoding: x-yencode"),
            vec!["Test.Yenc.UNOFFICIAL"],
        ),
        (
            "a yEnc file whose headers state no encoding",
            yenc_named("; name=stated"),
            vec!["Test.HeadersNameIt.UNOFFICIAL"],
        ),
        (
            "a part that decodes to nothing",
            with_an_attachment("; name=empty\nContent-Transfer-Encoding: base64", "===="),
            vec!["Test.EmptyPart.UNOFFICIAL"],
        ),
        (
            "a bounced message",
            b"From: a@b.c\n\nReturned:\nReceived: from x by y\nSubject: x\nContent-Type: application/x\n\nbody\n".to_vec(),
            vec!["Test.Bounced.UNOFFICIAL"],
        ),
        (
            "a part longer than the scan size left",
            with_an_attachment("\nContent-Transfer-Encoding: base64", &large),
            vec!["Test.Large.UNOFFICIAL"],
        ),
        (
            "a text sent as it is",
            b"From: a@b.c\nContent-Type: text/plain; name=\"invoice (1).exe\"\n\nhello\n".to_vec(),
            vec![],
        ),
    ]
}

#[test]
fn a_container_signature_for_mail_is_tested_on_the_attachments_of_a_mail_message() {
    const REQUIREMENT: &str =
        "A Container Signature For Mail Is Tested On The Attachments Of A Mail Message";
    let directory = scratch_directory("mail-container-signatures").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [
        ("types.ftm", FILE_TYPES),
        ("local.cdb", CONTAINER_SIGNATURES),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "containers").unwrap();
    let input = directory.join("input");
    let cases = messages_with_a_name_stated_in_each_way()
        .into_iter()
        .chain(messages_with_named_parts());
    for (case, message, expected) in cases {
        write_file(&input, &message).unwrap();
        let found = comparison_report_objects(
            &compiled.image,
            &["--every-match", "--max-scan-size", "5000"],
            &input,
            &directory,
        )
        .unwrap();
        assert_eq!(distinct(&found[0]), expected, "{REQUIREMENT}: {case}");
        for part in found.iter().skip(1) {
            assert!(distinct(part).is_empty(), "{REQUIREMENT}: {case}");
        }
    }
    let around_a_message = mail(&multipart("mixed", &[AN_ATTACHED_MESSAGE_WITH_A_FILE]));
    write_file(&input, around_a_message.as_bytes()).unwrap();
    let found =
        comparison_report_objects(&compiled.image, &["--every-match"], &input, &directory).unwrap();
    let reported: Vec<_> = found.iter().map(distinct).collect();
    assert_eq!(
        reported,
        [
            vec![],
            vec!["Test.AnyContainer.UNOFFICIAL", "Test.Named.UNOFFICIAL"],
            vec![],
        ],
        "{REQUIREMENT}: a file in a message attached without an encoding"
    );
}

fn nested_multiparts(levels: usize) -> Vec<u8> {
    let mut message = String::from("From: a@b.c\n");
    for level in 1..=levels {
        write!(
            message,
            "Content-Type: multipart/mixed; boundary=b{level}\n\n--b{level}\n"
        )
        .unwrap();
    }
    message.push_str("Content-Type: application/octet-stream\n\nPARTBODY\n");
    for level in (1..=levels).rev() {
        writeln!(message, "--b{level}--").unwrap();
    }
    message.into_bytes()
}

fn part_and_alert(
    directory: &Path,
    image: &Path,
    contents: &[u8],
    recursion: &str,
) -> (bool, bool) {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let found = comparison_report_objects(
        image,
        &[
            "--every-match",
            "--max-recursion",
            recursion,
            "--alert-exceeds-max",
        ],
        &input,
        directory,
    )
    .unwrap();
    let part = sha256(b"PARTBODY\n");
    (
        found.iter().any(|object| object["sha256"] == part.as_str()),
        found.iter().any(|object| {
            detections(object)
                .iter()
                .any(|name| name == "Heuristics.Limits.Exceeded.MaxRecursion")
        }),
    )
}

#[test]
fn mime_parts_nested_more_than_64_deep_are_not_opened_whatever_the_recursion_limit() {
    const REQUIREMENT: &str =
        "MIME Parts Nested More Than 64 Deep Are Not Opened, Whatever The Recursion Limit";
    let (directory, compiled) = databases("mail-nesting");
    let inside_the_messages_own = |nested: usize| nested_multiparts(nested + 1);

    for recursion in ["65", "100", "1000"] {
        assert_eq!(
            part_and_alert(
                &directory,
                &compiled.image,
                &inside_the_messages_own(64),
                recursion
            ),
            (true, false),
            "{REQUIREMENT}: recursion limit {recursion}"
        );
        assert_eq!(
            part_and_alert(
                &directory,
                &compiled.image,
                &inside_the_messages_own(65),
                recursion
            ),
            (false, true),
            "{REQUIREMENT}: recursion limit {recursion}"
        );
    }
}

const IN_A_STYLE: &str = "\
Test.ImageInMail;Engine:51-255,Container:CL_TYPE_MAIL,Target:0;0;696d61676520627974657320
Test.ImageInAPage;Engine:51-255,Container:CL_TYPE_HTML,Target:0;0;696d61676520627974657320
";

fn text_with_an_image_in_its_style(before: &str, image: &[u8], after: &str) -> Vec<u8> {
    format!(
        "{before}<style>a{{b:url(data:image/png;base64,{})}}</style>{after}",
        Base64::encode_string(image)
    )
    .into_bytes()
}

fn message_of(kind: &str, text: &[u8]) -> Vec<u8> {
    format!(
        "From: a\nContent-Type: {kind}\nContent-Transfer-Encoding: base64\n\n{}\n",
        Base64::encode_string(text)
    )
    .into_bytes()
}

fn message_attaching(page: &[u8]) -> Vec<u8> {
    format!(
        "From: a\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/html\nContent-Disposition: attachment\nContent-Transfer-Encoding: base64\n\n{}\n--b--\n",
        Base64::encode_string(page)
    )
    .into_bytes()
}

fn mail_with_a_style_scanned(
    message: &[u8],
    trusted: &[u8],
    added: &[(&str, &str)],
    settings: &[&str],
) -> Value {
    let directory = scratch_directory("mail-style-images").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let types = format!("{FILE_TYPES}0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n");
    let listed = format!("{}:{}:Test.Listed:73\n", sha256(trusted), trusted.len());
    for (name, lines) in [
        ("types.ftm", types.as_str()),
        ("local.ldb", IN_A_STYLE),
        ("local.sfp", &listed),
    ]
    .into_iter()
    .chain(added.iter().copied())
    {
        write_file(&databases.join(name), lines.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let input = directory.join("message");
    write_file(&input, message).unwrap();

    let settings = [settings, &["--matching.every-match=true"]].concat();
    native_scan(&compiled.image, &settings, &input).unwrap()
}

fn found_in_the_style_of(
    message: &[u8],
    trusted: &[u8],
    added: &[(&str, &str)],
) -> (Vec<String>, String) {
    let scanned = mail_with_a_style_scanned(message, trusted, added, &[]);
    let mut names: Vec<String> = scanned["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort_unstable();
    names.dedup();
    (names, scanned["verdict"].as_str().unwrap().to_owned())
}

#[test]
fn an_image_in_the_style_of_a_messages_text_is_scanned_as_a_part_of_the_message() {
    const REQUIREMENT: &str =
        "An Image In The Style Of A Message's Text Is Scanned As A Part Of The Message";
    const LARGEST_TEXT: usize = 100 * 1024;
    let image = b"image bytes  ";
    let page = text_with_an_image_in_its_style("<html>", image, "<p>words</p></html>");
    let prose = text_with_an_image_in_its_style("words before ", image, " words after\n");
    let two = [
        text_with_an_image_in_its_style("words ", b"another image", ""),
        text_with_an_image_in_its_style("", image, " after"),
    ]
    .concat();
    let sized = |length: usize| {
        let words = " ".repeat(length - page.len());
        [&page[..], words.as_bytes()].concat()
    };
    let wide: Vec<u8> = page.iter().flat_map(|byte| [0, *byte]).collect();
    let off: &[(&str, &str)] = &[("own.cfg", "PHISHING:0x2\n")];
    let in_mail: &[&str] = &["Test.ImageInMail"];
    let in_both: &[&str] = &["Test.ImageInAPage", "Test.ImageInMail"];
    let in_the_page: &[&str] = &["Test.ImageInAPage"];
    let nothing: &[u8] = b"nothing here";
    let page_message = message_of("text/html", &page);

    for (case, contents, trusted, added, reported) in [
        ("a page", &page_message, nothing, &[][..], in_both),
        ("a trusted page", &page_message, &page, &[], in_mail),
        ("a trusted message", &page_message, &page_message, &[], &[]),
        ("switched off", &page_message, nothing, off, in_the_page),
        (
            "a page in UTF-16 no part is read as",
            &message_of("text/html", &wide),
            nothing,
            &[],
            in_mail,
        ),
        (
            "plain text",
            &message_of("text/plain", &prose),
            nothing,
            &[],
            in_mail,
        ),
        (
            "a trusted text",
            &message_of("text/plain", &prose),
            &prose,
            &[],
            in_mail,
        ),
        (
            "a second image",
            &message_of("text/plain", &two),
            nothing,
            &[],
            in_mail,
        ),
        (
            "an attached page",
            &message_attaching(&page),
            nothing,
            &[],
            in_the_page,
        ),
        (
            "the largest text",
            &message_of("text/html", &sized(LARGEST_TEXT)),
            nothing,
            &[],
            in_both,
        ),
        (
            "a larger text",
            &message_of("text/html", &sized(LARGEST_TEXT + 1)),
            nothing,
            &[],
            in_the_page,
        ),
    ] {
        let (names, verdict) = found_in_the_style_of(contents, trusted, added);
        let reported: Vec<String> = reported
            .iter()
            .map(|name| format!("{name}.UNOFFICIAL"))
            .collect();
        assert_eq!(names, reported, "{REQUIREMENT}: {case}");
        assert_eq!(
            verdict,
            if reported.is_empty() {
                "clean"
            } else {
                "detected"
            },
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn a_message_whose_text_has_an_image_in_its_style_left_unread_is_not_wholly_scanned() {
    const REQUIREMENT: &str =
        "A Message Whose Text Has An Image In Its Style Left Unread Is Not Wholly Scanned";
    const START_OF_A_PIECE: usize = 8_190;
    const UNDECODABLE: &str = "words <style>a{b:url(data:;base64,QR==)}</style>";
    let image = text_with_an_image_in_its_style(" more ", b"image bytes  ", " words\n");
    let whole = message_of("text/plain", &image);
    let cut = message_of("text/plain", &[UNDECODABLE.as_bytes(), &image].concat());
    let last = message_of("text/plain", UNDECODABLE.as_bytes());
    let scanned = |message: &[u8], settings: &[&str]| {
        mail_with_a_style_scanned(message, b"nothing here", &[], settings)
    };
    let little: &[&str] = &["--memory.container-reading=1KiB"];
    let ending = "</style> words\n";
    let styled = text_with_an_image_in_its_style("words ", b"image bytes  ", " words\n");
    let style = &styled[..styled.len() - ending.len()];
    let up_to_a_piece = "x".repeat(START_OF_A_PIECE - style.len());
    let cut_short = message_of(
        "text/plain",
        &[style, up_to_a_piece.as_bytes(), ending.as_bytes()].concat(),
    );

    let stopped_at_its_end = scanned(&cut_short, &[]);
    assert_eq!(
        stopped_at_its_end["verdict"], "incomplete",
        "{REQUIREMENT}: {stopped_at_its_end}"
    );
    assert!(
        stopped_at_its_end["findings"]
            .to_string()
            .contains("web-page-cut-short-at-a-style-end"),
        "{REQUIREMENT}: {stopped_at_its_end}"
    );

    let stopped = scanned(&cut, &[]);
    assert_eq!(stopped["verdict"], "incomplete", "{REQUIREMENT}");
    assert!(
        stopped["findings"]
            .to_string()
            .contains("web-page-style-after-undecodable-data"),
        "{REQUIREMENT}: {stopped}"
    );
    assert_eq!(scanned(&last, &[])["verdict"], "clean", "{REQUIREMENT}");
    let without_room = scanned(&whole, little);
    assert_eq!(
        without_room["verdict"], "incomplete",
        "{REQUIREMENT}: {without_room}"
    );
    assert!(
        without_room
            .to_string()
            .contains("memory.container-reading"),
        "{REQUIREMENT}: {without_room}"
    );
    assert_eq!(scanned(&whole, &[])["verdict"], "detected", "{REQUIREMENT}");
}

#[test]
fn the_images_of_a_text_take_no_room_from_a_part_before_it() {
    const REQUIREMENT: &str =
        "An Image In The Style Of A Message's Text Is Scanned As A Part Of The Message";
    const MARKED: &str = "--b\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\nTUFSS0VEIHBhcnQ=\n";
    let images: Vec<u8> = (b'a'..=b'h')
        .flat_map(|name| text_with_an_image_in_its_style("words ", &[name; 9], "\n"))
        .collect();
    let text = format!(
        "--b\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{}\n",
        Base64::encode_string(&images)
    );
    let holding = |parts: &[&str]| {
        format!(
            "From: a\nContent-Type: multipart/mixed; boundary=b\n\n{}--b--\n",
            parts.concat()
        )
        .into_bytes()
    };
    let marked: &[(&str, &str)] = &[("own.ndb", "Test.Marked:0:*:4d41524b4544207061\n")];
    let few: &[&str] = &["--limits.objects=6"];

    for (parts, verdict) in [
        ([MARKED, &text], "detected"),
        ([&text, MARKED], "incomplete"),
    ] {
        let scanned = mail_with_a_style_scanned(&holding(&parts), b"nothing here", marked, few);
        assert_eq!(scanned["verdict"], verdict, "{REQUIREMENT}: {scanned}");
    }
}
