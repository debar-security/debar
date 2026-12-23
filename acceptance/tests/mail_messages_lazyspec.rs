#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:5375626a6563743a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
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
    let (top, parts) = opened(b"Path: news\nfrom: a@b\nSUBJECT: words\n\nMAILBODY PARTBOD\n");
    assert_eq!(top, "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(
        parts,
        sorted_sha256(&[b"MAILBODY PARTBOD\n"]),
        "{REQUIREMENT}"
    );

    for text in [
        format!("words\n{PART_IN_BASE64}"),
        format!("name: value\n\n{PART_IN_BASE64}"),
        format!("name: value\nno field\n{PART_IN_BASE64}"),
        "2026-12-23 10:00:01 INFO started\n2026-12-23 10:00:02 INFO done\n".to_owned(),
        "name: value\nContent-Type: text/plain\nContent-Transfer-Encoding: 7bit\n\nwords\n"
            .to_owned(),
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
            "--limits.extra-files=0",
        ])
        .arg("--image")
        .arg(&compiled.image)
        .arg(&input)
        .output()
        .unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(
        said.contains("\"incomplete\"") && said.contains("extra-files"),
        "{REQUIREMENT}: {said}"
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
