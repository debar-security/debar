#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::{
    CompiledImage, ScratchDirectory, compile, instruction_counter, release_binaries, run,
    scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:52656365697665643a20:Raw mail:CL_TYPE_ANY:CL_TYPE_MAIL
";
const RULES_THAT_NO_LINE_HOLDS: usize = 300;
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
const BYTES_OF_A_FOLDED_LINE: usize = 900;
const HEADED: &str = "From: a@b.c\nSubject: s\n";
const BYTES_OF_EACH_MESSAGE: usize = 64 * 1024;
const DEPTHS: [usize; 3] = [1, 8, 63];
const NESTED_COSTS_AT_MOST_TIMES_ONE_SECTION: u64 = 4;

fn file_types() -> String {
    (0..RULES_THAT_NO_LINE_HOLDS).fold(FILE_TYPES.to_owned(), |mut rules, number| {
        writeln!(
            rules,
            "0:0:46726f6d3a20{number:08x}:Rule {number}:CL_TYPE_ANY:CL_TYPE_MAIL"
        )
        .unwrap();
        rules
    })
}

fn image(test: &str) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), file_types().as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, test).unwrap();
    (directory, compiled)
}

fn sections(subtype: &str, depth: usize) -> String {
    sections_delimited_by(subtype, depth, "b")
}

fn sections_delimited_by(subtype: &str, depth: usize, boundary: &str) -> String {
    let mut nested = String::from("From: a@b.c\nSubject: s\nMIME-Version: 1.0\n");
    for level in 0..depth {
        write!(
            nested,
            "Content-Type: multipart/{subtype}; boundary=\"{boundary}{level}\"\n\n--{boundary}{level}\n"
        )
        .unwrap();
    }
    nested
}

fn filled(start: &str, repeated: &str) -> String {
    let left = BYTES_OF_EACH_MESSAGE.saturating_sub(start.len());
    format!("{start}{}", repeated.repeat(left.div_ceil(repeated.len())))
}

fn folded(start: &str, parameter: &str) -> String {
    filled(
        start,
        &format!(
            "{}\n",
            parameter.repeat(BYTES_OF_A_FOLDED_LINE.div_euclid(parameter.len()))
        ),
    )
}

fn numbered(start: &str, line: impl Fn(usize) -> String) -> String {
    let mut message = start.to_owned();
    for number in 0.. {
        if message.len() >= BYTES_OF_EACH_MESSAGE {
            break;
        }
        message.push_str(&line(number));
    }
    message
}

fn repeated_lines() -> Vec<(&'static str, String)> {
    vec![
        ("empty lines", "\n".to_owned()),
        ("lines of one byte", "x\n".to_owned()),
        ("carriage returns", "x\r".to_owned()),
        ("long lines", format!("{}\n", "x".repeat(900))),
        ("lines of a dash", "-\n".to_owned()),
        ("lines of a dash and a parenthesis", "-(\n".to_owned()),
        ("comments after a dash", format!("-{}\n", "(".repeat(200))),
        ("delimiters of no section", "--q\n".to_owned()),
        ("names of headers", "a:\n".to_owned()),
        ("content types", "Content-Type: a/b\n".to_owned()),
        (
            "encodings",
            "Content-Transfer-Encoding: base64\n".to_owned(),
        ),
        (
            "names of many encodings",
            format!("Content-Transfer-Encoding:{}\n", " b x8 qp".repeat(100)),
        ),
        ("folded parameters", " a=b\n".to_owned()),
        ("folded names", " name=a\n".to_owned()),
        (
            "parameters of content types",
            format!("Content-Type: a/b{}\n", ";a=b".repeat(240)),
        ),
        (
            "names close to a media type",
            "\n--b0\nContent-Type: mmuuiixxtteeaassaaggee/a\n\n".to_owned(),
        ),
        ("uuencoded blocks", "begin 644 a\n#86)C\n\n\n".to_owned()),
        ("dropped bytes", "\0\0\0\0\0\n".to_owned()),
        ("starts of mail", "From: a\n".to_owned()),
        ("starts of received mail", "Received: \n".to_owned()),
        (
            "near notices of BinHex",
            "(This file must be converted with BinHex 4.1\n".to_owned(),
        ),
        (
            "lines that name BinHex",
            format!("BinHex{}\n", "a".repeat(40)),
        ),
        ("starts of uuencoded blocks", "begin 644 a\n".to_owned()),
        ("uuencoded lines", "#86)C\n".to_owned()),
        ("starts of yEnc blocks", "=ybegin line=1\n".to_owned()),
        (
            "attached messages",
            "Content-Type: message/rfc822\n\nFrom: a\n".to_owned(),
        ),
    ]
}

fn headers_of_many_parameters() -> Vec<(String, String)> {
    let in_a_part = sections("mixed", 1);
    vec![
        (
            "parameters of a header".to_owned(),
            filled(&format!("{HEADED}Content-Type: text/plain"), "; a=\"b\""),
        ),
        (
            "a header that quotes on".to_owned(),
            filled(&format!("{HEADED}Content-Type: text/plain; a=\"\n"), " b\n"),
        ),
        (
            "a header that quotes on without folding".to_owned(),
            filled(&format!("{HEADED}Content-Type: text/plain; a=\"\n"), "b\n"),
        ),
        (
            "one header naming encodings".to_owned(),
            filled(&format!("{HEADED}Content-Transfer-Encoding:"), " b x8 qp"),
        ),
        (
            "one long folded header of parameters without an equals sign".to_owned(),
            folded(&format!("{in_a_part}Content-Type: a/b;\n"), " :b"),
        ),
        (
            "one long folded header of empty quoted parameters".to_owned(),
            folded(&format!("{in_a_part}Content-Type: a/b;\n"), " a:\"\""),
        ),
        (
            "one long folded header of media types in one header".to_owned(),
            folded(&format!("{in_a_part}Content-Type: a/b\n"), " a/"),
        ),
        (
            "one long folded header of known media types in one header".to_owned(),
            folded(&format!("{in_a_part}Content-Type: text/b\n"), " text/"),
        ),
        (
            "one long folded header of unfinished continuations".to_owned(),
            folded(&format!("{in_a_part}Content-Type: a/b;\n"), " id*0*=*"),
        ),
        (
            "a folded parameter for every line, each another one".to_owned(),
            numbered(&in_a_part, |number| format!(" name={number:06}\n")),
        ),
        (
            "header parameters of a few bytes".to_owned(),
            filled(
                &in_a_part,
                &format!("Content-Type:a/b;{}\n", "id=\"\"".repeat(150)),
            ),
        ),
        (
            "parameters of a header without a media type, each another one".to_owned(),
            numbered(&in_a_part, |number| {
                (0..50).fold(
                    "\nContent-Type: 1/2;".to_owned(),
                    |mut header, parameter| {
                        write!(header, " name**=''{number:x}{parameter:02x}").unwrap();
                        header
                    },
                )
            }),
        ),
        (
            "content types of an attached message, each parameter another one".to_owned(),
            numbered(
                &format!("{HEADED}Content-Type: message/rfc822\n\n"),
                |number| {
                    (0..250).fold("Content-Type: a/b".to_owned(), |mut header, parameter| {
                        write!(header, ";id={number:03}{parameter:03}").unwrap();
                        header
                    }) + "\n"
                },
            ),
        ),
    ]
}

fn messages_of_one_section() -> Vec<(String, String)> {
    let in_a_part = sections("mixed", 1);
    vec![
        (
            "lines that start as mail does".to_owned(),
            filled(&format!("{HEADED}\n"), "Fabcde\n"),
        ),
        (
            "encoded words".to_owned(),
            filled(HEADED, "Subject: =?utf-8?q?a?= =?utf-8?b?YQ==?=\n"),
        ),
        ("messages of a mailbox".to_owned(), filled("", "From a\n\n")),
        (
            "messages of a mailbox with a body".to_owned(),
            filled("", "From a\nFrom: a\n\nx\n\n"),
        ),
        (
            "parts of a few bytes".to_owned(),
            filled(&in_a_part, "\n--b0\nContent-Type: a/b\n\nab"),
        ),
        (
            "dashes compared with the boundaries of dashes".to_owned(),
            filled(
                &sections_delimited_by("mixed", 62, &"-".repeat(300)),
                &format!("{}z\n", "-".repeat(600)),
            ),
        ),
        (
            "parts with a header and lines of text".to_owned(),
            filled(&in_a_part, "\tb\n\n multipart/\n--b0\n"),
        ),
    ]
}

fn hostile_messages() -> Vec<(String, String)> {
    const LEAVES: [(&str, &str); 4] = [
        ("no header", ""),
        ("text", "Content-Type: text/plain\n\n"),
        (
            "quoted-printable",
            "Content-Transfer-Encoding: quoted-printable\n\n",
        ),
        (
            "an attached message",
            "Content-Type: message/rfc822\n\nFrom: a\n\n",
        ),
    ];
    let mut messages = Vec::new();
    for depth in DEPTHS {
        for (named, line) in repeated_lines() {
            messages.push((
                format!("{named} inside {depth} sections"),
                filled(&sections("mixed", depth), &line),
            ));
        }
        for (leaf, headers) in LEAVES {
            for subtype in ["related", "signed"] {
                messages.push((
                    format!("lines in a part of {leaf} inside {depth} {subtype} sections"),
                    filled(&format!("{}{headers}", sections(subtype, depth)), "x\n"),
                ));
            }
        }
    }
    messages.extend(headers_of_many_parameters());
    messages.extend(messages_of_one_section());
    messages
}

struct WorkUnits {
    walking: u64,
    reading_again: u64,
}

fn work_units_to_scan(image: &Path, input: &Path) -> WorkUnits {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    let units = |of: &str| measured[of].as_u64().unwrap();
    WorkUnits {
        walking: units("work_units"),
        reading_again: units("extra_content_work_units"),
    }
}

fn instructions_to_scan(image: &Path, input: &Path, into: &Path) -> u64 {
    let profile = into.join("callgrind.out");
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["scan", "--confinement.required=false", "--image"])
        .arg(image)
        .arg(input)
        .output()
        .unwrap();
    assert!(!output.stdout.is_empty(), "the scan wrote no result");
    let text = std::fs::read_to_string(&profile).unwrap();
    text.lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

#[test]
fn walking_a_message_never_costs_more_than_twice_what_it_is_charged_at_any_depth() {
    let (directory, compiled) = image("mail-walk-cost");
    let input = directory.join("message");
    write_file(&input, b"From: a\n").unwrap();
    let started = instructions_to_scan(&compiled.image, &input, &directory);
    let mut too_costly = Vec::new();
    for (named, message) in hostile_messages() {
        write_file(&input, message.as_bytes()).unwrap();
        let spent =
            instructions_to_scan(&compiled.image, &input, &directory).saturating_sub(started);
        let units = work_units_to_scan(&compiled.image, &input);
        let charged = units.walking.saturating_add(units.reading_again);
        let paid_for = charged
            .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
            .saturating_mul(MOST_WORK_DONE_FOR_THE_WORK_CHARGED);
        let line = format!("{named}: {spent} instructions for {charged} units");
        println!("{line}");
        if spent > paid_for {
            too_costly.push(line);
        }
    }
    assert_eq!(too_costly, Vec::<String>::new());
}

#[test]
fn lines_that_delimit_nothing_are_not_read_again_for_each_section_around_them() {
    const LINES: usize = 1024 * 1024;
    let (directory, compiled) = image("mail-walk-depth");
    let input = directory.join("message");
    let charged_at = |depth: usize| {
        let message = format!("{}{}", sections("mixed", depth), "x\n".repeat(LINES));
        write_file(&input, message.as_bytes()).unwrap();
        work_units_to_scan(&compiled.image, &input).walking
    };
    let in_one = charged_at(1);
    let in_many = charged_at(63);
    assert!(
        in_many <= in_one.saturating_mul(NESTED_COSTS_AT_MOST_TIMES_ONE_SECTION),
        "{in_many} units inside 63 sections, {in_one} inside one"
    );
}
