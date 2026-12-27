#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, instruction_counter,
    release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL
";
const PATTERNS: &str = "\
Test.Absent:0:*:6465626172206d6561737572656d656e74
Test.Attached:0:*:50415254424f4459
";
const NO_TIME_FOR_EXTRA_CONTENT: &str = "--limits.extra-content-work=1ms";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
const BYTES_OF_EACH_MESSAGE: usize = 96 * 1024;
const TWICE_THE_COST_IN_TENTHS: u64 = 22;

fn image(test: &str) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, test).unwrap();
    (directory, compiled)
}

struct Hostile {
    repeats: &'static str,
    start: String,
    repeated: String,
}

const NUMBER_OF_THE_TIME: &str = "NUMBER";

impl Hostile {
    fn repeated_times(&self, count: usize) -> String {
        if !self.repeated.contains(NUMBER_OF_THE_TIME) {
            return self.repeated.repeat(count);
        }
        (0..count)
            .map(|time| {
                self.repeated
                    .replace(NUMBER_OF_THE_TIME, &format!("{time:06}"))
            })
            .collect()
    }
}

fn headed(entity: &str) -> String {
    format!("From: a@b.c\nSubject: s\nMIME-Version: 1.0\n{entity}")
}

fn hostile(repeats: &'static str, start: &str, repeated: &str) -> Hostile {
    Hostile {
        repeats,
        start: headed(start),
        repeated: repeated.to_owned(),
    }
}

fn long_boundaries(before: &str) -> String {
    (0..100).fold(String::new(), |mut stated, number| {
        write!(
            stated,
            "; boundary=\"{before}{}{number:05}\"",
            "Q".repeat(480)
        )
        .unwrap();
        stated
    })
}

fn ever_longer_boundaries() -> String {
    (1..300).fold(String::new(), |mut stated, length| {
        write!(stated, "; boundary=\"{}\"", "Q".repeat(length)).unwrap();
        stated
    })
}

fn hostile_boundaries() -> [Hostile; 4] {
    [
        hostile(
            "near delimiters of long boundaries",
            &format!("Content-Type: multipart/mixed{}\n\n", long_boundaries("")),
            &format!("--{}XXXXX\n", "Q".repeat(480)),
        ),
        hostile(
            "near delimiters behind a comment",
            &format!("Content-Type: multipart/mixed{}\n\n", long_boundaries("")),
            &format!("--{}(c)XXXXX\n", "Q".repeat(480)),
        ),
        hostile(
            "delimiters that many boundaries start",
            &format!(
                "Content-Type: multipart/mixed{}\n\n",
                ever_longer_boundaries()
            ),
            &format!("--{}!\n", "Q".repeat(480)),
        ),
        hostile(
            "lines of dashes under boundaries of dashes",
            &format!("Content-Type: multipart/mixed{}\n\n", long_boundaries("-")),
            &format!("{}!\n", "-".repeat(900)),
        ),
    ]
}

const TEXT: &str = "Content-Type: text/plain\n\n";

fn messages_of_encoded_blocks() -> Vec<Hostile> {
    vec![
        hostile("yEnc starts", TEXT, "=ybegin a\nkk\n"),
        hostile("yEnc blocks", TEXT, "=ybegin a\nkkkkkkkkkk\n=yend\n"),
        hostile("uuencoded starts", TEXT, "begin 644 a\n"),
        hostile(
            "starts of every kind",
            TEXT,
            "begin 644 a\nbegin-base64 644 a\n=ybegin a\nk\n",
        ),
        hostile(
            "quoted starts",
            TEXT,
            "> begin 644 a\n> #86)C\n> =ybegin a\n",
        ),
        hostile("blocks among headers", "", "X-A: a\nbegin 644 a\n#86)C\n"),
        hostile("uuencoded blocks", TEXT, "begin 644 a\n#86)C\n`\nend\n"),
        hostile("loose uuencoded starts", TEXT, "Begin 1\n#86)C\n"),
        hostile(
            "base64 blocks",
            TEXT,
            "begin-base64 644 a\nQUJDREVGR0g=\n====\n",
        ),
    ]
}

fn hostile_undeclared_delimiters() -> [Hostile; 4] {
    [
        hostile(
            "parts between delimiters no header states",
            "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\nQUJD\n",
            "--q\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\nQUJD\n",
        ),
        hostile(
            "sections one inside another between delimiters no header states",
            "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\nQUJD\n",
            "--q\nContent-Type: multipart/mixed; boundary=z\nContent-Transfer-Encoding: base64\n\nQUJD\n--y\n",
        ),
        hostile(
            "parts between delimiters that no header states and none repeats",
            "Content-Transfer-Encoding: base64\n\nQUJD\n",
            "--NUMBER\nContent-Transfer-Encoding: base64\n\nQUJD\n",
        ),
        hostile(
            "such delimiters and lines of dashes",
            "Content-Transfer-Encoding: base64\n\nQUJD\n",
            "--NUMBER\nContent-Transfer-Encoding: base64\n\nQUJD\n--\n-\n--\n-\n",
        ),
    ]
}

fn hostile_messages() -> Vec<Hostile> {
    let long_boundary = "Q".repeat(950);
    let mut many_boundaries = String::new();
    for index in 0..400 {
        write!(many_boundaries, "; boundary=b{index}").unwrap();
    }
    let mut nested = String::new();
    for level in 0..60 {
        write!(
            nested,
            "Content-Type: multipart/mixed; boundary=b{level}\n\n--b{level}\n"
        )
        .unwrap();
    }
    vec![
        hostile(
            "attached files whose first line reads as a field",
            "Content-Type: multipart/mixed; boundary=b\n\n",
            "--b\nContent-Type: message/rfc822\n\nX-A: 1\n\nx\n",
        ),
        hostile(
            "attached messages with a stray line",
            "",
            "Content-Type: message/rfc822\n\nstray\nFrom: a\n",
        ),
        hostile(
            "attached messages",
            "",
            "Content-Type: message/rfc822\n\nFrom: a\n",
        ),
        hostile(
            "parts under a long boundary",
            &format!("Content-Type: multipart/mixed; boundary={long_boundary}\n\n"),
            &format!("--{long_boundary}\nx\n"),
        ),
        hostile(
            "parts of a dropped section",
            "Content-Type: multipart/html; boundary=q\n\n",
            "--q\nx\nContent-Type: message/x\n\ny\n",
        ),
        hostile(
            "small encoded parts",
            "Content-Type: multipart/html; boundary=q\n\n",
            "--q\nContent-Transfer-Encoding: base64\n\nQUJDREVGR0g=\n",
        ),
        hostile(
            "lines of dashes under many boundaries",
            &format!("Content-Type: multipart/mixed{many_boundaries}\n\n--b0\n\n"),
            "--b\n",
        ),
        hostile(
            "lines of dashes inside sixty sections",
            &nested,
            "-----------------b\n",
        ),
        hostile(
            "content headers",
            "",
            "Content-Type: a/b\nContent-Transfer-Encoding: base64\n",
        ),
        hostile(
            "sections one after another",
            "Content-Type: multipart/mixed; boundary=q\n\n",
            "--q\nContent-Type: multipart/mixed; boundary=z\n\n--z\n\nx\n",
        ),
        hostile(
            "lines that name BinHex",
            TEXT,
            "BinHexaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        ),
        hostile(
            "folded lines of dashes under a header's boundaries",
            &format!("Content-Type: multipart/mixed{many_boundaries}\n"),
            " --b\n",
        ),
        hostile(
            "boundaries of one header after another",
            "",
            &format!("Content-Type: multipart/x{many_boundaries}\n"),
        ),
        hostile("empty lines", TEXT, "\n"),
        hostile(
            "text before any delimiter",
            "Content-Type: multipart/mixed; boundary=q\n\n",
            "=ybegin a\nkk\n=yend\n",
        ),
        hostile(
            "encoded text that holds encoded blocks",
            "Content-Type: multipart/mixed; boundary=q\n\n",
            "--q\nContent-Transfer-Encoding: base64\n\nYmVnaW4gNjQ0IGEKIzg2KUMKYAplbmQK\n",
        ),
        hostile("lines of one byte", TEXT, "x\n"),
        hostile("carriage returns", TEXT, "x\r"),
    ]
}

fn hostile_mailboxes() -> Vec<Hostile> {
    let separated = |encoding: &str| {
        format!(
            "From a Sat Jan  3 01:05:34 2026\nFrom: a\nContent-Transfer-Encoding: {encoding}\n\n\
QUJD\n\nFrom a Sat Jan  3 01:05:34 2026\n{TEXT}"
        )
    };
    vec![
        Hostile {
            repeats: "lines behind an encoded message of a mailbox",
            start: separated("base64"),
            repeated: "QUJDREVGR0hJ\n".to_owned(),
        },
        Hostile {
            repeats: "blanks at line ends behind an encoded message of a mailbox",
            start: separated("quoted-printable"),
            repeated: "a=41 \n".to_owned(),
        },
        Hostile {
            repeats: "messages behind an encoded message of a mailbox",
            start: separated("x-unknown"),
            repeated: "From a Sat Jan  3 01:05:34 2026\nFrom: a\n\nbegin=20644 a\n\n".to_owned(),
        },
        Hostile {
            repeats: "messages of a mailbox",
            start: String::new(),
            repeated:
                "From a Sat Jan  3 01:05:34 2026\nx\nFrom: a\nContent-Type: message/x\n\ny\n\n"
                    .to_owned(),
        },
        Hostile {
            repeats: "undated separators of a mailbox before a content header",
            start: format!("From a Sat Jan  3 01:05:34 2026\n{}\n", headed("")),
            repeated: "From a\nTo: b\nContent-Type: multipart/x; boundary=q\n\n--q\n\nx\n\n"
                .to_owned(),
        },
        Hostile {
            repeats: "messages of a mailbox whose encoded parts stay open",
            start: String::new(),
            repeated: "From a Sat Jan  3 01:05:34 2026\nContent-Type: multipart/x; boundary=q\n\n\
--q\nContent-Transfer-Encoding: base64\n\nQUJD\n\n"
                .to_owned(),
        },
        Hostile {
            repeats: "messages of a mailbox whose sections stay open",
            start: String::new(),
            repeated: "From a Sat Jan  3 01:05:34 2026\nContent-Type: multipart/x; boundary=q\n\n\
--q\n\nx\n\n"
                .to_owned(),
        },
    ]
}

fn extra_work_units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["extra_content_work_units"].as_u64().unwrap()
}

fn instructions_to_scan(image: &Path, input: &Path, into: &Path, settings: &[&str]) -> u64 {
    let profile = into.join("callgrind.out");
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["scan", "--confinement.required=false", "--image"])
        .arg(image)
        .args(settings)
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

fn reading_again_is_charged_for_and_costs_twice_as_much_at_twice_the_length(
    name: &str,
    messages: impl IntoIterator<Item = Hostile>,
) {
    let (directory, compiled) = image(name);
    let input = directory.join("message");
    let mut too_costly = Vec::new();
    for message in messages {
        let of_length = |bytes: usize| {
            let count = bytes.div_ceil(message.repeated.len());
            let contents = [message.start.clone(), message.repeated_times(count)].concat();
            write_file(&input, contents.as_bytes()).unwrap();
            let spent = |settings: &[&str]| {
                instructions_to_scan(&compiled.image, &input, &directory, settings)
            };
            (
                spent(&[]).saturating_sub(spent(&[NO_TIME_FOR_EXTRA_CONTENT])),
                extra_work_units_to_scan(&compiled.image, &input),
            )
        };
        let (spent, charged) = of_length(BYTES_OF_EACH_MESSAGE);
        let (spent_on_twice, charged_for_twice) =
            of_length(BYTES_OF_EACH_MESSAGE.saturating_mul(2));
        let line = format!(
            "{}: {spent} instructions for {charged} units, {spent_on_twice} for {charged_for_twice} at twice the length",
            message.repeats
        );
        println!("{line}");
        let paid_for = |charged: u64| {
            charged
                .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
                .saturating_mul(MOST_WORK_DONE_FOR_THE_WORK_CHARGED)
        };
        if spent > paid_for(charged)
            || spent_on_twice > paid_for(charged_for_twice)
            || charged_for_twice > charged.saturating_mul(TWICE_THE_COST_IN_TENTHS) / 10
        {
            too_costly.push(line);
        }
    }
    assert_eq!(too_costly, Vec::<String>::new());
}

#[test]
fn reading_a_hostile_message_again_is_charged_for_and_costs_twice_as_much_when_it_is_twice_as_long()
{
    reading_again_is_charged_for_and_costs_twice_as_much_at_twice_the_length(
        "mail-reading-cost",
        hostile_messages(),
    );
}

#[test]
fn reading_a_message_of_encoded_blocks_again_is_charged_for_and_costs_twice_as_much_when_it_is_twice_as_long()
 {
    reading_again_is_charged_for_and_costs_twice_as_much_at_twice_the_length(
        "mail-reading-cost-blocks",
        messages_of_encoded_blocks(),
    );
}

#[test]
fn reading_a_message_of_hostile_boundaries_again_is_charged_for_and_costs_twice_as_much_when_it_is_twice_as_long()
 {
    reading_again_is_charged_for_and_costs_twice_as_much_at_twice_the_length(
        "mail-reading-cost-boundaries",
        hostile_boundaries(),
    );
}

#[test]
fn reading_a_message_of_undeclared_delimiters_again_is_charged_for_and_costs_twice_as_much_when_it_is_twice_as_long()
 {
    reading_again_is_charged_for_and_costs_twice_as_much_at_twice_the_length(
        "mail-reading-cost-delimiters",
        hostile_undeclared_delimiters(),
    );
}

#[test]
fn reading_a_hostile_mailbox_again_is_charged_for_and_costs_twice_as_much_when_it_is_twice_as_long()
{
    reading_again_is_charged_for_and_costs_twice_as_much_at_twice_the_length(
        "mail-reading-cost-mailboxes",
        hostile_mailboxes(),
    );
}

#[test]
fn parts_read_again_never_take_the_memory_a_part_detected_before_them_needs() {
    const PARTS: usize = 40_000;
    let (directory, compiled) = image("mail-reading-memory");
    let boundary = "Q".repeat(950);
    let message = format!(
        "{}Content-Type: multipart/mixed; boundary={boundary}\n\n--{boundary}\n\n{}\
--{boundary}\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n\
YW4gYXR0YWNobWVudCBjYXJyeWluZyBQQVJUQk9EWSBpbnNpZGUK\n--{boundary}--\n",
        headed(""),
        format!("--{boundary}\nx\n").repeat(PARTS),
    );
    let input = directory.join("message");
    write_file(&input, message.as_bytes()).unwrap();

    let found = comparison_report_objects(&compiled.image, &[], &input, &directory).unwrap();

    assert_eq!(found[0]["verdict"], "strong_indicator", "{}", found[0]);
}

#[test]
fn a_chain_of_attached_messages_gives_no_more_objects_than_it_has_messages() {
    let (directory, compiled) = image("mail-reading-chain");
    let input = directory.join("message");
    let in_base64 = "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n";
    for (between, innermost) in [
        ("", format!("{in_base64}d29yZHMgd29yZHMgd29yZHMK\n")),
        ("stray\n", format!("{in_base64}d29yZHMgd29yZHMgd29yZHMK\n")),
        (
            "",
            format!("{in_base64}RnJvbTogYQoKYmVnaW4gNjQ0IGEKIzg2KUMKYAplbmQK\n"),
        ),
        ("", "\nbegin-base64 644 a\nQUJDREVGR0g=\n====\n".to_owned()),
    ] {
        for messages in [4usize, 8, 14] {
            let message = headed(&format!(
                "{}{innermost}",
                format!("Content-Type: message/rfc822\n\n{between}From: a\n").repeat(messages)
            ));
            write_file(&input, message.as_bytes()).unwrap();
            let found =
                comparison_report_objects(&compiled.image, &["--every-match"], &input, &directory)
                    .unwrap();
            assert!(
                found.len() <= messages.saturating_add(4),
                "{messages} messages give {} objects",
                found.len()
            );
        }
    }
}
