#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::{compile, release_binaries, scratch_directory, write_file};
use base64ct::{Base64, Encoding as _};
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const MARKS: usize = 24;
const STREAMS_OF_SMALL_SECTORS: usize = 12;
const LINES_IN_A_LONG_PART: usize = 60;
const ROOM_STEP: u64 = 64;
const ROOM_WHERE_ALL_FITS: u64 = 12 * 1024;
const SCANNED_AT_ONCE: usize = 4;

fn mark(number: usize) -> String {
    format!("mark-of-part-{number:02}")
}

fn encoded_part(number: usize, lines: usize) -> String {
    let text = format!("{}{}", "words of a part\n".repeat(lines), mark(number));
    let encoded = Base64::encode_string(text.as_bytes());
    encoded.as_bytes().chunks(76).fold(
        String::from("--b\nContent-Transfer-Encoding: base64\n\n"),
        |mut part, line| {
            part.push_str(std::str::from_utf8(line).unwrap());
            part.push('\n');
            part
        },
    )
}

fn part_with_an_encoded_block(number: usize, lines: usize) -> String {
    format!(
        "--b\nContent-Type: a/b; name=n{number}\n\n{}{}\nbegin 644 a\n#86)C\n`\nend\n",
        "words of a part\n".repeat(lines),
        mark(number)
    )
}

fn mail_of(numbers: std::ops::Range<usize>, lines: usize) -> String {
    let mut mail = String::from(
        "From: a@b.c\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n",
    );
    for number in numbers {
        mail.push_str(&if number % 2 == 0 {
            encoded_part(number, lines)
        } else {
            part_with_an_encoded_block(number, lines)
        });
    }
    mail
}

fn a_message_in_a_stream() -> Vec<u8> {
    let mail = mail_of(0..MARKS, LINES_IN_A_LONG_PART);
    ole2_document(&[Node::stream("Mail", mail.as_bytes())])
}

fn messages_in_small_sectors() -> Vec<u8> {
    const EACH: usize = MARKS / STREAMS_OF_SMALL_SECTORS;
    let streams: Vec<Node> = (0..STREAMS_OF_SMALL_SECTORS)
        .map(|stream| {
            let mail = mail_of(stream * EACH..(stream + 1) * EACH, LINES_IN_A_LONG_PART);
            Node::stream(&format!("Mail{stream:02}"), mail.as_bytes())
        })
        .collect();
    ole2_document(&streams)
}

fn in_another(document: &[u8]) -> Vec<u8> {
    ole2_document(&[
        Node::stream("Document", document),
        Node::stream("Beside", b"a stream beside it"),
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    marks: u32,
    names_the_room: bool,
}

struct FromARoomOn {
    bytes: u64,
    found: Found,
}

const fn from(bytes: u64, marks: u32, names_the_room: bool) -> FromARoomOn {
    FromARoomOn {
        bytes,
        found: Found {
            marks,
            names_the_room,
        },
    }
}

struct Document {
    named: &'static str,
    bytes: Vec<u8>,
    known_to_be_found: &'static [FromARoomOn],
}

const IN_A_STREAM: &[FromARoomOn] = &[
    from(0, 0x00aa_aaaa, true),
    from(832, 0x00ff_ffff, true),
    from(6784, 0x00ff_ffff, false),
];
const IN_SMALL_SECTORS: &[FromARoomOn] = &[
    from(0, 0x00aa_aaaa, true),
    from(384, 0x00ff_ffff, true),
    from(448, 0x00aa_aaaa, true),
    from(832, 0x00aa_aaab, true),
    from(1216, 0x00aa_aaaf, true),
    from(1600, 0x00aa_aabf, true),
    from(1920, 0x00aa_aaff, true),
    from(1984, 0x00aa_aabf, true),
    from(2048, 0x00aa_aaff, true),
    from(2240, 0x00aa_abff, true),
    from(2304, 0x00aa_aaff, true),
    from(2368, 0x00aa_abff, true),
    from(2560, 0x00aa_afff, true),
    from(2944, 0x00aa_bfff, true),
    from(3008, 0x00af_ffff, true),
    from(3200, 0x00bf_ffff, true),
    from(3264, 0x00af_ffff, true),
    from(3328, 0x00bf_ffff, true),
    from(3648, 0x00ff_ffff, true),
    from(4928, 0x00ff_ffff, false),
];
const IN_A_STREAM_OF_ANOTHER: &[FromARoomOn] = &[
    from(0, 0x00aa_aaaa, true),
    from(2176, 0x00ff_ffff, true),
    from(8192, 0x00ff_ffff, false),
];
const IN_SMALL_SECTORS_OF_ANOTHER: &[FromARoomOn] = &[
    from(0, 0x00aa_aaaa, true),
    from(384, 0x00ff_ffff, true),
    from(448, 0x00aa_aaaa, true),
    from(2240, 0x00aa_aaab, true),
    from(2624, 0x00aa_aaaf, true),
    from(2944, 0x00aa_aabf, true),
    from(3328, 0x00aa_aaff, true),
    from(3392, 0x00aa_aabf, true),
    from(3456, 0x00aa_aaff, true),
    from(3648, 0x00aa_abff, true),
    from(3712, 0x00aa_aaff, true),
    from(3776, 0x00aa_abff, true),
    from(3968, 0x00aa_afff, true),
    from(4352, 0x00aa_bfff, true),
    from(4416, 0x00af_ffff, true),
    from(4608, 0x00bf_ffff, true),
    from(4672, 0x00af_ffff, true),
    from(4736, 0x00bf_ffff, true),
    from(4992, 0x00ff_ffff, true),
    from(6336, 0x00ff_ffff, false),
];

fn known_at(steps: &[FromARoomOn], room: u64) -> Found {
    steps
        .iter()
        .rev()
        .find(|step| step.bytes <= room)
        .unwrap()
        .found
}

fn found_in(result: &Value) -> Found {
    let marks = result["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| {
            let name = detection["name"].as_str().unwrap();
            1u32 << name.split('.').nth(1).unwrap().parse::<u32>().unwrap()
        })
        .fold(0, |all, one| all | one);
    let names_the_room = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["limit"] == "container-reading");
    Found {
        marks,
        names_the_room,
    }
}

fn found_within(room: u64, image: &Path, inputs: &[std::path::PathBuf]) -> Vec<Found> {
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["scan", "--confinement.required=false", "--threads.scans=1"])
        .arg("--matching.every-match=true")
        .arg(format!("--memory.container-reading={room}B"))
        .arg("--image")
        .arg(image)
        .args(inputs)
        .output()
        .unwrap();
    let results: Vec<Found> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| found_in(&serde_json::from_str(line).unwrap()))
        .collect();
    assert_eq!(results.len(), inputs.len());
    results
}

fn as_steps(found: &[(u64, Found)]) -> String {
    let mut steps = String::new();
    let mut before = None;
    for (room, now) in found {
        if before != Some(now) {
            let Found {
                marks,
                names_the_room,
            } = now;
            write!(steps, "from({room}, {marks:#x}, {names_the_room}), ").unwrap();
        }
        before = Some(now);
    }
    steps
}

#[test]
fn a_message_in_an_ole2_document_loses_no_part_in_any_little_room_it_was_once_read_in() {
    let documents = [
        Document {
            named: "a message in a stream",
            bytes: a_message_in_a_stream(),
            known_to_be_found: IN_A_STREAM,
        },
        Document {
            named: "messages in small sectors",
            bytes: messages_in_small_sectors(),
            known_to_be_found: IN_SMALL_SECTORS,
        },
        Document {
            named: "a message in a stream of a document in another",
            bytes: in_another(&a_message_in_a_stream()),
            known_to_be_found: IN_A_STREAM_OF_ANOTHER,
        },
        Document {
            named: "messages in small sectors of a document in another",
            bytes: in_another(&messages_in_small_sectors()),
            known_to_be_found: IN_SMALL_SECTORS_OF_ANOTHER,
        },
    ];
    let directory = scratch_directory("mail-in-ole2-documents-in-little-room").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let signatures: String = (0..MARKS).fold(String::new(), |mut all, number| {
        let body = acceptance::lowercase_hex(mark(number).as_bytes());
        writeln!(all, "Mark.{number:02}:0:*:{body}").unwrap();
        all
    });
    write_file(&databases.join("marks.ndb"), signatures.as_bytes()).unwrap();
    let image = compile(&databases, &directory, "marks").unwrap().image;
    let inputs: Vec<_> = documents
        .iter()
        .enumerate()
        .map(|(number, document)| {
            let input = directory.join(format!("document-{number}"));
            write_file(&input, &document.bytes).unwrap();
            input
        })
        .collect();

    let next = AtomicU64::new(0);
    let found = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..SCANNED_AT_ONCE {
            scope.spawn(|| {
                loop {
                    let room = next.fetch_add(ROOM_STEP, Ordering::Relaxed);
                    if room > ROOM_WHERE_ALL_FITS {
                        break;
                    }
                    let within = found_within(room, &image, &inputs);
                    found.lock().unwrap().push((room, within));
                }
            });
        }
    });
    let mut found = found.into_inner().unwrap();
    found.sort_unstable_by_key(|(room, _)| *room);

    for (number, document) in documents.iter().enumerate() {
        let of_this: Vec<(u64, Found)> = found
            .iter()
            .map(|(room, within)| (*room, within[number]))
            .collect();
        let steps = as_steps(&of_this);
        println!("{}: {steps}", document.named);
        for (room, now) in of_this {
            let known = known_at(document.known_to_be_found, room);
            assert_eq!(
                known.marks & !now.marks,
                0,
                "{} within {room} bytes: {now:x?}, once {known:x?}; now {steps}",
                document.named
            );
            assert!(
                known.names_the_room || !now.names_the_room,
                "{} within {room} bytes names the room; now {steps}",
                document.named
            );
        }
        let all = Found {
            marks: (1 << MARKS) - 1,
            names_the_room: false,
        };
        assert_eq!(
            found.last().unwrap().1[number],
            all,
            "{}: {steps}",
            document.named
        );
    }
}
