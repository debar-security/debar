#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::process::Command;

use acceptance::encoded_script::{
    MARK, encoded_script, encoded_script_read_two_ways, encoded_script_stating, in_utf_16,
};
use acceptance::{
    CompiledImage, ScratchDirectory, compile, instruction_counter, release_binaries, run,
    scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:23407e5e:SCRENC:CL_TYPE_ANY:CL_TYPE_SCRENC
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_BYTES: usize = 32 * 1024;
const DOUBLINGS: u32 = 2;
const GROWS_AT_MOST_BY_TENTHS: u64 = 23;
const LARGEST_LENGTH: u32 = u32::MAX;
const LEVELS: [usize; 3] = [3, 6, DEEPEST];
const DEEPEST: usize = 12;

type Shape = (&'static str, fn(usize) -> Vec<u8>);
type NestedShape = (&'static str, fn(Vec<u8>, usize) -> Vec<u8>);

fn database() -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory("encoded-scripts-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn filled_with(one: &[u8], bytes: usize) -> Vec<u8> {
    one.repeat(bytes.div_ceil(one.len()))
}

fn in_a_text(content: &[u8]) -> Vec<u8> {
    [b"' ", content].concat()
}

fn in_a_page(language: &[u8], content: &[u8]) -> Vec<u8> {
    [b"<html>", language, content].concat()
}

fn stating_the_largest_length(script: &[u8]) -> Vec<u8> {
    encoded_script_stating(script, LARGEST_LENGTH)
}

const ASP: &[u8] = b"<%@ language=jscript.encode %>";
const SCRIPT_TAG: &[u8] = b"<script language=jscript.encode>";

fn blocks_in_blocks(innermost: Vec<u8>, depth: usize) -> Vec<u8> {
    (0..depth).fold(innermost, |inside, _| encoded_script(&inside))
}

fn blocks_in_blocks_texts_and_pages(innermost: Vec<u8>, depth: usize) -> Vec<u8> {
    let around: [&[&[u8]]; 4] = [&[], &[b"' "], &[b"<html>", SCRIPT_TAG], &[b"<html>", ASP]];
    around
        .iter()
        .cycle()
        .take(depth)
        .fold(innermost, |inside, before| {
            [before.concat(), encoded_script(&inside)].concat()
        })
}

fn blocks_read_two_ways_in_each_other(innermost: Vec<u8>, depth: usize) -> Vec<u8> {
    (0..depth).fold(innermost, |inside, _| {
        encoded_script_read_two_ways(&inside, b"")
    })
}

const NESTED: [NestedShape; 3] = [
    ("blocks in blocks", blocks_in_blocks),
    (
        "blocks in blocks, texts and pages",
        blocks_in_blocks_texts_and_pages,
    ),
    (
        "blocks read two ways in each other",
        blocks_read_two_ways_in_each_other,
    ),
];

fn split_in_many_ways(bytes: usize) -> Vec<u8> {
    filled_with(
        b"\xb1a\x81\x81\xe3\x81\x82\x8f\xa2\xaf\xe1a\x81\x30\x81\x30\x80a",
        bytes,
    )
}

const SHAPES: [Shape; 30] = [
    (
        "a text of a block every encoding splits in another way",
        |bytes| in_a_text(&stating_the_largest_length(&split_in_many_ways(bytes))),
    ),
    (
        "a text of small blocks every encoding splits in another way",
        |bytes| in_a_text(&filled_with(&encoded_script(&split_in_many_ways(1)), bytes)),
    ),
    (
        "a text of marks behind bytes every encoding splits in another way",
        |bytes| {
            let mark = stating_the_largest_length(b"");
            in_a_text(&filled_with(
                &[mark.split_at(12).0, &split_in_many_ways(1), b"\x81"].concat(),
                bytes,
            ))
        },
    ),
    (
        "blocks in blocks every encoding splits in another way",
        |bytes| {
            let characters = split_in_many_ways(1);
            (0..DEEPEST).fold(vec![b'x'; bytes], |inside, _| {
                encoded_script(&[characters.as_slice(), &inside].concat())
            })
        },
    ),
    ("blocks in blocks", |bytes| {
        blocks_in_blocks(vec![b'x'; bytes], DEEPEST)
    }),
    ("blocks in blocks, texts and pages", |bytes| {
        blocks_in_blocks_texts_and_pages(vec![b'x'; bytes], DEEPEST)
    }),
    ("a text of blocks read two ways", |bytes| {
        in_a_text(&filled_with(
            &encoded_script_read_two_ways(b"", b"x = 1"),
            bytes,
        ))
    }),
    (
        "a text of blocks whose marks stand behind a high byte",
        |bytes| {
            in_a_text(&filled_with(
                &[
                    b"\x81".as_slice(),
                    stating_the_largest_length(b"").split_at(12).0,
                ]
                .concat(),
                bytes,
            ))
        },
    ),
    ("a text behind a block of one high byte", |bytes| {
        in_a_text(&[encoded_script(b"\xe9"), filled_with(b"# ", bytes)].concat())
    }),
    ("a file of one block", |bytes| {
        encoded_script(&vec![b'x'; bytes])
    }),
    ("a file of escapes", |bytes| {
        encoded_script(&vec![b'<'; bytes / 2])
    }),
    ("a file of line ends", |bytes| {
        [
            encoded_script_stating(b"", 1).split_at(12).0,
            &vec![b'\n'; bytes],
        ]
        .concat()
    }),
    ("a file of high bytes", |bytes| {
        encoded_script(&vec![0xe9; bytes])
    }),
    ("a file of an odd number of high bytes", |bytes| {
        encoded_script(&vec![0xe9; bytes | 1])
    }),
    ("a file of blocks", |bytes| {
        filled_with(&encoded_script(b"x = 1"), bytes)
    }),
    ("a file of empty blocks", |bytes| {
        filled_with(&encoded_script(b""), bytes)
    }),
    ("a file of marks", |bytes| filled_with(MARK, bytes)),
    ("a file of blocks broken off", |bytes| {
        filled_with(encoded_script(b"").split_at(12).0, bytes)
    }),
    ("a text of blocks", |bytes| {
        in_a_text(&filled_with(&encoded_script(b"x = 1"), bytes))
    }),
    ("a text of marks", |bytes| {
        in_a_text(&filled_with(MARK, bytes))
    }),
    ("a text of number signs in a block", |bytes| {
        in_a_text(&stating_the_largest_length(&vec![0xa3; bytes]))
    }),
    ("a text of blocks stating the largest length", |bytes| {
        in_a_text(&filled_with(&stating_the_largest_length(b"x"), bytes))
    }),
    ("a text of one block in UTF-16", |bytes| {
        [
            b"\xff\xfe".as_slice(),
            &in_utf_16(
                &in_a_text(&encoded_script(&vec![b'x'; bytes / 2])),
                u16::to_le_bytes,
            ),
        ]
        .concat()
    }),
    ("a text of marks in UTF-16", |bytes| {
        [
            b"\xff\xfe".as_slice(),
            &in_utf_16(&in_a_text(&filled_with(MARK, bytes / 2)), u16::to_le_bytes),
        ]
        .concat()
    }),
    ("an ASP page of one block", |bytes| {
        in_a_page(ASP, &encoded_script(&vec![b'x'; bytes]))
    }),
    ("an ASP page of blocks", |bytes| {
        in_a_page(ASP, &filled_with(&encoded_script(b"x = 1"), bytes))
    }),
    ("an ASP page of text behind a block", |bytes| {
        in_a_page(
            ASP,
            &[encoded_script(b"x = 1"), filled_with(b"some words ", bytes)].concat(),
        )
    }),
    ("an ASP page of tags behind a block", |bytes| {
        in_a_page(
            ASP,
            &[encoded_script(b"x = 1"), filled_with(b"<a href=b>", bytes)].concat(),
        )
    }),
    ("a page of encoded scripts", |bytes| {
        in_a_page(
            b"",
            &filled_with(
                &[SCRIPT_TAG, &encoded_script(b"x = 1"), b"</script>"].concat(),
                bytes,
            ),
        )
    }),
    ("a page of marks", |bytes| {
        in_a_page(SCRIPT_TAG, &filled_with(MARK, bytes))
    }),
];

fn units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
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
fn encoded_scripts_of_any_shape_cost_what_they_are_charged_and_grow_in_step_with_their_length() {
    let (directory, compiled) = database();
    let input = directory.join("input");
    write_file(&input, b"a").unwrap();
    let started = instructions_to_scan(&compiled.image, &input, &directory);
    let charged_at_the_start = units_to_scan(&compiled.image, &input);
    let mut out_of_bounds = Vec::new();
    for (shape, file_of) in SHAPES {
        let mut before = None;
        for doubling in 0..DOUBLINGS {
            write_file(&input, &file_of(FEWEST_BYTES << doubling)).unwrap();
            let spent =
                instructions_to_scan(&compiled.image, &input, &directory).saturating_sub(started);
            let charged =
                units_to_scan(&compiled.image, &input).saturating_sub(charged_at_the_start);
            let line = format!("{shape}, doubled {doubling}: {spent} for {charged} units");
            println!("{line}");
            let grew_too_much =
                before.is_some_and(|before: u64| spent * 10 > before * GROWS_AT_MOST_BY_TENTHS);
            if spent > charged * MOST_INSTRUCTIONS_FOR_A_UNIT || grew_too_much {
                out_of_bounds.push(line);
            }
            before = Some(spent);
        }
    }
    assert_eq!(out_of_bounds, Vec::<String>::new());
}

#[test]
fn scripts_encoded_in_each_other_are_charged_in_step_with_how_deep_they_lie() {
    let (directory, compiled) = database();
    let input = directory.join("input");
    write_file(&input, b"a").unwrap();
    let charged_at_the_start = units_to_scan(&compiled.image, &input);
    for (shape, file_of) in NESTED {
        let charged_for = |depth| {
            write_file(&input, &file_of(vec![b'x'; FEWEST_BYTES], depth)).unwrap();
            units_to_scan(&compiled.image, &input).saturating_sub(charged_at_the_start)
        };
        let [shallow, deeper, deepest] = LEVELS.map(charged_for);
        println!("{shape}: {shallow} units, then {deeper}, then {deepest}");
        let for_a_level = |more: u64, fewer: u64, levels: usize| {
            more.saturating_sub(fewer) / u64::try_from(levels).unwrap()
        };
        let at_first = for_a_level(deeper, shallow, LEVELS[1] - LEVELS[0]);
        let at_last = for_a_level(deepest, deeper, LEVELS[2] - LEVELS[1]);
        assert!(
            at_last * 10 <= at_first * GROWS_AT_MOST_BY_TENTHS / 2,
            "{shape}: {at_last} units for a level after {at_first}"
        );
    }
}
