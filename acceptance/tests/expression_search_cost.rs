#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
const TRIGGER: &str = "trigger";
const TRIGGER_IN_HEXADECIMAL: &str = "74726967676572";
const NEVER_THERE: &str = r"(~)\1";
const NO_FILE_TYPES: &[u8] = b"0:0:7e7e7e7e7e7e7e7e:Never there:CL_TYPE_ANY:CL_TYPE_MAIL\n";
const TRIED_AT_EVERY_LENGTH: [usize; 2] = [512, 1024];
const TRIED_ONCE_AT_EVERY_START: [usize; 2] = [4 * 1024, 8 * 1024];

struct ExpressionShape {
    named: &'static str,
    expression: String,
    repeated: &'static str,
    lengths: [usize; 2],
}

fn shape(
    named: &'static str,
    expression: &str,
    repeated: &'static str,
    lengths: [usize; 2],
) -> ExpressionShape {
    ExpressionShape {
        named,
        expression: format!("{expression}{NEVER_THERE}"),
        repeated,
        lengths,
    }
}

fn shapes() -> Vec<ExpressionShape> {
    let every_length = TRIED_AT_EVERY_LENGTH;
    let every_start = TRIED_ONCE_AT_EVERY_START;
    vec![
        shape("a run up to one byte", r"a[^\n]*/x", "a", every_start),
        shape(
            "a run that meets that byte",
            r"a[^\n]*/x",
            "a/",
            every_length,
        ),
        shape("a run up to a set", "a[a-d]*[w-z]", "a", every_length),
        shape(
            "a run up to scattered bytes",
            "a[abdf]*[egik]",
            "a",
            every_length,
        ),
        shape("a run up to a group", r"a[^\n]*(/)", "a", every_length),
        shape(
            "a run up to a lookahead",
            r"a[^\n]*(?=/)",
            "a",
            every_length,
        ),
        shape("a run up to a capture", r"(a)[^\n]*\1x", "a", every_length),
        shape("a short run", r"a[^\n]*?/x", "a", every_start),
        shape(
            "a short run that meets its end",
            r"a[^\n]*?/x",
            "a/",
            every_length,
        ),
        shape(
            "a short run up to a group",
            r"a[^\n]*?(/)",
            "a",
            every_length,
        ),
        shape("a repeated group", "a(?:aa)*x", "a", every_length),
        shape("a repeated captured group", "a(aa)*x", "a", every_length),
        shape("literal bytes", "aaaaaaaaaax", "a", every_start),
        shape("starts that fail at once", "ax", "a", every_start),
        shape("starts that are never there", "[abdf]x", "e", every_start),
        shape(
            "empty runs",
            &format!("a{}x", "[cd]*[ef]*".repeat(10)),
            "a",
            every_start,
        ),
        shape(
            "runs of one byte",
            &format!("a{}x", "c+a+".repeat(10)),
            "ac",
            every_start,
        ),
        shape(
            "alternatives",
            &format!("a(?:{}c)", "b|".repeat(20)),
            "a",
            every_start,
        ),
        shape(
            "groups",
            &format!("a{}x", "()".repeat(20)),
            "a",
            every_start,
        ),
        shape(
            "many groups",
            &format!("a{}x", "()".repeat(400)),
            "a",
            every_length,
        ),
        shape(
            "tests between bytes",
            &format!("a{}x", r"\B".repeat(20)),
            "a",
            every_start,
        ),
        shape("a long capture", r"a([ab]{200})\1x", "a", every_length),
        shape(
            "lookaheads",
            &format!("a{}x", "(?!x)".repeat(20)),
            "a",
            every_start,
        ),
        shape(
            "lookbehinds",
            &format!("a{}x", "(?<=a)".repeat(20)),
            "a",
            every_start,
        ),
        shape(
            "atomic groups",
            &format!("a{}x", "(?>a)".repeat(20)),
            "a",
            every_start,
        ),
    ]
}

fn compiled(directory: &Path, shape: &ExpressionShape) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(
        &databases.join("local.ldb"),
        format!(
            "Test.Expression;Target:0;0&1;{TRIGGER_IN_HEXADECIMAL};0/{}/\n",
            shape.expression
        )
        .as_bytes(),
    )
    .unwrap();
    write_file(&databases.join("types.ftm"), NO_FILE_TYPES).unwrap();
    compile(&databases, directory, "expression-search")
        .unwrap()
        .image
}

fn object(repeated: &str, length: usize) -> Vec<u8> {
    let repeats = length.div_euclid(repeated.len());
    format!("{TRIGGER}{}", repeated.repeat(repeats)).into_bytes()
}

fn instructions_and_units(image: &Path, input: &Path, into: &Path) -> (u64, u64) {
    let profile = into.join("callgrind.out");
    let output = run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["cut_by_the_scan_time_limit"], 0);
    let instructions = std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap();
    (instructions, report["work_units"].as_u64().unwrap())
}

#[test]
fn searching_an_expression_never_costs_more_than_twice_what_it_is_charged_at_any_length() {
    let mut too_costly = Vec::new();
    for shape in shapes() {
        let directory = scratch_directory("expression-search-cost").unwrap();
        let image = compiled(&directory, &shape);
        let input = directory.join("object");
        write_file(&input, TRIGGER.as_bytes()).unwrap();
        let (started, charged_at_the_start) = instructions_and_units(&image, &input, &directory);
        for length in shape.lengths {
            write_file(&input, &object(shape.repeated, length)).unwrap();
            let (spent, charged) = instructions_and_units(&image, &input, &directory);
            let spent = spent.saturating_sub(started);
            let charged = charged.saturating_sub(charged_at_the_start);
            let line = format!(
                "{} in {length} bytes: {spent} instructions for {charged} units",
                shape.named
            );
            println!("{line}");
            if spent
                > charged
                    .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
                    .saturating_mul(MOST_WORK_DONE_FOR_THE_WORK_CHARGED)
            {
                too_costly.push(line);
            }
        }
    }
    assert_eq!(too_costly, Vec::<String>::new());
}
