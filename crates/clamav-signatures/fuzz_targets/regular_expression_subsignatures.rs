#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::ImageBuilder;

const PIECES: &[&str] = &[
    "a",
    "b",
    "\\xe9",
    ".",
    "|",
    "(",
    ")",
    "[",
    "]",
    "^",
    "$",
    "*",
    "+",
    "?",
    "-",
    "{2,3}",
    "{,2}",
    "{0}",
    "{ 1 , 2 }",
    "{65535}",
    "(?:",
    "(?=",
    "(?!",
    "(?<=",
    "(?<!",
    "(?>",
    "(?|",
    "(?i)",
    "(?^x:",
    "(?xx)",
    "(?<n>",
    "(?'n'",
    "\\k<n>",
    "\\k{ n }",
    "(?P=n)",
    "\\1",
    "\\2",
    "\\g{-1}",
    "\\g{+1}",
    "\\Q",
    "\\E",
    "\\N",
    "\\w",
    "\\b",
    "\\B",
    "\\Z",
    "[[:^alpha:]",
    "[[:lower:]]",
    "[[:<:]]",
    "[[:>:]]",
    "(?[",
    "&",
    "!",
    "])",
    "(?#",
    "#",
    " ",
    "\\g<1>",
    "(?1)",
    "\\K",
    "\\R",
    "\\p{Lu}",
    "(?C1)",
    "(?(1)",
    "(*pla:",
    "(*FAIL)",
    "(*UCP)",
    "(?n:",
    "(?J)",
    "(?a)",
    "\\X",
    "\\G",
    "\\P{^Latin}",
    "(?C{a}",
    "(?(DEFINE)",
    "(?(VERSION>=10)",
    "(?(<n>)",
    "(?(R)",
    "(?(R1)",
    "(?(R&n)",
    "(?(?=",
    "(?(?<!",
    "(?R)",
    "(?-1)",
    "(?+1)",
    "(?&n)",
    "\\g'n'",
    "(*:n)",
    "(*nlb:",
    "(*asr:",
    "(*CR)",
    "(*NOTEMPTY)",
    "(*NOTEMPTY_ATSTART)",
    "(*BSR_ANYCRLF)",
    "(*COMMIT)",
];
const MADE_OF_PIECES: u8 = 0;

fn expression_written_by(bytes: &[u8]) -> Vec<u8> {
    match bytes.split_first() {
        Some((&MADE_OF_PIECES, choices)) => choices
            .iter()
            .filter_map(|choice| PIECES.iter().cycle().nth(usize::from(*choice)))
            .flat_map(|piece| piece.bytes())
            .collect(),
        _ => bytes.to_vec(),
    }
}

fn fuzzed(data: &[u8]) {
    let Some(split) = data.iter().position(|byte| *byte == b'\n') else {
        return;
    };
    let (written, flags) = data.split_at(split);
    let expression = expression_written_by(written);
    let mut line = b"Fuzz.Regular;Target:0;0&1;41424344;0/".to_vec();
    line.extend(expression.into_iter().filter(|byte| *byte != b'\n'));
    line.push(b'/');
    line.extend(flags.iter().copied().filter(|byte| *byte != b'\n'));
    line.push(b'\n');
    let files = [DatabaseFile {
        name: "a.ldb",
        contents: &line,
    }];
    let mut builder = ImageBuilder::new();
    if compile(&files, &mut builder).is_ok() {
        let _ = builder.finish();
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
