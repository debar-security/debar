#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod instructions_a_unit;

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::vba_project::{CacheNumbers, compressed, vba_project_stream_caching};
use acceptance::word_6_document::{WordVersion, macro_entry, macro_table, word_document_stream};
use instructions_a_unit::{Shape, assert_a_unit_costs_what_it_stands_for};

const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2\n";
const COMMANDS_LENGTH_AT: usize = 0x11c;
const COMMANDS_AT: usize = 0x400;
const MOST_MODULES: usize = 1000;
const LEAST_SHARE: f64 = 0.3;

fn letters(length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| b'a' + u8::try_from((at * at + at / 7) % 26).unwrap())
        .collect()
}

fn project(shape: &'static str, caches: &[Vec<u8>], streams: &[Node]) -> Shape {
    let with = |changed: &dyn Fn(&[u8]) -> Vec<u8>| {
        let held = caches
            .iter()
            .map(|cache| Node::stream("_VBA_PROJECT", &changed(cache)))
            .chain(streams.iter().cloned())
            .collect();
        ole2_document(&[Node::storage("VBA", held)])
    };
    Shape {
        named: shape,
        document: with(&<[u8]>::to_vec),
        the_same_objects_stored: with(&|cache| vec![0; cache.len()]),
        least_share_of_what_a_unit_stands_for: LEAST_SHARE,
    }
}

fn word(shape: &'static str, commands: &[u8], after_them: &[u8]) -> Shape {
    let stream = word_document_stream(WordVersion::Six, commands, after_them);
    let mut without_commands = stream.clone();
    without_commands[COMMANDS_LENGTH_AT..COMMANDS_LENGTH_AT + 4].fill(0);
    let file = |stream: &[u8]| ole2_document(&[Node::stream("WordDocument", stream)]);
    Shape {
        named: shape,
        document: file(&stream),
        the_same_objects_stored: file(&without_commands),
        least_share_of_what_a_unit_stands_for: LEAST_SHARE,
    }
}

fn cache_of(modules: &[(&str, u32)]) -> Vec<u8> {
    vba_project_stream_caching(CacheNumbers::LittleEndian, modules)
}

fn table_of(entries: impl Iterator<Item = [u8; 24]>) -> Vec<u8> {
    let entries: Vec<[u8; 24]> = entries.collect();
    [
        &[0xff],
        macro_table(entries.len(), &entries.concat()).as_slice(),
    ]
    .concat()
}

fn projects() -> Vec<Shape> {
    let one = |source: &[u8]| Node::stream("One", &compressed(source));
    let offsets: Vec<(&str, u32)> = (0..u32::try_from(MOST_MODULES).unwrap())
        .map(|offset| ("One", 20_000 - 20 * offset))
        .collect();
    let names: Vec<String> = (0..MOST_MODULES).map(|at| format!("Module{at}")).collect();
    let numbered: Vec<(&str, u32)> = names.iter().map(|name| (name.as_str(), 0)).collect();
    let short_modules: Vec<Node> = names
        .iter()
        .map(|name| Node::stream(name, &compressed(b"End Sub\r\n")))
        .collect();
    let alike: Vec<String> = (0..MOST_MODULES)
        .map(|at| format!("AModuleOfALongNameNumbered{at:04}"))
        .collect();
    let streams_named_alike: Vec<Node> = alike
        .iter()
        .map(|name| Node::stream(&format!("{name}x"), b"other"))
        .collect();
    let alike: Vec<(&str, u32)> = alike.iter().map(|name| (name.as_str(), 0)).collect();
    let references = {
        let one = cache_of(&[]);
        let reference = &one[34..34 + 2 + usize::from(one[34])];
        [&one[..34], &reference.repeat(2000)].concat()
    };
    vec![
        project(
            "one long module",
            &[cache_of(&[("One", 0)])],
            &[one(&letters(400_000))],
        ),
        project(
            "a thousand short modules",
            &[cache_of(&numbered)],
            &short_modules,
        ),
        project(
            "a thousand places in one stream",
            &[cache_of(&offsets)],
            &[Node::stream("One", &[0xff; 20_100])],
        ),
        project(
            "a module beside a thousand streams of its name",
            &[cache_of(&[("One", 0)])],
            &vec![one(b"End Sub\r\n"); MOST_MODULES],
        ),
        project(
            "a thousand projects of one module",
            &vec![cache_of(&[("One", 0)]); MOST_MODULES],
            &[one(b"End Sub\r\n")],
        ),
        project(
            "a thousand modules that are not there",
            &[cache_of(&alike)],
            &streams_named_alike,
        ),
        project("thousands of references", &[references], &[]),
        project(
            "a cache without an end to its references",
            &[[&cache_of(&[])[..200], &[1; 200_000]].concat()],
            &[],
        ),
    ]
}

fn word_documents() -> Vec<Shape> {
    let place = |entries: usize| COMMANDS_AT + 4 + entries * 24;
    vec![
        word(
            "one long macro",
            &table_of(std::iter::once(macro_entry(9, 400_000, place(1)))),
            &letters(400_000),
        ),
        word(
            "a thousand short macros",
            &table_of((0..1000).map(|at| macro_entry(9, 40, place(1000) + at * 40))),
            &letters(40_000),
        ),
        word(
            "one macro listed under two hundred keys",
            &table_of((0..=200).map(|key| macro_entry(key, 4000, place(201)))),
            &letters(4000),
        ),
        word(
            "a table of macros past the end",
            &table_of((0..60_000).map(|at| macro_entry(9, 1 << 30, at))),
            &[],
        ),
        word(
            "commands that lead nowhere",
            &[&[0xff], [0x05, 0, 0].repeat(60_000).as_slice()].concat(),
            &[],
        ),
        word(
            "toolbars that look like tables",
            &[&[0xff, 0x12], vec![1; 200_000].as_slice()].concat(),
            &[],
        ),
    ]
}

#[test]
fn a_unit_of_work_on_the_modules_of_a_project_costs_what_it_stands_for() {
    assert_a_unit_costs_what_it_stands_for("office-project-cost", FILE_TYPES, &projects());
}

#[test]
fn a_unit_of_work_on_the_macros_of_a_word_6_document_costs_what_it_stands_for() {
    assert_a_unit_costs_what_it_stands_for("word-6-macro-cost", FILE_TYPES, &word_documents());
}
