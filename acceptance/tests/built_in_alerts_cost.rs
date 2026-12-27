#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod instructions_a_unit;
#[path = "builders/marked_executables.rs"]
#[allow(dead_code)]
mod marked_executables;

use instructions_a_unit::{Shape, assert_a_unit_costs_what_it_stands_for};
use marked_executables::polipos_called_from;

const FILE_TYPES: &str = "\
0:0:52494646:RIFF:CL_TYPE_ANY:CL_TYPE_RIFF
0:0:4d5a:MS-EXE:CL_TYPE_ANY:CL_TYPE_MSEXE
";
const LEAST_SHARE: f64 = 0.6;
const BRANCH_BYTES: u32 = 5;
const CODE_BYTES: u32 = 1 << 20;

fn riff_file(form: [u8; 4], chunk: &[u8], count: usize) -> Vec<u8> {
    [b"RIFF\0\0\0\0", &form[..], &chunk.repeat(count)].concat()
}

fn cursor(named: &'static str, chunk: &[u8], count: usize) -> Shape {
    Shape {
        named,
        document: riff_file(*b"ACON", chunk, count),
        the_same_objects_stored: riff_file(*b"WAVE", chunk, count),
        least_share_of_what_a_unit_stands_for: LEAST_SHARE,
    }
}

fn branches(named: &'static str, code_bytes: u32, leads_to: impl Fn(u32) -> u32) -> Shape {
    let calls: Vec<(u32, u32)> = (0..code_bytes / BRANCH_BYTES - 1)
        .map(|branch| (branch * BRANCH_BYTES, leads_to(branch)))
        .collect();
    let marked = polipos_called_from(&calls, code_bytes);
    Shape {
        named,
        document: marked.bytes(),
        the_same_objects_stored: marked.with_a_stack_of(0).bytes(),
        least_share_of_what_a_unit_stands_for: LEAST_SHARE,
    }
}

#[test]
fn a_unit_of_work_on_a_built_in_alert_costs_what_a_unit_stands_for() {
    let list_and_chunk = [&b"LIST\0\0\0\0fram"[..], b"junk\0\0\0\0"].concat();
    let far_apart = [&b"junk\xf0\x0f\0\0"[..], &[0; 0xff0]].concat();
    let shapes = [
        cursor("empty chunks", b"junk\0\0\0\0", 1 << 17),
        cursor("twice as many empty chunks", b"junk\0\0\0\0", 1 << 18),
        cursor("lists and chunks", &list_and_chunk, 1 << 17),
        cursor(
            "chunks as far apart as is read at once",
            &far_apart,
            1 << 11,
        ),
        branches("branches to one place", CODE_BYTES, |_| 0x40),
        branches("twice as many branches", 2 * CODE_BYTES, |_| 0x40),
        branches("branches to too few places", CODE_BYTES, |branch| {
            branch % 1279 * 8
        }),
        branches("branches out of the body", CODE_BYTES, |_| 0x10_0000),
    ];
    assert_a_unit_costs_what_it_stands_for("built-in-alerts-cost", FILE_TYPES, &shapes);
}
