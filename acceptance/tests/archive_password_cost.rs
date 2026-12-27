#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

use acceptance::zip_encryption::{CheckBytes, Locked, locked_archive};
use work_cost::{Shape, each_costs_what_it_is_charged_with};

const FILE_TYPES: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";
const PASSWORDS: usize = 20_000;
const LISTED: &[u8] = b"listed";

fn passwords() -> Vec<u8> {
    let others = (0..PASSWORDS).map(|number| format!("Own;Engine:81-255;0;other{number}\n"));
    std::iter::once("Own;Engine:81-255;0;listed\n".to_owned())
        .chain(others)
        .collect::<String>()
        .into_bytes()
}

fn letters(length: usize) -> Vec<u8> {
    (0u32..)
        .map(|at| at.wrapping_mul(2_654_435_761).to_le_bytes()[3])
        .take(length)
        .collect()
}

fn checked_by_one_byte(member: &mut Locked) {
    member.version = 45;
    member.check_bytes = CheckBytes::TheLastAlone;
}

fn members_of(member: &Locked, count: usize) -> Vec<u8> {
    let members: Vec<Locked> = (0..count)
        .map(|at| {
            member.clone().whose(|member| {
                member.name = format!("m{at}");
                member.random[..8].copy_from_slice(&at.to_le_bytes());
            })
        })
        .collect();
    locked_archive(&members)
}

#[test]
fn trying_passwords_and_decrypting_cost_what_they_are_charged() {
    let of_members =
        |named, member: Locked| Shape::new(named, 8, move |count| members_of(&member, count));
    let of_bytes = |named, member: fn(&[u8]) -> Locked| {
        Shape::new(named, 512 * 1024, move |length| {
            locked_archive(&[member(&letters(length))])
        })
    };
    each_costs_what_it_is_charged_with(
        "archive-password-cost",
        &[("own.pwdb", &passwords())],
        FILE_TYPES,
        &[
            of_members(
                "members no password opens",
                Locked::deflated("m", &letters(400), b"unlisted"),
            ),
            of_members(
                "members one byte lets passwords through for",
                Locked::deflated("m", &letters(400), b"unlisted").whose(checked_by_one_byte),
            ),
            of_members(
                "stored members one byte lets passwords through for",
                Locked::stored("m", &letters(20_000), b"unlisted").whose(checked_by_one_byte),
            ),
            of_bytes("a long stored member", |contents| {
                Locked::stored("m", contents, LISTED)
            }),
            of_bytes("a long deflated member", |contents| {
                Locked::deflated("m", contents, LISTED)
            }),
            of_bytes("a long member with a wrong checksum", |contents| {
                Locked::deflated("m", contents, LISTED).whose(|member| member.stated_check ^= 1)
            }),
        ],
    );
}
