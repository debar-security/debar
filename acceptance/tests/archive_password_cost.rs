#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

use acceptance::zip_archive::Member;
use acceptance::zip_encryption::{CheckBytes, Locked, locked_archive, told_of_by_many_records};
use work_cost::{
    Shape, each_costs_what_it_is_charged_under, each_takes_work_in_proportion_to_its_size_under,
};

const FILE_TYPES: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";
const PASSWORDS: usize = 20_000;
const LISTED: &[u8] = b"listed";

fn passwords() -> String {
    let others = (0..PASSWORDS).map(|number| format!("Own;Engine:81-255;0;other{number}\n"));
    std::iter::once("Own;Engine:81-255;0;listed\n".to_owned())
        .chain(others)
        .collect()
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
    each_costs_what_it_is_charged_under(
        "archive-password-cost",
        FILE_TYPES,
        &[("own.pwdb", &passwords())],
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

#[test]
fn a_password_is_tried_once_on_a_member_however_many_records_tell_of_it() {
    const RECORDS_WITH_EVERY_CHECK_BYTE: usize = 256;
    const MOST_UNITS_A_BYTE_BEHIND_THE_MEMBER: u64 = 500;
    let of_records = |named, member: Locked| {
        Shape::new(named, RECORDS_WITH_EVERY_CHECK_BYTE, move |records| {
            let behind = Member::stored("behind.txt", b"other words");
            told_of_by_many_records(&member, u32::try_from(records).unwrap(), &behind).unwrap()
        })
    };
    each_takes_work_in_proportion_to_its_size_under(
        "archive-password-records-cost",
        FILE_TYPES,
        &[("own.pwdb", &passwords())],
        &[
            of_records(
                "records of a stored member",
                Locked::stored("m", &letters(4_000), LISTED),
            ),
            of_records(
                "records of a deflated member",
                Locked::deflated("m", &letters(4_000), LISTED),
            ),
        ],
        MOST_UNITS_A_BYTE_BEHIND_THE_MEMBER,
    );
}
