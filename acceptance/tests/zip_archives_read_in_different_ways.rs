#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/zip_of_any_fields.rs"]
#[allow(dead_code)]
mod zip_of_any_fields;

use std::collections::BTreeMap;
use std::process::Command;

use acceptance::cabinet::{Compression, File, Folder};
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::zip_archive::deflate;
use acceptance::{compile, release_binaries, scratch_directory, write_file};
use serde_json::Value;

use crate::zip_of_any_fields::{
    AnyMember, ENCRYPTED, NO_MEANING, STREAMED, TOLD_ELSEWHERE, archive_of, end_of, laid_out,
    zip64_ends,
};

const FILE_TYPES: &str = "\
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:504b0708:ZIP-VOLUMES:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
1:*:4d534346:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
1:*:4d5a{60-300}50450000:PE:CL_TYPE_ANY:CL_TYPE_MSEXE
";
const HOST: &[u8] = b"\x01\x02 bytes of a file that holds an archive \xff\x00";
const SPREADSHEET: &[u8] = b"\x09\x08\x10\x00\x00\x06\x05\x00 records of a spreadsheet";
const MARKED: &[u8] = b"PK\x07\x08";
const MASKED: u16 = 0x2001;
const EVERY_MATCH: &str = "--matching.every-match=true";
const SECOND_SCANNED: &str = "second-scanned";
const DAMAGED: &str = "damaged-structure";
const IN_USE: &str = "bytes-in-use";
const ZIP64: &str = "zip64-member-sizes";
const ENCRYPTED_MEMBER: &str = "encrypted-archive-member";

struct Case {
    shape: &'static str,
    file: Vec<u8>,
    named: &'static [&'static str],
}

fn case(shape: &'static str, file: Vec<u8>, named: &'static [&'static str]) -> Case {
    Case { shape, file, named }
}

fn text(words: &str) -> Vec<u8> {
    words.repeat(30).into_bytes()
}

fn first() -> AnyMember {
    AnyMember::deflated("a.txt", &text("first alpha "))
}

fn second() -> AnyMember {
    AnyMember::deflated("b.txt", &text("second bravo "))
}

fn hidden() -> Vec<u8> {
    deflate(&text("hidden charlie "))
}

fn unknown_to_a_carver() -> AnyMember {
    second().of_no_known_version_or_flags()
}

fn told_as_stored(deflated: AnyMember) -> AnyMember {
    deflated.whose(|member| {
        member.local.method = 0;
        member.listed.method = 0;
    })
}

fn in_a_file(archive: &[u8]) -> Vec<u8> {
    [HOST, archive].concat()
}

fn extra_field(kind: u16, value: &[u8]) -> Vec<u8> {
    [
        &kind.to_le_bytes()[..],
        &u16::try_from(value.len()).unwrap().to_le_bytes(),
        value,
    ]
    .concat()
}

fn named_in_each(directory: &str, files_scanned: &[&[u8]], setting: &str) -> Vec<Vec<String>> {
    named_with_types(directory, FILE_TYPES, files_scanned, setting)
}

fn named_with_no_marks_searched(directory: &str, files_scanned: &[&[u8]]) -> Vec<Vec<String>> {
    named_with_types(
        directory,
        FILE_TYPES.lines().next().unwrap(),
        files_scanned,
        EVERY_MATCH,
    )
}

fn named_with_types(
    directory: &str,
    file_types: &str,
    files_scanned: &[&[u8]],
    setting: &str,
) -> Vec<Vec<String>> {
    let scratch = scratch_directory(directory).unwrap();
    let databases = scratch.join("databases");
    let files = scratch.join("files");
    std::fs::create_dir(&databases).unwrap();
    std::fs::create_dir(&files).unwrap();
    write_file(&databases.join("types.ftm"), file_types.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ndb"),
        b"Test.Second:0:*:7365636f6e6420627261766f207365636f6e6420627261766f20\n",
    )
    .unwrap();
    let compiled = compile(&databases, &scratch, "loose").unwrap();
    for (index, file) in files_scanned.iter().enumerate() {
        write_file(&files.join(index.to_string()), file).unwrap();
    }
    let output = Command::new(&release_binaries().unwrap().debar)
        .args(["scan", "--output.format=json-lines", setting, "--image"])
        .args([&compiled.image, &files])
        .output()
        .unwrap();
    let mut named: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let result: Value = serde_json::from_str(line).unwrap();
        let path = result["path"].as_str().unwrap();
        let index = path.rsplit('/').next().unwrap().parse().unwrap();
        let mut left_out: Vec<String> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["what"].as_str().or(finding["limit"].as_str()))
            .map(|what| what.unwrap().to_owned())
            .collect();
        left_out.sort();
        left_out.dedup();
        if !result["detections"].as_array().unwrap().is_empty() {
            left_out.push(SECOND_SCANNED.to_owned());
        }
        named.insert(index, left_out);
    }
    assert_eq!(named.len(), files_scanned.len());
    named.into_values().collect()
}

fn check_each(directory: &str, cases: &[Case]) {
    let files: Vec<&[u8]> = cases.iter().map(|case| case.file.as_slice()).collect();
    let named = named_in_each(directory, &files, EVERY_MATCH);
    let otherwise: Vec<String> = cases
        .iter()
        .enumerate()
        .filter(|(index, case)| {
            let asks_what_was_scanned = case.named.contains(&SECOND_SCANNED);
            !named[*index]
                .iter()
                .filter(|named| asks_what_was_scanned || *named != SECOND_SCANNED)
                .eq(case.named)
        })
        .map(|(index, case)| format!("{}: {:?}, not {:?}", case.shape, named[index], case.named))
        .collect();
    assert!(otherwise.is_empty(), "{otherwise:#?}");
}

fn listed_by_a_directory_inside_a_comment(member: &AnyMember) -> Vec<u8> {
    let [small, large] = [
        AnyMember::stored("ok.txt", &text("plain ")),
        AnyMember::stored("fill.txt", &text("plain words ").repeat(8)),
    ];
    let large_at = small.local_record().len();
    let members = [small.local_record(), large.local_record()].concat();
    let holding = large.whose(|large| large.listed_comment = member.local_record());
    let told_of = [small.central_record(0), holding.central_record(large_at)].concat();
    let member_at = members.len() + told_of.len() - member.local_record().len();
    let further_on = told_of.len() + 1;
    let directory = member.central_record(member_at - further_on);
    let end = end_of(1, directory.len(), members.len(), b"");
    [&members[..], &told_of, &[0], &directory, &end].concat()
}

fn listed_by_zip64_end_records_alone(member: &AnyMember) -> Vec<u8> {
    let kept = first();
    let kept_directory = kept.central_record(0);
    let kept_end = end_of(
        1,
        kept_directory.len(),
        kept.local_record().len(),
        &member.local_record(),
    );
    let earlier = [kept.local_record(), kept_directory.clone(), kept_end].concat();
    let member_at = earlier.len() - member.local_record().len();
    let directory = [kept_directory, member.central_record(member_at)].concat();
    let ends = zip64_ends(
        2,
        directory.len(),
        earlier.len(),
        earlier.len() + directory.len(),
    );
    [earlier, directory, ends].concat()
}

fn inside_the_extra_field_of_another(member: &AnyMember, other_is_listed: bool) -> Vec<u8> {
    let held = extra_field(0x4242, &member.local_record());
    let other = first().whose(|other| {
        other.local.extra = held;
        other.is_listed = other_is_listed;
    });
    let member_at = 30 + other.local.name.len() + 4;
    let mut laid = laid_out(&[other]);
    laid.directory
        .extend_from_slice(&member.central_record(member_at));
    laid.entries += 1;
    laid.ended(b"")
}

fn inside_the_data_of_another(member: &AnyMember) -> Vec<u8> {
    let before = text("plain words ");
    let other =
        AnyMember::stored("ok.bin", &[&before[..], &member.local_record()].concat()).unlisted();
    let member_at = 30 + other.local.name.len() + before.len();
    let mut laid = laid_out(&[other]);
    laid.directory = member.central_record(member_at);
    laid.entries = 1;
    laid.ended(b"")
}

fn listed_a_few_bytes_short_with_another_method() -> Vec<u8> {
    let laid = laid_out(&[first(), second().whose(|member| member.listed.method = 12)]);
    let end = end_of(2, laid.directory.len(), laid.members.len() - 3, b"");
    let mut directory = laid.directory.clone();
    let second_listed_at = directory.len() - 9;
    let at = u32::from_le_bytes(
        directory[second_listed_at..second_listed_at + 4]
            .try_into()
            .unwrap(),
    );
    directory[second_listed_at..second_listed_at + 4].copy_from_slice(&(at - 3).to_le_bytes());
    [laid.members, directory, end].concat()
}

#[test]
fn a_member_some_program_extracts_is_scanned_or_the_archive_names_what_it_left_out() {
    let streamed = second().streamed(MARKED);
    let masked = second().whose(|member| member.local.flags = 0x2000);
    let cut = second().whose(|member| member.local.compressed = 1_000_000);
    let another_volume = |member: AnyMember| member.whose(|member| member.listed_volume = 1);
    let encrypted_where_listed = AnyMember::stored("b.txt", &text("cipher "))
        .whose(|member| member.listed.flags = ENCRYPTED);
    let long_comment = [b'c'; 2000];
    check_each(
        "zip-read-in-different-ways",
        &[
            case(
                "two directories, sizes after the data",
                listed_by_a_directory_inside_a_comment(&streamed),
                &[DAMAGED],
            ),
            case(
                "two directories, a masked header",
                listed_by_a_directory_inside_a_comment(&masked),
                &[DAMAGED, SECOND_SCANNED],
            ),
            case(
                "two directories, a header cut short",
                listed_by_a_directory_inside_a_comment(&cut),
                &[DAMAGED],
            ),
            case(
                "ZIP64 end records, sizes after the data",
                listed_by_zip64_end_records_alone(&streamed),
                &[SECOND_SCANNED],
            ),
            case(
                "ZIP64 end records, a whole member",
                listed_by_zip64_end_records_alone(&second()),
                &[],
            ),
            case(
                "offsets a few bytes short, another method",
                listed_a_few_bytes_short_with_another_method(),
                &[DAMAGED],
            ),
            case(
                "in an extra field, not listed beside it",
                in_a_file(&inside_the_extra_field_of_another(&second(), false)),
                &[IN_USE, SECOND_SCANNED],
            ),
            case(
                "in an extra field, listed beside it",
                in_a_file(&inside_the_extra_field_of_another(&second(), true)),
                &[SECOND_SCANNED],
            ),
            case(
                "in an extra field, said to be on another volume",
                in_a_file(&inside_the_extra_field_of_another(
                    &another_volume(second()),
                    true,
                )),
                &[SECOND_SCANNED],
            ),
            case(
                "in the data of another",
                in_a_file(&inside_the_data_of_another(&unknown_to_a_carver())),
                &[DAMAGED, SECOND_SCANNED],
            ),
            case(
                "a header of no known kind before a long comment",
                in_a_file(&laid_out(&[unknown_to_a_carver()]).ended(&long_comment)),
                &[SECOND_SCANNED],
            ),
            case(
                "a header of no known kind said to be on another volume",
                in_a_file(&archive_of(&[
                    first(),
                    another_volume(unknown_to_a_carver()),
                ])),
                &[SECOND_SCANNED],
            ),
            case(
                "encrypted where listed alone",
                archive_of(&[first(), encrypted_where_listed.clone()]),
                &[DAMAGED, ENCRYPTED_MEMBER],
            ),
            case(
                "encrypted where listed alone, in a file",
                in_a_file(&archive_of(&[encrypted_where_listed])),
                &[DAMAGED, ENCRYPTED_MEMBER],
            ),
        ],
    );
}

#[test]
fn a_member_stored_in_fewer_bytes_than_its_size_is_scanned_as_what_it_decodes_to() {
    const BLOCK_OF_NO_KIND: &[u8] = &[7];
    let stored_behind_another_mark =
        told_as_stored(second()).whose(|member| member.local.mark = *b"PK\x03\x05");
    let inner = in_a_file(&archive_of(&[told_as_stored(second())]));
    let holding_it_in_damaged_data = holding(&inner, true).whose(|member| {
        member.data = [BLOCK_OF_NO_KIND, &inner].concat();
        let length = u32::try_from(member.data.len()).unwrap();
        member.local.compressed = length;
        member.listed.compressed = length;
    });
    check_each(
        "zip-stored-in-fewer-bytes",
        &[
            case(
                "behind a mark that is not a header's",
                archive_of(&[first(), stored_behind_another_mark]),
                &[DAMAGED, SECOND_SCANNED],
            ),
            case(
                "in an archive inside data that does not decode",
                archive_of(&[holding_it_in_damaged_data]),
                &[DAMAGED, SECOND_SCANNED],
            ),
        ],
    );
}

struct Hiding {
    bytes: Vec<u8>,
    of_the_first: Vec<u8>,
    of_the_hidden: Vec<u8>,
}

impl Hiding {
    fn in_an_extra_field(host: &[u8], member: &AnyMember) -> Self {
        let held = extra_field(0x4242, &member.local_record());
        let other = first().whose(|other| other.local.extra = held);
        let member_at = host.len() + 30 + other.local.name.len() + 4;
        Self {
            bytes: [host, &other.local_record()].concat(),
            of_the_first: other.central_record(host.len()),
            of_the_hidden: member.central_record(member_at),
        }
    }

    fn of_both(&self) -> Vec<u8> {
        [&self.of_the_first[..], &self.of_the_hidden].concat()
    }

    fn ended_by(&self, directory: &[u8], end: &[u8]) -> Vec<u8> {
        [&self.bytes[..], directory, end].concat()
    }
}

fn listed_by_the_one_directory(host: &[u8], member: &AnyMember) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(host, member);
    let both = hiding.of_both();
    hiding.ended_by(&both, &end_of(2, both.len(), hiding.bytes.len(), b""))
}

fn whose_last_record_reaches_past_the_end(of_length: usize) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(b"", &second());
    let mut both = hiding.of_both();
    let at = hiding.of_the_first.len() + of_length;
    both[at..at + 2].copy_from_slice(&60_000u16.to_le_bytes());
    hiding.ended_by(&both, &end_of(2, both.len(), hiding.bytes.len(), b""))
}

fn followed_in_its_comment(comment: &[u8]) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(b"", &second());
    let bytes = [&hiding.bytes[..], &hiding.of_the_first].concat();
    let both = hiding.of_both();
    let end = end_of(2, both.len(), bytes.len(), comment);
    [bytes, both, end].concat()
}

fn told_by_two_zip64_records(the_locator_leads_to_both: bool) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(b"", &second());
    let both = hiding.of_both();
    let [one, two] = if the_locator_leads_to_both {
        [&both, &hiding.of_the_first]
    } else {
        [&hiding.of_the_first, &both]
    };
    let entries = |directory: &[u8]| if directory.len() == both.len() { 2 } else { 1 };
    let mut file = [&hiding.bytes[..], one].concat();
    let led_to = file.len();
    let at = |ends: Vec<u8>| ends[..56].to_vec();
    file.extend(at(zip64_ends(
        entries(one),
        one.len(),
        hiding.bytes.len(),
        0,
    )));
    let directory_at = file.len();
    file.extend_from_slice(two);
    file.extend(zip64_ends(entries(two), two.len(), directory_at, led_to));
    file
}

fn found_beside_a_zip64_record_told_elsewhere() -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(b"", &second());
    let both = hiding.of_both();
    let bytes = hiding.bytes.len();
    let ends = zip64_ends(2, both.len(), bytes, bytes + both.len());
    let (record, rest) = ends.split_at(56);
    hiding.ended_by(&both, &[record, b"more bytes", rest].concat())
}

fn one_directory_told_to_start_at_two_places() -> Vec<u8> {
    let plain = AnyMember::stored("b.txt", &text("second alpha "));
    let hidden = AnyMember::stored("b.txt", &text("second bravo "));
    let shown = plain.local_record();
    let holding = first().whose(|other| {
        other.local.extra = extra_field(0x4242, &hidden.local_record());
    });
    let bytes = [&shown[..], &holding.local_record()].concat();
    let moved = shown.len() + 30 + holding.local.name.len() + 4;
    let directory = plain.central_record(0);
    let [starts_at, ends_at] = [bytes.len(), bytes.len() + directory.len()];
    let ends = zip64_ends(1, directory.len(), starts_at - moved, ends_at);
    let last = end_of(1, directory.len(), starts_at, b"");
    [&bytes[..], &directory, &ends[..76], &last].concat()
}

fn a_first_member_listed_a_little_off_its_place() -> Vec<u8> {
    let filling = AnyMember::stored("fill.bin", &vec![b'f'; 900_000]).unlisted();
    let shown = AnyMember::stored("b.txt", &text("second alpha "));
    let hidden = AnyMember::stored("b.txt", &text("second bravo "));
    let holding = first().whose(|other| {
        other.local.extra = extra_field(0x4242, &hidden.local_record());
    });
    let mut bytes = [HOST, &filling.local_record()].concat();
    let first_at = bytes.len();
    bytes.extend(first().local_record());
    let hidden_at = bytes.len() + 30 + holding.local.name.len() + 4;
    bytes.extend(holding.local_record());
    let off = bytes.len() - hidden_at;
    bytes.extend(shown.local_record());
    let directory = [
        first().central_record(first_at - off),
        hidden.central_record(hidden_at),
    ]
    .concat();
    let end = end_of(2, directory.len(), bytes.len(), b"");
    [bytes, directory, end].concat()
}

fn a_start_a_few_bytes_before_the_directory(count: u16, after: &[u8]) -> Vec<u8> {
    const SHORT: usize = 40;
    let hiding = Hiding::in_an_extra_field(&[b'h'; SHORT], &second());
    let mut both = hiding.of_both();
    for listed_at in [42, hiding.of_the_first.len() + 42] {
        let field = &mut both[listed_at..listed_at + 4];
        let at = u32::from_le_bytes(field.try_into().unwrap());
        field.copy_from_slice(&(at - u32::try_from(SHORT).unwrap()).to_le_bytes());
    }
    let end = end_of(count, 0, hiding.bytes.len(), after);
    let mut file = hiding.ended_by(&[&[b'x'; SHORT][..], &both].concat(), &end);
    if !after.is_empty() {
        let comment_length_at = file.len() - after.len() - 2;
        file[comment_length_at..comment_length_at + 2].fill(0);
    }
    file
}

#[test]
fn an_archive_whose_end_records_leave_a_choice_is_named() {
    let no_size_listed = |member: AnyMember| member.whose(|member| member.listed.real = 0);
    let to_nowhere = end_of(0, 0, 0, b"");
    check_each(
        "zip-end-records-that-leave-a-choice",
        &[
            case(
                "one directory at one shift",
                listed_by_the_one_directory(HOST, &second()),
                &[SECOND_SCANNED],
            ),
            case(
                "no real size listed",
                listed_by_the_one_directory(HOST, &no_size_listed(second().streamed(MARKED))),
                &[DAMAGED],
            ),
            case(
                "no real size listed nor in the header",
                listed_by_the_one_directory(
                    HOST,
                    &no_size_listed(second().whose(|member| member.local.real = 0)),
                ),
                &[DAMAGED],
            ),
            case(
                "a first member listed a little off its place",
                a_first_member_listed_a_little_off_its_place(),
                &[DAMAGED],
            ),
            case(
                "an end record of no use ending its comment",
                followed_in_its_comment(&to_nowhere),
                &[DAMAGED],
            ),
            case(
                "an end record of no use in its comment",
                followed_in_its_comment(&[&to_nowhere[..], b"tail"].concat()),
                &[DAMAGED],
            ),
            case(
                "a last record whose name reaches past the end",
                whose_last_record_reaches_past_the_end(28),
                &[DAMAGED],
            ),
            case(
                "a last record whose extra field reaches past the end",
                whose_last_record_reaches_past_the_end(30),
                &[DAMAGED],
            ),
            case(
                "a last record whose comment reaches past the end",
                whose_last_record_reaches_past_the_end(32),
                &[DAMAGED],
            ),
            case(
                "one directory told to start at two places",
                one_directory_told_to_start_at_two_places(),
                &[DAMAGED],
            ),
            case(
                "more behind it than a comment can take",
                [
                    listed_by_the_one_directory(HOST, &second()),
                    vec![b'\n'; 66_000],
                ]
                .concat(),
                &[SECOND_SCANNED],
            ),
            case(
                "a start before the directory, listing none",
                a_start_a_few_bytes_before_the_directory(0, b""),
                &[DAMAGED],
            ),
            case(
                "a start before the directory, bytes behind",
                a_start_a_few_bytes_before_the_directory(2, b"more"),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn an_archive_whose_zip64_records_do_not_lead_to_one_directory_is_named() {
    check_each(
        "zip-zip64-records-that-lead-astray",
        &[
            case(
                "two ZIP64 end records, the last telling of more",
                told_by_two_zip64_records(false),
                &[DAMAGED],
            ),
            case(
                "two ZIP64 end records, the one led to telling of more",
                told_by_two_zip64_records(true),
                &[DAMAGED],
            ),
            case(
                "a ZIP64 end record only where the locator says",
                found_beside_a_zip64_record_told_elsewhere(),
                &[DAMAGED],
            ),
            case(
                "a longer ZIP64 end record, not where the locator says",
                told_by_a_longer_zip64_record_not_where_the_locator_leads(),
                &[DAMAGED],
            ),
            case(
                "a ZIP64 end record whose locator lost its mark",
                told_by_zip64_records_behind_a_host(|ends| ends[59] = 8, b""),
                &[DAMAGED],
            ),
            case(
                "the same, before more bytes",
                told_by_zip64_records_behind_a_host(|ends| ends[59] = 8, b"more bytes"),
                &[DAMAGED],
            ),
            case(
                "a ZIP64 end record telling of a longer directory, before more bytes",
                told_by_zip64_records_behind_a_host(|ends| ends[40] += 1, b"more bytes"),
                &[DAMAGED],
            ),
            case(
                "a ZIP64 end record telling of a shorter directory, before more bytes",
                told_by_zip64_records_behind_a_host(|ends| ends[40] -= 30, b"more bytes"),
                &[DAMAGED],
            ),
        ],
    );
}

fn told_by_zip64_records_in_the_last_comment(change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(b"", &second());
    let both = hiding.of_both();
    let both_at = hiding.bytes.len() + hiding.of_the_first.len();
    let mut told = zip64_ends(2, both.len(), both_at, both_at + both.len());
    told.truncate(76);
    change(&mut told);
    let comment = [both, told].concat();
    let mut listed = hiding.of_the_first.clone();
    listed[32..34].copy_from_slice(&u16::try_from(comment.len()).unwrap().to_le_bytes());
    listed.extend_from_slice(&comment);
    let end = end_of(1, listed.len(), hiding.bytes.len(), b"");
    hiding.ended_by(&listed, &end)
}

fn listing_nothing_in_zip64_records(host: &[u8]) -> Vec<u8> {
    [host, &zip64_ends(0, 0, 0, 0)].concat()
}

#[test]
fn zip64_records_only_some_programs_follow_are_named() {
    let lose_the_marks = |told: &mut Vec<u8>| {
        told[..4].copy_from_slice(b"XXXX");
        told[56..60].copy_from_slice(b"XXXX");
    };
    check_each(
        "zip-zip64-records-some-programs-follow",
        &[
            case(
                "in a comment",
                told_by_zip64_records_in_the_last_comment(|_| ()),
                &[DAMAGED],
            ),
            case(
                "in a comment, their marks lost",
                told_by_zip64_records_in_the_last_comment(lose_the_marks),
                &[DAMAGED],
            ),
            case(
                "in a comment, the locator four bytes off",
                told_by_zip64_records_in_the_last_comment(|told| told.extend([0; 4])),
                &[DAMAGED],
            ),
            case(
                "in a comment, the locator seventeen bytes off",
                told_by_zip64_records_in_the_last_comment(|told| told.extend([0; 17])),
                &[DAMAGED],
            ),
            case(
                "their marks lost, the end record leading nowhere",
                told_by_zip64_records_behind_a_host(
                    |ends| {
                        lose_the_marks(ends);
                        let led_to = u64::from_le_bytes(ends[64..72].try_into().unwrap());
                        let start = u64::from_le_bytes(ends[48..56].try_into().unwrap());
                        let host = u64::try_from(HOST.len()).unwrap();
                        ends[64..72].copy_from_slice(&(led_to + host).to_le_bytes());
                        ends[48..56].copy_from_slice(&(start + host).to_le_bytes());
                        ends[92] = 0xfe;
                    },
                    b"more bytes",
                ),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn an_archive_that_holds_nothing_names_nothing() {
    let start_in_a_zip64_record = {
        let mut end = end_of(0, 0, 0, b"");
        end[16..20].fill(0xff);
        end
    };
    let mut one_listed = listing_nothing_in_zip64_records(b"");
    one_listed[32] = 1;
    check_each(
        "zip-archives-that-hold-nothing",
        &[
            case("an end record alone", end_of(0, 0, 0, b""), &[]),
            case(
                "its start left to a ZIP64 record",
                start_in_a_zip64_record,
                &[],
            ),
            case(
                "in ZIP64 records",
                listing_nothing_in_zip64_records(b""),
                &[],
            ),
            case(
                "in ZIP64 records behind a file",
                listing_nothing_in_zip64_records(HOST),
                &[],
            ),
            case("one member told of", one_listed, &[DAMAGED]),
        ],
    );
}

fn starting_inside_a_member_it_does_not_list(volume: u16) -> Vec<u8> {
    let bytes = [&first().local_record()[9..], &second().local_record()].concat();
    let second_at = first().local_record().len() - 9;
    let directory = second().central_record(second_at);
    let mut end = end_of(1, directory.len(), bytes.len(), b"");
    end[4..6].copy_from_slice(&volume.to_le_bytes());
    [bytes, directory, end].concat()
}

fn placed_before_the_file() -> Vec<u8> {
    let laid = laid_out(&[first(), second()]);
    let told_too_far = laid.members.len() + 5_000;
    let end = end_of(2, laid.directory.len(), told_too_far, b"");
    [laid.members, laid.directory, end].concat()
}

fn told_by_two_directories(the_last_is_whole: bool) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(b"", &second());
    let both = hiding.of_both();
    let [earlier, last] = if the_last_is_whole {
        [&hiding.of_the_first, &both]
    } else {
        [&both, &hiding.of_the_first]
    };
    let bytes = [&hiding.bytes[..], earlier].concat();
    let end = end_of(1, last.len(), hiding.bytes.len(), b"");
    [&bytes[..], last, &end].concat()
}

#[test]
fn a_member_told_of_where_it_cannot_be_read_is_named() {
    let named_at_length = |last: u8| [vec![b'n'; 300], vec![last]].concat();
    let long_names = second().whose(|member| {
        member.local.name = named_at_length(b'a');
        member.listed.name = named_at_length(b'b');
    });
    let sizes_told_nowhere = second().whose(|member| member.listed.compressed = TOLD_ELSEWHERE);
    check_each(
        "zip-told-of-and-not-readable",
        &[
            case(
                "a second volume that starts inside a member not listed",
                starting_inside_a_member_it_does_not_list(1),
                &[DAMAGED],
            ),
            case(
                "a third volume that starts inside a member not listed",
                starting_inside_a_member_it_does_not_list(2),
                &[DAMAGED],
            ),
            case(
                "every member placed before the file",
                placed_before_the_file(),
                &[DAMAGED],
            ),
            case(
                "every member placed before the file that holds it",
                in_a_file(&placed_before_the_file()),
                &[DAMAGED],
            ),
            case(
                "two directories, the first telling of more",
                told_by_two_directories(false),
                &[DAMAGED],
            ),
            case(
                "two directories, the last telling of more",
                told_by_two_directories(true),
                &[DAMAGED],
            ),
            case(
                "sizes told nowhere",
                listed_by_the_one_directory(HOST, &sizes_told_nowhere),
                &[DAMAGED],
            ),
            case(
                "long names that differ at their end",
                archive_of(&[first(), long_names.clone()]),
                &[DAMAGED],
            ),
            case(
                "long names that differ at their end, in a file",
                in_a_file(&archive_of(&[first(), long_names])),
                &[DAMAGED],
            ),
        ],
    );
}

fn two_whole_members_ended_by(end: impl FnOnce(usize, usize) -> Vec<u8>) -> Vec<u8> {
    let laid = laid_out(&[first(), second()]);
    let end = end(laid.directory.len(), laid.members.len());
    [laid.members, laid.directory, end].concat()
}

fn counted_otherwise_in_its_volume() -> Vec<u8> {
    let mut whole = archive_of(&[first(), second()]);
    let end = whole.len() - 22;
    whole[end + 8] = 1;
    whole
}

fn told_by_a_longer_zip64_record_not_where_the_locator_leads() -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(HOST, &second());
    let both = hiding.of_both();
    let bytes = hiding.bytes.len();
    let ends = zip64_ends(2, both.len(), bytes, bytes + both.len() - HOST.len());
    let (record, rest) = ends.split_at(56);
    let mut record = record.to_vec();
    record[4] += 8;
    hiding.ended_by(&both, &[&record[..], &[0; 8], rest].concat())
}

fn told_by_zip64_records_behind_a_host(change: impl FnOnce(&mut Vec<u8>), after: &[u8]) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(HOST, &second());
    let both = hiding.of_both();
    let members = hiding.bytes.len();
    let mut ends = zip64_ends(2, both.len(), members - HOST.len(), members + both.len());
    change(&mut ends);
    hiding.ended_by(&both, &[&ends[..], after].concat())
}

fn told_by_a_locator_leading_nowhere() -> Vec<u8> {
    two_whole_members_ended_by(|directory, members| {
        let ends = zip64_ends(2, directory, members, members + directory + 3);
        let (record, rest) = ends.split_at(56);
        [record, b"more bytes", rest].concat()
    })
}

fn padded_before_a_directory_said_to_start_there() -> Vec<u8> {
    let laid = laid_out(&[first(), second()]);
    let end = laid.ended(b"")[laid.members.len() + laid.directory.len()..].to_vec();
    [&laid.members[..], &[0; 4], &laid.directory, &end].concat()
}

#[test]
fn an_archive_whose_end_record_is_wrong_in_one_field_is_named() {
    let without_a_directory = {
        let members = laid_out(&[first(), second()]).members;
        [members, end_of(0, 99, 10_000_000, b"")].concat()
    };
    check_each(
        "zip-end-records-wrong-in-one-field",
        &[
            case(
                "a length one byte short",
                two_whole_members_ended_by(|directory, at| end_of(2, directory - 1, at, b"")),
                &[DAMAGED],
            ),
            case(
                "one member more than listed",
                two_whole_members_ended_by(|directory, at| end_of(3, directory, at, b"")),
                &[DAMAGED],
            ),
            case(
                "fewer in its volume than in all",
                counted_otherwise_in_its_volume(),
                &[DAMAGED],
            ),
            case(
                "ZIP64 end records that agree",
                two_whole_members_ended_by(|directory, at| {
                    zip64_ends(2, directory, at, at + directory)
                }),
                &[],
            ),
            case(
                "one member more than listed, in a ZIP64 end record",
                two_whole_members_ended_by(|directory, at| {
                    zip64_ends(3, directory, at, at + directory)
                }),
                &[DAMAGED],
            ),
            case(
                "a ZIP64 end record the locator does not lead to",
                told_by_a_locator_leading_nowhere(),
                &[DAMAGED],
            ),
            case(
                "a length that leads to no directory, listing none",
                without_a_directory,
                &[DAMAGED],
            ),
            case(
                "a start before padding, members at the places listed",
                padded_before_a_directory_said_to_start_there(),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn an_archive_a_pdf_attaches_is_judged_though_a_reading_of_it_ends_inside_the_end_record() {
    let types = [FILE_TYPES, "0:0:255044462d:PDF:CL_TYPE_ANY:CL_TYPE_PDF\n"].concat();
    let archive = archive_of(&[second().whose(|member| {
        member.local.method = 0;
        member.local.real = member.local.compressed;
    })]);
    let attached = |stated: usize| {
        let object = format!(
            "%PDF-1.4\n1 0 obj\n<</Type/EmbeddedFile/Length {stated}/Desc (a streamendstream)>>stream\n\n"
        );
        [
            object.as_bytes(),
            &archive,
            b"\nendstream\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF\n",
        ]
        .concat()
    };
    let files: Vec<Vec<u8>> = (archive.len() - 24..=archive.len() + 1)
        .map(attached)
        .collect();
    let files: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let named = named_with_types("zip-attached-to-a-pdf", &types, &files, EVERY_MATCH);
    let silent: Vec<usize> = (0..named.len())
        .filter(|index| named[*index].is_empty())
        .collect();
    assert!(silent.is_empty(), "{silent:?} of {named:#?}");
}

#[test]
fn an_archive_whose_directory_is_wrong_about_one_member_is_named() {
    let listed = |change: fn(&mut AnyMember)| archive_of(&[first(), second().whose(change)]);
    let unmarked_and_listed_empty =
        archive_of(&[first(), unmarked().whose(|member| member.listed.real = 0)]);
    check_each(
        "zip-members-listed-wrong-in-one-field",
        &[
            case(
                "a member listed at a place told nowhere",
                listed(|member| member.listed_at = Some(TOLD_ELSEWHERE)),
                &[DAMAGED],
            ),
            case(
                "a member listed at a place told nowhere, in a file",
                in_a_file(&listed(|member| member.listed_at = Some(TOLD_ELSEWHERE))),
                &[DAMAGED],
            ),
            case(
                "a member not found, listed with no real size",
                in_a_file(&unmarked_and_listed_empty),
                &[DAMAGED],
            ),
            case(
                "a real size told elsewhere, and nowhere",
                listed(|member| member.local.real = TOLD_ELSEWHERE),
                &[DAMAGED],
            ),
            case(
                "a member's data moved on over the next member",
                in_a_file(&archive_of(&[
                    AnyMember::stored("a.txt", &text("first alpha "))
                        .whose(|member| member.local.extra.push(member.data.remove(0))),
                    second(),
                ])),
                &[IN_USE, DAMAGED, SECOND_SCANNED],
            ),
            case(
                "a streamed member's data moved on over the next member",
                in_a_file(&archive_of(&[
                    AnyMember::stored("a.txt", &text("first alpha "))
                        .streamed(&[])
                        .whose(|member| {
                            member.listed.compressed += 13;
                            member.listed.real += 13;
                        }),
                    second().streamed(&[]),
                ])),
                &[IN_USE, DAMAGED, SECOND_SCANNED],
            ),
            case(
                "a streamed member listed past the end",
                in_a_file(&archive_of(&[
                    first(),
                    second().streamed(MARKED).whose(|member| {
                        member.listed.compressed = 1_000_000;
                    }),
                ])),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn an_end_record_that_tells_of_nothing_here_names_nothing() {
    let moved = many_moved_by_padding_before_the_directory(SPREADSHEET, 4);
    check_each(
        "zip-end-records-of-no-archive",
        &[
            case(
                "a directory longer than the file",
                in_a_file(&end_of(9, 90_000_000, 5_000_000, b"")),
                &[],
            ),
            case(
                "a directory not there, before more bytes",
                in_a_file(&[&end_of(3, 10, 5_000_000, b"")[..], b"more bytes"].concat()),
                &[],
            ),
            case(
                "a directory not there, ending the file",
                in_a_file(&end_of(3, 10, 5_000_000, b"")),
                &[DAMAGED],
            ),
            case(
                "two archives, each moved as a spreadsheet moves one",
                [&moved[..], &moved].concat(),
                &[],
            ),
        ],
    );
}

fn in_a_stored_block(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    [
        &[1][..],
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        bytes,
    ]
    .concat()
}

fn holding(inner: &[u8], is_compressed: bool) -> AnyMember {
    let holder = AnyMember::stored("inner.zip", inner);
    if !is_compressed {
        return holder;
    }
    holder.whose(|member| {
        member.data = in_a_stored_block(inner);
        let length = u32::try_from(member.data.len()).unwrap();
        for header in [&mut member.local, &mut member.listed] {
            header.method = 8;
            header.compressed = length;
        }
    })
}

fn telling_inside_a_member(
    host: &[u8],
    is_compressed: bool,
    tells: impl Fn(&Hiding, usize) -> Vec<u8>,
) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(host, &second());
    let before_the_data = 30 + "inner.zip".len() + if is_compressed { 5 } else { 0 };
    let inner = tells(&hiding, hiding.bytes.len() + before_the_data);
    let holder = holding(&inner, is_compressed);
    let bytes = [&hiding.bytes[..], &holder.local_record()].concat();
    let directory = [
        &hiding.of_the_first[..],
        &holder.central_record(hiding.bytes.len()),
    ]
    .concat();
    let end = end_of(2, directory.len(), bytes.len(), b"");
    [bytes, directory, end].concat()
}

fn listed_from_the_start_of(host: &[u8], members: &[AnyMember]) -> Vec<u8> {
    let (bytes, directory) =
        members
            .iter()
            .fold((host.to_vec(), Vec::new()), |(bytes, directory), member| {
                let listed = member.central_record(bytes.len());
                (
                    [bytes, member.local_record()].concat(),
                    [directory, listed].concat(),
                )
            });
    let entries = u16::try_from(members.len()).unwrap();
    let end = end_of(entries, directory.len(), bytes.len(), b"");
    [bytes, directory, end].concat()
}

fn beside_a_plain_member(host: &[u8], inner: &[u8], is_compressed: bool) -> Vec<u8> {
    listed_from_the_start_of(host, &[first(), holding(inner, is_compressed)])
}

fn told_of_from_stored_data_elsewhere() -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(HOST, &second());
    let directory = &hiding.of_the_hidden;
    let holding_it = AnyMember::stored("one", &[&directory[..], b"after it"].concat());
    let holder_at = hiding.bytes.len();
    let end = end_of(1, directory.len(), holder_at + 30 + "one".len(), b"");
    let telling = AnyMember::stored("two", &[&end[..], b"after it"].concat());
    let telling_at = holder_at + holding_it.local_record().len();
    let bytes = [
        &hiding.bytes[..],
        &holding_it.local_record(),
        &telling.local_record(),
    ]
    .concat();
    let whole = [
        &hiding.of_the_first[..],
        &holding_it.central_record(holder_at),
        &telling.central_record(telling_at),
    ]
    .concat();
    let end = end_of(3, whole.len(), bytes.len(), b"");
    [bytes, whole, end].concat()
}

#[test]
fn zip64_records_inside_a_member_may_only_tell_of_what_lies_there() {
    let laid = laid_out(&[first(), AnyMember::stored("c.txt", &text("plain words "))]);
    let of_its_own = {
        let directory_at = laid.members.len();
        let length = laid.directory.len();
        let ends = zip64_ends(2, length, directory_at, directory_at + length);
        [&laid.members[..], &laid.directory, &ends].concat()
    };
    let of_nothing_by_a_longer_record = |_: &Hiding, _: usize| {
        let mut ends = zip64_ends(0, 0, 0, 600);
        ends[4] += 8;
        ends.splice(56..56, [0; 8]);
        [&[b'p'; 600][..], &ends].concat()
    };
    check_each(
        "zip-zip64-records-inside-members",
        &[
            case(
                "of a whole archive stored",
                beside_a_plain_member(HOST, &of_its_own, false),
                &[],
            ),
            case(
                "of an archive that holds nothing, stored",
                beside_a_plain_member(HOST, &listing_nothing_in_zip64_records(b""), false),
                &[],
            ),
            case(
                "leading nowhere in the file that holds the member",
                telling_inside_a_member(HOST, false, of_nothing_by_a_longer_record),
                &[],
            ),
        ],
    );
}

#[test]
fn an_end_record_inside_a_member_may_only_tell_of_what_lies_there() {
    let whole = archive_of(&[first(), AnyMember::stored("c.txt", &text("plain words "))]);
    let of_the_hidden = |hiding: &Hiding, at: usize| {
        let directory = &hiding.of_the_hidden;
        [&directory[..], &end_of(1, directory.len(), at, b"")].concat()
    };
    let of_the_hidden_by_its_start = |hiding: &Hiding, at: usize| {
        const DECOY: &[u8] = b"plain words that hide nothing";
        let decoy = AnyMember::stored("d.txt", DECOY);
        let hidden = &hiding.of_the_hidden;
        let decoy_ends = hidden.len() + decoy.local_record().len();
        let told_at = at + hidden.len() - decoy_ends;
        let listed = decoy.central_record(told_at);
        let end = end_of(1, listed.len(), at, b"");
        [&hidden[..], &decoy.local_record(), &listed, &end].concat()
    };
    let of_two = |hiding: &Hiding, at: usize| {
        let one = &hiding.of_the_hidden;
        let other = &hiding.of_the_first;
        [&one[..], other, &end_of(1, other.len(), at, b"")].concat()
    };
    check_each(
        "zip-end-records-inside-members",
        &[
            case(
                "a whole archive stored",
                beside_a_plain_member(HOST, &whole, false),
                &[],
            ),
            case(
                "a whole archive in a stored block",
                beside_a_plain_member(b"", &whole, true),
                &[],
            ),
            case(
                "a member outside, told of in stored data",
                telling_inside_a_member(b"", false, of_the_hidden),
                &[DAMAGED],
            ),
            case(
                "a member outside, told of in two ways in stored data",
                telling_inside_a_member(b"", false, of_two),
                &[DAMAGED],
            ),
            case(
                "a member outside, told of by the start alone in stored data",
                telling_inside_a_member(&[b'h'; 400], false, of_the_hidden_by_its_start),
                &[DAMAGED, SECOND_SCANNED],
            ),
            case(
                "a whole archive in a stored block, more bytes behind",
                [
                    beside_a_plain_member(HOST, &whole, true),
                    b"more bytes".to_vec(),
                ]
                .concat(),
                &[],
            ),
            case(
                "a directory outside, told of in stored data",
                told_of_from_stored_data_elsewhere(),
                &[SECOND_SCANNED],
            ),
            case(
                "a member outside, told of in a stored block, more bytes behind",
                [
                    telling_inside_a_member(b"", true, of_the_hidden),
                    b"more bytes".to_vec(),
                ]
                .concat(),
                &[DAMAGED],
            ),
        ],
    );
}

fn in_stored_blocks_of(length: usize, bytes: &[u8]) -> Vec<u8> {
    let last = bytes.len().div_ceil(length) - 1;
    bytes
        .chunks(length)
        .enumerate()
        .flat_map(|(index, block)| {
            let mut stored = in_a_stored_block(block);
            stored[0] = u8::from(index == last);
            stored
        })
        .collect()
}

fn compressed_as(name: &str, method: u16, data: &[u8], real: usize) -> AnyMember {
    AnyMember::stored(name, data).whose(|member| {
        for header in [&mut member.local, &mut member.listed] {
            header.method = method;
            header.real = u32::try_from(real).unwrap();
        }
    })
}

fn incompressible(seed: u32, length: usize) -> Vec<u8> {
    let mut state = seed;
    std::iter::repeat_with(|| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        state.to_be_bytes()[0]
    })
    .take(length)
    .collect()
}

#[test]
fn an_archive_carried_as_it_stands_is_read_once_where_it_is_carried_and_names_nothing() {
    let small = archive_of(&[first(), second()]);
    let long = archive_of(&(0..9).fold(Vec::new(), |mut members, index| {
        let content = incompressible(index, 20_000);
        members.push(AnyMember::stored(&format!("m{index}"), &content));
        members
    }));
    let in_blocks = |method, inner: &[u8], length| {
        let data = in_stored_blocks_of(length, inner);
        let holder = compressed_as("inner.zip", method, &data, inner.len());
        archive_of(&[holder.clone(), first(), holder])
    };
    let one = |bytes: &[u8]| Entry::file("one", bytes);
    check_each(
        "zip-archives-carried-as-they-stand",
        &[
            case(
                "twice, stored",
                archive_of(&[holding(&small, false), holding(&small, false)]),
                &[SECOND_SCANNED],
            ),
            case(
                "twice, in Deflate's stored blocks",
                in_blocks(8, &small, 65_535),
                &[SECOND_SCANNED],
            ),
            case(
                "twice, in Deflate64's stored blocks",
                in_blocks(9, &small, 65_535),
                &[SECOND_SCANNED],
            ),
            case("cut by the blocks", in_blocks(8, &long, 65_535), &[]),
            case(
                "cut by short blocks",
                in_blocks(8, &small, 40),
                &[SECOND_SCANNED],
            ),
            case(
                "twice in a tar file",
                tar_archive(&[one(&small), one(&small)]),
                &[SECOND_SCANNED],
            ),
        ],
    );
}

#[test]
fn an_end_record_a_block_boundary_cuts_names_nothing_where_the_archive_ends_soundly() {
    let inner = archive_of(&[AnyMember::stored("photo.jpg", &incompressible(1, 900))]);
    let cut = |from_the_end: usize| {
        let data = in_stored_blocks_of(inner.len() - from_the_end, &inner);
        archive_of(&[compressed_as("inner.zip", 8, &data, inner.len())])
    };
    let files: Vec<Vec<u8>> = (1..=90).map(cut).collect();
    let files: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    for (from_the_end, named) in named_in_each("zip-end-records-cut", &files, EVERY_MATCH)
        .iter()
        .enumerate()
    {
        assert!(
            named.is_empty(),
            "cut {} from the end: {named:?}",
            from_the_end + 1
        );
    }
    let in_its_offset = cut(4);
    check_each(
        "zip-end-records-cut-more-bytes-behind",
        &[case(
            "cut, more bytes behind",
            [&in_its_offset[..], b"more bytes"].concat(),
            &[],
        )],
    );
}

const HIDDEN_AT: usize = 30 + "a.txt".len() + 4;

enum Around {
    NoEndRecord,
    ItsEndRecord { comment: usize },
}

fn sound_where_it_is_carried(
    ended: impl Fn(&Hiding, &AnyMember, &[u8], usize) -> Vec<u8>,
    is_compressed: bool,
    around: &Around,
) -> Vec<u8> {
    let decoy = AnyMember::stored(&second_name(), &text("plain words "));
    let hiding = Hiding::in_an_extra_field(b"", &second());
    let before_the_data = 30 + "inner.zip".len() + if is_compressed { 5 } else { 0 };
    let data_at = hiding.bytes.len() + before_the_data;
    let inner = ended(&hiding, &decoy, &decoy.local_record(), data_at);
    let holder = holding(&inner, is_compressed);
    let bytes = [&hiding.bytes[..], &holder.local_record()].concat();
    let Around::ItsEndRecord { comment } = around else {
        return bytes;
    };
    let listed = [
        &hiding.of_the_first[..],
        &holder.central_record(hiding.bytes.len()),
    ]
    .concat();
    let end = end_of(2, listed.len(), bytes.len(), &vec![b'c'; *comment]);
    [bytes, listed, end].concat()
}

struct Beside {
    holders: Vec<AnyMember>,
    comment: Vec<u8>,
}

fn listing_the_hidden_beside(beside: &Beside) -> Vec<u8> {
    let hiding = Hiding::in_an_extra_field(HOST, &second());
    let (bytes, listed) = beside.holders.iter().fold(
        (hiding.bytes.clone(), hiding.of_both()),
        |(bytes, listed), holder| {
            let record = holder.central_record(bytes.len());
            (
                [bytes, holder.local_record()].concat(),
                [listed, record].concat(),
            )
        },
    );
    let entries = u16::try_from(beside.holders.len() + 2).unwrap();
    let end = end_of(entries, listed.len(), bytes.len(), &beside.comment);
    [bytes, listed, end].concat()
}

#[test]
fn an_end_record_in_carried_data_takes_no_member_from_the_archives_own_directory() {
    let hiding = Hiding::in_an_extra_field(HOST, &second());
    let before = |is_compressed| {
        hiding.bytes.len() + 30 + "inner.zip".len() + if is_compressed { 5 } else { 0 }
    };
    let miscounting = |is_compressed| {
        let listed = &hiding.of_the_hidden;
        [
            &listed[..],
            &end_of(2, listed.len(), before(is_compressed), b""),
        ]
        .concat()
    };
    let in_two_ways = |is_compressed| {
        let [one, other] = [&hiding.of_the_hidden, &hiding.of_the_first];
        let end = end_of(1, other.len(), before(is_compressed), b"");
        [&one[..], other, &end].concat()
    };
    let elsewhere = |is_compressed| {
        let listed = &hiding.of_the_hidden;
        let mut wrong = listed.clone();
        wrong[10] = 0;
        let end = end_of(1, listed.len(), before(is_compressed), b"");
        [&wrong[..], &end].concat()
    };
    let beside = |holders: Vec<AnyMember>| {
        listing_the_hidden_beside(&Beside {
            holders,
            comment: Vec::new(),
        })
    };
    let leading_nowhere = holding(&end_of(1, 0, 5, b""), false).local_record();
    let mut cases = vec![
        case(
            "nothing carried",
            beside(vec![holding(b"plain words", false)]),
            &[SECOND_SCANNED],
        ),
        case(
            "one that leads nowhere, at the end of the comment",
            listing_the_hidden_beside(&Beside {
                holders: Vec::new(),
                comment: leading_nowhere,
            }),
            &[DAMAGED, SECOND_SCANNED],
        ),
    ];
    for is_compressed in [false, true] {
        for (shape, carried) in [
            ("one that counts wrongly", miscounting(is_compressed)),
            (
                "one that tells of two directories",
                in_two_ways(is_compressed),
            ),
            ("one that lists it otherwise", elsewhere(is_compressed)),
        ] {
            let holder = holding(&carried, is_compressed);
            for holders in [1, 40] {
                cases.push(case(
                    shape,
                    beside(vec![holder.clone(); holders]),
                    &[DAMAGED, SECOND_SCANNED],
                ));
            }
        }
    }
    check_each("zip-members-listed-beside-carried-end-records", &cases);
}

#[test]
fn many_carried_end_records_of_one_directory_leave_the_archives_own_members_scanned() {
    const RECORDS: usize = 8000;
    const END_RECORDS: u32 = 16_000;
    let record = first().central_record(0);
    let length = record.len() * RECORDS;
    let mut carried = record.repeat(RECORDS);
    for said_to_start_at in 0..END_RECORDS {
        let reaching_back = u32::try_from(carried.len()).unwrap();
        let mut end = end_of(u16::try_from(RECORDS).unwrap(), length, 0, b"");
        end[12..16].copy_from_slice(&reaching_back.to_le_bytes());
        end[16..20].copy_from_slice(&said_to_start_at.to_le_bytes());
        carried.extend(end);
    }
    let file = listing_the_hidden_beside(&Beside {
        holders: vec![holding(&carried, false)],
        comment: Vec::new(),
    });
    check_each(
        "zip-many-carried-end-records",
        &[case("many", file, &[DAMAGED, SECOND_SCANNED])],
    );
}

#[test]
fn a_place_told_in_a_carried_archive_that_meets_a_member_of_another_is_named_only_where_a_program_reads_it()
 {
    let content = AnyMember::stored("c.txt", &text("plain words "));
    let met_at = 30 + "one.jar".len();
    let padded = |length: usize| AnyMember::stored("p", &vec![b'p'; length - 31]);
    let one = archive_of(&[first(), content.clone()]);
    let in_a_zip = {
        let other = archive_of(&[padded(met_at), content.clone()]);
        archive_of(&[
            AnyMember::stored("one.jar", &one),
            AnyMember::stored("two.jar", &other),
        ])
    };
    let in_a_tar = {
        let other = archive_of(&[padded(512), content]);
        tar_archive(&[Entry::file("one", &one), Entry::file("two", &other)])
    };
    check_each(
        "zip-places-that-meet-by-chance",
        &[
            case("stored in an archive", in_a_zip, &[]),
            case(
                "in a tar file, the last of it, where a program extracts a cut piece",
                in_a_tar,
                &[DAMAGED],
            ),
        ],
    );
}

fn second_name() -> String {
    String::from_utf8(second().local.name).unwrap()
}

#[test]
fn an_end_record_sound_where_it_is_carried_may_lead_elsewhere_in_the_file_around_it() {
    let by_the_member = |_: &Hiding, decoy: &AnyMember, bytes: &[u8], _: usize| {
        let listed = decoy.central_record(HIDDEN_AT);
        let end = end_of(1, listed.len(), bytes.len() + HIDDEN_AT, b"");
        [bytes, &listed, &end].concat()
    };
    let by_the_directory = |hiding: &Hiding, decoy: &AnyMember, bytes: &[u8], at: usize| {
        let other = &hiding.of_the_hidden;
        let bytes = [&other[..], bytes].concat();
        let listed = decoy.central_record(at + other.len());
        let end = end_of(1, listed.len(), at, b"");
        [&bytes[..], &listed, &end].concat()
    };
    let counted_from_the_tar_file = {
        const DATA_AT: usize = 512;
        let hidden = second().central_record(DATA_AT + HIDDEN_AT);
        let hidden_at = HIDDEN_AT + second().local_record().len();
        let telling_of_it = end_of(1, hidden.len(), DATA_AT + hidden_at, b"");
        let held = [&second().local_record()[..], &hidden].concat();
        let hiding = first().whose(|member| {
            member.local.extra = extra_field(0x4242, &held);
            member.listed.extra = extra_field(0x4242, &telling_of_it);
        });
        let part = archive_of(&[hiding]);
        tar_archive(&[Entry::file("inner.zip", &part)])
    };
    check_each(
        "zip-end-records-sound-where-carried",
        &[
            case(
                "to another member",
                sound_where_it_is_carried(by_the_member, false, &Around::NoEndRecord),
                &[DAMAGED],
            ),
            case(
                "to another member, a long comment behind",
                sound_where_it_is_carried(
                    by_the_member,
                    false,
                    &Around::ItsEndRecord { comment: 65_000 },
                ),
                &[],
            ),
            case(
                "to another member, in a stored block",
                sound_where_it_is_carried(
                    by_the_member,
                    true,
                    &Around::ItsEndRecord { comment: 0 },
                ),
                &[],
            ),
            case(
                "to its own member, counted from the start of the tar file",
                counted_from_the_tar_file,
                &[SECOND_SCANNED],
            ),
            case(
                "to another directory",
                sound_where_it_is_carried(by_the_directory, false, &Around::NoEndRecord),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn a_member_told_of_from_a_copy_it_does_not_lie_in_is_named() {
    let hidden = second();
    let in_the_comment = |member: &AnyMember| {
        let comment = member.local_record();
        laid_out(&[first()]).ended(&comment)
    };
    let hiding = Hiding::in_an_extra_field(b"", &hidden);
    let told_of_by_nothing = {
        let one = &hiding.of_the_first;
        hiding.ended_by(one, &end_of(1, one.len(), hiding.bytes.len(), b""))
    };
    let telling = {
        let listed = hiding.of_both();
        let at = hiding.bytes.len();
        let telling_of = [&hiding.of_the_first[..], &listed].concat();
        let told_at = at + hiding.of_the_first.len();
        (telling_of, listed.len(), told_at)
    };
    let from_a_comment = |is_compressed| {
        let (directories, length, told_at) = &telling;
        let end = end_of(2, *length, *told_at, b"");
        let holder = holding(&end, is_compressed).local_record();
        let outer = end_of(1, hiding.of_the_first.len(), hiding.bytes.len(), &holder);
        [&hiding.bytes[..], directories, &outer].concat()
    };
    check_each(
        "zip-members-outside-the-copy-telling-of-them",
        &[
            case(
                "in the comment of the end record, where it is found",
                in_the_comment(&hidden),
                &[SECOND_SCANNED],
            ),
            case(
                "in an extra field, told of by nothing",
                told_of_by_nothing,
                &[],
            ),
            case(
                "told of from stored data in a comment",
                from_a_comment(false),
                &[DAMAGED],
            ),
            case(
                "told of from a stored block in a comment",
                from_a_comment(true),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn an_archive_whose_first_header_a_program_passes_over_is_named() {
    const FILLED: &[u8] = b"\x01\x02\xff\xff";
    let named = |name: &[u8]| {
        AnyMember::stored("", &text("plain words ")).whose(|member| {
            member.local.name = name.to_vec();
            member.listed.name = name.to_vec();
        })
    };
    let damaged = |name: &[u8], length: usize| {
        let mut member = named(name);
        member.local.extra = [FILLED, &vec![b'e'; length]].concat();
        member
    };
    let whole = |member: AnyMember| archive_of(&[member, first()]);
    let without_an_end = |member: AnyMember| laid_out(&[member, first()]).members;
    let long = vec![b'n'; 513];
    check_each(
        "zip-first-headers-passed-over",
        &[
            case("a plain name", whole(named(b"a.txt")), &[]),
            case("zeros behind the name", whole(named(b"a.txt\0\0")), &[]),
            case("a name behind a zero", whole(named(b"\0a.txt")), &[DAMAGED]),
            case("a zero inside", whole(named(b"a\0.txt")), &[DAMAGED]),
            case(
                "a name behind a zero, behind other bytes",
                in_a_file(&whole(named(b"\0a.txt"))),
                &[DAMAGED],
            ),
            case(
                "a name behind a zero, and no end record",
                without_an_end(named(b"\0a.txt")),
                &[DAMAGED],
            ),
            case(
                "a name behind a zero, behind other bytes, and no end record",
                in_a_file(&without_an_end(named(b"\0a.txt"))),
                &[DAMAGED],
            ),
            case(
                "an extra field cut short",
                whole(damaged(b"a.txt", 512)),
                &[],
            ),
            case(
                "a longer extra field cut short",
                whole(damaged(b"a.txt", 513)),
                &[DAMAGED],
            ),
            case(
                "an extra field cut short behind no name",
                whole(damaged(b"", 1)),
                &[DAMAGED],
            ),
            case(
                "an extra field cut short behind a long name",
                whole(damaged(&long, 1)),
                &[DAMAGED],
            ),
            case(
                "an extra field cut short behind a name one shorter",
                whole(damaged(&long[1..], 1)),
                &[],
            ),
        ],
    );
}

fn streamed_archive() -> Vec<u8> {
    let members: Vec<AnyMember> = (0..40)
        .map(|index| AnyMember::deflated(&format!("m{index}"), &text("plain words ")))
        .chain([second()])
        .map(|member| member.streamed(MARKED))
        .collect();
    archive_of(&members)
}

#[test]
fn a_streamed_archive_behind_other_bytes_is_scanned_whole_and_names_nothing() {
    let one_listed_otherwise = {
        let member = second().streamed(MARKED).whose(|member| {
            member.listed.compressed /= 2;
        });
        archive_of(&[first().streamed(MARKED), member])
    };
    check_each(
        "zip-streamed-behind-other-bytes",
        &[
            case(
                "behind the mark of a module file",
                [&b"JM\x01\x00"[..], &streamed_archive()].concat(),
                &[SECOND_SCANNED],
            ),
            case(
                "behind other bytes",
                in_a_file(&streamed_archive()),
                &[SECOND_SCANNED],
            ),
            case(
                "one after another",
                [HOST, &streamed_archive(), HOST, &streamed_archive()].concat(),
                &[SECOND_SCANNED],
            ),
            case(
                "one member listed as half as long",
                in_a_file(&one_listed_otherwise),
                &[IN_USE, DAMAGED],
            ),
        ],
    );
}

fn starts_of_files_of_each_kind() -> Vec<(&'static str, Vec<u8>)> {
    let tar = {
        let mut header = vec![0; 1024];
        header[..5].copy_from_slice(b"a.txt");
        header[100..108].copy_from_slice(b"0000644\0");
        header[124..136].copy_from_slice(b"00000000005\0");
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        header[512..517].copy_from_slice(b"hello");
        header
    };
    let zeros_after = |start: &[u8], zeros: usize| [start, &vec![0; zeros]].concat();
    vec![
        ("MP3", zeros_after(b"ID3\x03", 106)),
        ("tar", tar),
        ("PNG", zeros_after(b"\x89PNG\r\n\x1a\n", 60)),
        ("GIF", zeros_after(b"GIF89a", 60)),
        ("JPEG", zeros_after(b"\xff\xd8\xff\xe0\x00\x10JFIF", 60)),
        ("BMP", zeros_after(b"BM", 60)),
        ("RIFF", zeros_after(b"RIFF\x24\0\0\0WAVEfmt ", 40)),
        ("ELF", zeros_after(b"\x7fELF\x02\x01\x01", 60)),
        ("Java class", zeros_after(b"\xca\xfe\xba\xbe\0\0\0\x34", 40)),
        (
            "OLE2",
            zeros_after(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 600),
        ),
        ("RTF", b"{\\rtf1\\ansi hello}\n".to_vec()),
        (
            "PDF",
            b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n".to_vec(),
        ),
        (
            "HTML",
            b"<html><body><p>hello</p></body></html>\n".repeat(5),
        ),
        (
            "mail",
            b"From: a\r\nTo: b\r\nSubject: x\r\n\r\nhello\r\n".to_vec(),
        ),
        ("text", b"some words of plain text\n".repeat(20)),
        ("script", b"#!/bin/sh\nexit\n".to_vec()),
        ("binary data", HOST.to_vec()),
        ("Ogg", zeros_after(b"OggS", 60)),
        ("Flash", zeros_after(b"FWS\x05", 40)),
    ]
}

#[test]
fn a_member_behind_a_file_of_any_kind_is_accounted_for_under_the_longest_comment() {
    let cases: Vec<Case> = starts_of_files_of_each_kind()
        .into_iter()
        .map(|(kind, start)| {
            let hiding = Hiding::in_an_extra_field(&start, &second());
            let both = hiding.of_both();
            let end = end_of(2, both.len(), hiding.bytes.len(), &vec![b'c'; 0xffff]);
            case(kind, hiding.ended_by(&both, &end), &[SECOND_SCANNED])
        })
        .collect();
    let files: Vec<&[u8]> = cases.iter().map(|case| case.file.as_slice()).collect();
    let named = named_with_no_marks_searched("zip-behind-files-of-any-kind", &files);
    let missed: Vec<_> = cases
        .iter()
        .zip(named)
        .filter(|(_, named)| !named.iter().any(|name| name == SECOND_SCANNED))
        .map(|(case, named)| format!("{}: {named:?}", case.shape))
        .collect();
    assert!(missed.is_empty(), "{missed:#?}");
}

fn between_two(more: &[u8]) -> Vec<u8> {
    archive_of(&[first().followed_by(more), second()])
}

fn after_two_streamed_with_no_directory(sizes: &[u8]) -> Vec<u8> {
    let last = second().whose(|member| {
        member.local.flags = STREAMED;
        member.then = sizes.to_vec();
    });
    laid_out(&[first(), last]).members
}

fn wide_sizes(member: &AnyMember) -> [u8; 16] {
    let mut sizes = [0; 16];
    sizes[..4].copy_from_slice(&member.listed.real.to_le_bytes());
    sizes[8..12].copy_from_slice(&member.listed.compressed.to_le_bytes());
    sizes
}

fn signed_in_a_block(said_to_start: u64, before_it: &[u8]) -> Vec<u8> {
    let laid = laid_out(&[first(), second()]);
    let content = [7; 200];
    let length = 224u64;
    let block = [
        &(length + said_to_start).to_le_bytes()[..],
        &content,
        &length.to_le_bytes(),
        b"APK Sig Block 42",
    ]
    .concat();
    let at = laid.members.len() + before_it.len() + block.len();
    let end = end_of(2, laid.directory.len(), at, b"");
    [&laid.members[..], before_it, &block, &laid.directory, &end].concat()
}

fn listed_backwards() -> Vec<u8> {
    let members: Vec<AnyMember> = (0..8)
        .map(|index| AnyMember::deflated(&index.to_string(), &text("plain words ")).streamed(b""))
        .collect();
    let mut laid = laid_out(&members);
    let length = laid.directory.len() / members.len();
    laid.directory = laid
        .directory
        .chunks(length)
        .rev()
        .collect::<Vec<_>>()
        .concat();
    laid.ended(b"")
}

#[test]
fn what_lies_between_the_members_is_named_unless_the_format_puts_it_there() {
    let compressed = second().local.compressed.to_le_bytes();
    let cut_sizes = [&[1, 2, 3, 4][..], &compressed].concat();
    check_each(
        "zip-between-its-members",
        &[
            case("content", between_two(&hidden()), &[IN_USE]),
            case(
                "content behind the end record",
                [archive_of(&[first(), second()]), hidden()].concat(),
                &[],
            ),
            case("a signing block", signed_in_a_block(0, b""), &[]),
            case(
                "a signing block, behind other bytes",
                in_a_file(&signed_in_a_block(0, b"")),
                &[],
            ),
            case(
                "content before a signing block, behind other bytes",
                in_a_file(&signed_in_a_block(0, &hidden())),
                &[IN_USE],
            ),
            case(
                "a signing block after padding",
                signed_in_a_block(0, &[0; 4096]),
                &[],
            ),
            case(
                "a signing block of two sizes",
                signed_in_a_block(3, b""),
                &[IN_USE],
            ),
            case(
                "an end record in the comment that leads to no directory",
                laid_out(&[first(), second().streamed(MARKED)])
                    .ended(&[&b"a comment "[..], &end_of(0, 0, 10_000_000, b"")].concat()),
                &[IN_USE],
            ),
            case(
                "sizes cut short at the end",
                [&laid_out(&[first(), second()]).members[..], &cut_sizes].concat(),
                &[IN_USE],
            ),
            case(
                "a central record behind a mark of many volumes",
                [MARKED, &between_two(&first().central_record(0))].concat(),
                &[],
            ),
        ],
    );
}

#[test]
fn a_record_between_the_members_is_no_content_and_what_follows_it_is() {
    let comment = second().whose(|member| member.listed_comment = hidden());
    let as_a_comment = |at: usize| between_two(&comment.central_record(at));
    let second_starts_at = as_a_comment(0)
        .windows(4)
        .rposition(|window| window == b"PK\x03\x04")
        .unwrap();
    let [compressed, real] = [second().local.compressed, second().local.real];
    let in_eight_bytes = [
        &[1, 2, 3, 4][..],
        &u64::from(compressed).to_le_bytes(),
        &u64::from(real).to_le_bytes(),
    ]
    .concat();
    let far_hidden = |distance: usize| {
        let far = [vec![0; distance], vec![b'x'; 40]].concat();
        between_two(&far)
    };
    check_each(
        "zip-records-between-its-members",
        &[
            case(
                "an extra data record",
                between_two(b"PK\x06\x08\0\0\0\0"),
                &[],
            ),
            case("a digital signature", between_two(b"PK\x05\x05\0\0"), &[]),
            case(
                "a ZIP64 end record",
                between_two(&[&b"PK\x06\x06"[..], &[0; 52]].concat()),
                &[],
            ),
            case(
                "a ZIP64 locator",
                between_two(&[&b"PK\x06\x07"[..], &[0; 16]].concat()),
                &[],
            ),
            case("a mark of one volume", between_two(b"PK00"), &[]),
            case("a mark of many volumes", between_two(MARKED), &[IN_USE]),
            case(
                "a mark of many volumes before all members",
                [MARKED, &archive_of(&[first(), second()])].concat(),
                &[],
            ),
            case(
                "an end record in the way",
                between_two(&end_of(0, 0, 0, b"")),
                &[],
            ),
            case(
                "an end record with a comment in the way",
                between_two(&end_of(0, 0, 0, &hidden())),
                &[],
            ),
            case(
                "a central record listing an earlier member",
                as_a_comment(0),
                &[],
            ),
            case(
                "a central record listing a later member",
                as_a_comment(second_starts_at),
                &[IN_USE],
            ),
            case(
                "sizes in eight bytes at the end",
                after_two_streamed_with_no_directory(&in_eight_bytes),
                &[DAMAGED],
            ),
            case(
                "sizes in eight bytes behind a member that has them",
                [&laid_out(&[first(), second()]).members[..], &in_eight_bytes].concat(),
                &[],
            ),
            case(
                "members listed backwards, their sizes unmarked",
                listed_backwards(),
                &[],
            ),
            case(
                "content across a window of the search",
                far_hidden(65_535),
                &[IN_USE],
            ),
            case("padding", between_two(&vec![0; 70_000]), &[]),
        ],
    );
}

#[test]
fn a_member_with_sizes_in_eight_bytes_is_compared_as_any_other() {
    let sizes = wide_sizes(&second());
    let listed_wide = |sizes: &[u8]| {
        second().whose(|member| {
            member.listed.extra =
                [extra_field(0x5455, &[1, 2, 3, 4, 5]), extra_field(1, sizes)].concat();
            (member.listed.compressed, member.listed.real) = (TOLD_ELSEWHERE, TOLD_ELSEWHERE);
        })
    };
    let one_more = {
        let mut sizes = sizes;
        sizes[0] += 1;
        sizes
    };
    let listed_nowhere = second().whose(|member| member.listed.compressed = TOLD_ELSEWHERE);
    let local_wide = second().whose(|member| {
        member.local.extra = extra_field(1, &sizes);
        (member.local.compressed, member.local.real) = (TOLD_ELSEWHERE, TOLD_ELSEWHERE);
    });
    let whole = |member: AnyMember| archive_of(&[member, first()]);
    let its_start_told_wide = |at: usize| {
        let start = u64::try_from(at).unwrap().to_le_bytes();
        let member = second().whose(|member| {
            member.listed.extra = extra_field(1, &start);
            member.listed_at = Some(TOLD_ELSEWHERE);
        });
        whole(member)
    };
    check_each(
        "zip-sizes-in-eight-bytes",
        &[
            case("listed", whole(listed_wide(&sizes)), &[]),
            case(
                "listed, in a file",
                in_a_file(&whole(listed_wide(&sizes))),
                &[],
            ),
            case(
                "listed as one more",
                whole(listed_wide(&one_more)),
                &[DAMAGED],
            ),
            case(
                "listed as one more, in a file",
                in_a_file(&whole(listed_wide(&one_more))),
                &[DAMAGED],
            ),
            case(
                "listed in no field",
                whole(listed_nowhere),
                &[DAMAGED, ZIP64],
            ),
            case("in its own header", whole(local_wide), &[SECOND_SCANNED]),
            case("its start listed", its_start_told_wide(0), &[]),
            case(
                "its start listed wrong",
                its_start_told_wide(3),
                &[DAMAGED, SECOND_SCANNED],
            ),
        ],
    );
}

fn many() -> Vec<AnyMember> {
    (0..12)
        .map(|index| AnyMember::stored(&format!("m{index}"), &text("plain words ").repeat(4)))
        .collect()
}

fn many_moved_by_padding_before_the_directory(host: &[u8], padding: usize) -> Vec<u8> {
    let laid = laid_out(&many());
    let end = end_of(12, laid.directory.len(), laid.members.len(), b"");
    let padding = vec![0; padding];
    [host, &laid.members, &padding, &laid.directory, &end].concat()
}

fn found_four_bytes_behind_where_it_is_listed() -> Vec<u8> {
    let second_at = HOST.len() + first().local_record().len();
    let members = [
        HOST,
        &first().local_record(),
        &[0; 4],
        &second().local_record(),
    ]
    .concat();
    let directory = [
        first().central_record(HOST.len()),
        second().central_record(second_at),
    ]
    .concat();
    let end = end_of(2, directory.len(), members.len(), b"");
    [members, directory, end].concat()
}

fn many_moved_after_the_first(padding: usize) -> Vec<u8> {
    let laid = laid_out(&many());
    let (before, after) = laid.members.split_at(many()[0].local_record().len());
    let directory_at = laid.members.len() + padding;
    let end = end_of(12, laid.directory.len(), directory_at, b"");
    in_a_file(&[before, &vec![0; padding], after, &laid.directory, &end].concat())
}

fn of_another_volume() -> Vec<u8> {
    let mut whole = archive_of(&[first(), second()]);
    let end = whole.len() - 22;
    whole[end + 4] = 1;
    whole
}

fn unmarked() -> AnyMember {
    second().whose(|member| member.local.mark = *b"PK\x03\x05")
}

fn directory_told_by_its_start_alone() -> Vec<u8> {
    let laid = laid_out(&[first()]);
    let member_at = HOST.len() + laid.members.len();
    let directory = unmarked().central_record(member_at);
    let members = [HOST, &laid.members, &unmarked().local_record()].concat();
    let end = end_of(1, 0, members.len(), b"");
    [&members[..], &directory, &end, b"more bytes"].concat()
}

fn ending_in_a_directory_told_nowhere() -> Vec<u8> {
    let laid = laid_out(&[first(), unknown_to_a_carver()]);
    let end = end_of(2, 0, laid.directory.len(), b"");
    in_a_file(&[laid.members, laid.directory, end].concat())
}

#[test]
fn a_directory_ending_a_file_is_held_against_what_was_found_in_the_file() {
    let odd = unknown_to_a_carver;
    let long_comment = vec![b'c'; 0xffff];
    let ending =
        |members: &[AnyMember], comment: &[u8]| in_a_file(&laid_out(members).ended(comment));
    let mut comment_cut_short = ending(&[first(), odd()], b"");
    let comment_length_at = comment_cut_short.len() - 2;
    comment_cut_short[comment_length_at] = 80;
    comment_cut_short.extend_from_slice(b"short");
    let cut_end_in_its_comment = [&b"PK\x05\x06"[..], &[0; 16], &[80, 0]].concat();
    check_each(
        "zip-directory-ending-a-file",
        &[
            case("every member found", ending(&[first(), second()], b""), &[]),
            case(
                "every member found, the longest comment",
                ending(&[first(), second()], &long_comment),
                &[],
            ),
            case(
                "one not found, the longest comment",
                ending(&[first(), odd()], &long_comment),
                &[SECOND_SCANNED],
            ),
            case(
                "the one mark damaged, before a comment",
                ending(&[unmarked()], &[b'k'; 900]),
                &[DAMAGED],
            ),
            case(
                "a directory told by its start alone, before more bytes",
                directory_told_by_its_start_alone(),
                &[DAMAGED],
            ),
            case("a comment cut short", comment_cut_short, &[SECOND_SCANNED]),
            case(
                "an end record cut short in the comment",
                ending(&[first(), odd()], &cut_end_in_its_comment),
                &[SECOND_SCANNED],
            ),
            case(
                "a directory told nowhere",
                ending_in_a_directory_told_nowhere(),
                &[DAMAGED],
            ),
            case(
                "a host longer than the search",
                [vec![b'q'; 300_000], ending(&[odd()], &[b'k'; 900])].concat(),
                &[SECOND_SCANNED],
            ),
            case(
                "a volume that starts with a member's header",
                of_another_volume(),
                &[],
            ),
            case(
                "a volume that starts with the letters of every mark",
                [b"PK of another kind", &of_another_volume()[..]].concat(),
                &[],
            ),
            case(
                "another compressed size in the first header",
                in_a_file(&archive_of(&[
                    second().whose(|member| member.local.compressed -= 3),
                    first(),
                ])),
                &[DAMAGED],
            ),
            case(
                "a volume that starts inside a member",
                of_another_volume()[9..].to_vec(),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn a_member_off_its_place_is_named_but_where_the_records_of_a_spreadsheet_move_it() {
    check_each(
        "zip-members-off-their-place",
        &[
            case(
                "padding before the directory",
                many_moved_by_padding_before_the_directory(HOST, 4),
                &[DAMAGED],
            ),
            case(
                "a spreadsheet's record before the directory",
                many_moved_by_padding_before_the_directory(SPREADSHEET, 4),
                &[],
            ),
            case(
                "a record of a spreadsheet's theme before the directory",
                many_moved_by_padding_before_the_directory(SPREADSHEET, 16),
                &[],
            ),
            case(
                "three bytes before the directory in a spreadsheet",
                many_moved_by_padding_before_the_directory(SPREADSHEET, 3),
                &[DAMAGED],
            ),
            case(
                "more before the directory than a spreadsheet's records take",
                many_moved_by_padding_before_the_directory(SPREADSHEET, 400),
                &[DAMAGED],
            ),
            case(
                "padding after the first member",
                many_moved_after_the_first(4),
                &[DAMAGED],
            ),
            case(
                "a member four bytes behind where it is listed",
                found_four_bytes_behind_where_it_is_listed(),
                &[DAMAGED],
            ),
            case(
                "more after the first member than padding takes",
                many_moved_after_the_first(400),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn a_member_found_with_other_fields_than_the_directory_lists_is_named() {
    let differing =
        |change: fn(&mut AnyMember)| in_a_file(&archive_of(&[first(), second().whose(change)]));
    check_each(
        "zip-found-with-other-fields",
        &[
            case(
                "no compressed size listed",
                differing(|member| member.listed.compressed = 0),
                &[DAMAGED],
            ),
            case(
                "no real size listed",
                differing(|member| member.listed.real = 0),
                &[DAMAGED],
            ),
            case(
                "another method listed",
                differing(|member| member.listed.method = 12),
                &[DAMAGED],
            ),
            case(
                "another length of the name listed",
                differing(|member| member.listed.name = b"longer.txt".to_vec()),
                &[DAMAGED],
            ),
            case(
                "masked in both headers",
                differing(|member| {
                    member.local.flags = MASKED;
                    member.listed.flags = MASKED;
                }),
                &[ENCRYPTED_MEMBER],
            ),
            case(
                "encrypted in both headers",
                differing(|member| {
                    member.local.flags = ENCRYPTED;
                    member.listed.flags = ENCRYPTED;
                }),
                &[ENCRYPTED_MEMBER],
            ),
        ],
    );
}

fn behind_a_member_reaching_into_it_by(bytes: u32) -> Vec<u8> {
    let reaching = AnyMember::stored("s", b"0123456789").whose(|member| {
        member.local.compressed += bytes;
        member.local.real += bytes;
    });
    in_a_file(&laid_out(&[reaching, second()]).members)
}

fn whole_cabinet_said_to_take(length: Option<u32>) -> Vec<u8> {
    let files = vec![File::new("a.txt", &text("words of a cabinet "))];
    let mut whole =
        acceptance::cabinet::cabinet(&[Folder::of(Compression::Stored, files)]).unwrap();
    if let Some(length) = length {
        whole[8..12].copy_from_slice(&length.to_le_bytes());
    }
    in_a_file(&whole)
}

fn cabinet(length: u32, reserved: u8, version: u16, files: u16) -> Vec<u8> {
    let mut header = b"MSCF".to_vec();
    header.extend_from_slice(&[reserved, 0, 0, 0]);
    header.extend_from_slice(&length.to_le_bytes());
    header.extend_from_slice(&[0; 4]);
    header.extend_from_slice(&44u32.to_le_bytes());
    header.extend_from_slice(&[0; 4]);
    for value in [version, 1, files, 0, 0, 0] {
        header.extend_from_slice(&value.to_le_bytes());
    }
    header.extend_from_slice(&[0; 60]);
    in_a_file(&header)
}

fn said_to_be_empty(method: u16, data: &[u8], then: &[u8]) -> Vec<u8> {
    let member = AnyMember::stored("e.txt", b"").whose(|member| {
        member.local.method = method;
        member.listed.method = method;
        member.data = data.to_vec();
        let compressed = u32::try_from(data.len()).unwrap();
        member.local.compressed = compressed;
        member.listed.compressed = compressed;
        member.then = then.to_vec();
    });
    in_a_file(&laid_out(&[member]).members)
}

fn program_of(points_to: u8, after_its_mark: usize) -> Vec<u8> {
    let mut program = vec![0; 64];
    program[..2].copy_from_slice(b"MZ");
    program[0x3c] = points_to;
    program.extend_from_slice(b"PE\0\0");
    program.resize(program.len() + after_its_mark, 0);
    in_a_file(&program)
}

fn too_long_whose(change: fn(&mut AnyMember)) -> Vec<u8> {
    let member = second().whose(|member| {
        member.local.compressed = 1_000_000;
        change(member);
    });
    in_a_file(&laid_out(&[member]).members)
}

#[test]
fn a_mark_a_program_holds_as_a_constant_is_no_header() {
    let constant = |after: &[u8]| in_a_file(&[b"PK\x03\x04", after].concat());
    let words = b" words that follow a mark held as a constant in a program";
    check_each(
        "zip-marks-as-constants",
        &[
            case("zeros after a mark", constant(&[0; 60]), &[]),
            case(
                "a version and zeros after a mark",
                constant(&[&[20][..], &[0; 59]].concat()),
                &[],
            ),
            case("words after a mark", constant(words), &[]),
            case(
                "code after a mark",
                constant(&[&[0x74, 0x0a, 0x31, 0xc0, 0xc3][..], &[0x90; 50]].concat()),
                &[],
            ),
        ],
    );
}

#[test]
fn a_mark_is_a_damaged_header_only_where_the_fields_after_it_tell_so() {
    check_each(
        "zip-marks-in-files",
        &[
            case(
                "every other field whole",
                too_long_whose(|_| ()),
                &[DAMAGED],
            ),
            case(
                "no known version",
                too_long_whose(|member| member.local.version = 200),
                &[DAMAGED],
            ),
            case(
                "flags of no meaning",
                too_long_whose(|member| member.local.flags = NO_MEANING),
                &[DAMAGED],
            ),
            case(
                "no known version and flags of no meaning",
                too_long_whose(|member| {
                    member.local.version = 200;
                    member.local.flags = NO_MEANING;
                }),
                &[],
            ),
            case(
                "control characters in the name",
                too_long_whose(|member| member.local.name = b"a\x01b.txt".to_vec()),
                &[DAMAGED],
            ),
            case(
                "no known version, control characters in the name",
                too_long_whose(|member| {
                    member.local.version = 200;
                    member.local.name = b"a\x01b.txt".to_vec();
                }),
                &[],
            ),
            case(
                "no known version, a zero byte in the name",
                too_long_whose(|member| {
                    member.local.version = 200;
                    member.local.name = b"a\0b.txt".to_vec();
                }),
                &[],
            ),
            case(
                "known flags and method, no known version, a zero byte in the name",
                too_long_whose(|member| {
                    member.local.version = 200;
                    member.local.flags = 0x0800;
                    member.local.name = b"a\0b.txt".to_vec();
                }),
                &[],
            ),
            case(
                "an empty member before another mark",
                said_to_be_empty(0, b"", b"PK"),
                &[],
            ),
            case(
                "an empty member before content",
                said_to_be_empty(0, b"", b"content of a member that says it has none"),
                &[DAMAGED],
            ),
            case(
                "nothing, deflated",
                said_to_be_empty(8, b"\x03\0", b""),
                &[],
            ),
            case(
                "something said to be nothing",
                said_to_be_empty(8, b"junk", b""),
                &[DAMAGED],
            ),
            case(
                "content said to be nothing",
                said_to_be_empty(8, &hidden(), b""),
                &[DAMAGED],
            ),
            case(
                "a cabinet that lists a file",
                cabinet(400, 0, 0x0103, 1),
                &[DAMAGED],
            ),
        ],
    );
}

#[test]
fn what_lies_in_a_file_and_is_not_opened_is_named_unless_it_holds_nothing() {
    check_each(
        "zip-found-and-not-opened",
        &[
            case(
                "a header the member before it reaches one byte into",
                behind_a_member_reaching_into_it_by(1),
                &[DAMAGED],
            ),
            case(
                "a header the member before it reaches three bytes into",
                behind_a_member_reaching_into_it_by(3),
                &[DAMAGED],
            ),
            case(
                "a mark that is all the data of the member before it",
                behind_a_member_reaching_into_it_by(4),
                &[],
            ),
            case("a whole cabinet", whole_cabinet_said_to_take(None), &[]),
            case(
                "a cabinet said to take one byte",
                whole_cabinet_said_to_take(Some(1)),
                &[DAMAGED],
            ),
            case(
                "a cabinet that lists no file",
                cabinet(400, 0, 0x0103, 0),
                &[DAMAGED],
            ),
            case(
                "a cabinet of another version that lists no file",
                cabinet(400, 0, 0x0204, 0),
                &[],
            ),
            case(
                "a cabinet with a reserved field set that lists no file",
                cabinet(400, 4, 0x0103, 0),
                &[],
            ),
            case(
                "a program cut after its mark",
                program_of(64, 3),
                &[DAMAGED],
            ),
            case(
                "letters of a program that point elsewhere",
                program_of(16, 3),
                &[],
            ),
        ],
    );
}

#[test]
fn a_directory_there_was_no_time_to_check_is_named() {
    let file = in_a_file(&archive_of(&[unknown_to_a_carver()]));
    for milliseconds in 1..=4 {
        let limit = format!("--limits.scan-work={milliseconds}ms");
        let named = named_in_each("zip-no-time-to-check", &[&file], &limit);
        assert_ne!(named, [Vec::<String>::new()], "{limit}");
    }
}
