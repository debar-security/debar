#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use debar_formats::{
    AccountsForItself, FormatModule, Limit, ListedMember, MembersReadInside, ModuleContext,
    ModuleError, ModuleOutput, Object, PartSource, ReadAs, Settled, Stage, ToldByItsListing,
    ToldOfItsContent, UnprovedExtraContent,
};
use debar_image::{Image, KindDescription, ObjectKind, OwnBytes, RecognitionRank};
use debar_scan::{
    FormatModules, NotScannedRecords, ScanSettings, Unobserved, scan_for_a_comparison_report,
    scan_with_modules,
};
use test_container::{
    ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER_MODULE,
    test_container_image_builder,
};

const MEMBERS: usize = 40;
const MEMBER_BYTES: usize = 16;
const EXTRA_FILES: u64 = 1_000;
const NOTED_FOR_EACH_BYTES: usize = size_of::<ListedMember>().saturating_add(size_of::<u64>());

struct HoldsNoPart;

impl<'o> PartSource<'o> for HoldsNoPart {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

struct ListsMembersItDidNotRead {
    settled: Settled,
    opened: AtomicUsize,
}

impl FormatModule for ListsMembersItDidNotRead {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Zip]
    }

    fn stage(&self) -> Stage {
        SIGNED_TEST_CONTAINER_MODULE.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        SIGNED_TEST_CONTAINER_MODULE.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        self.opened.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(HoldsNoPart))
    }

    fn archives_inside_settled(
        &self,
        _object: &Object<'_>,
        _read: &MembersReadInside<'_>,
        not_read: &mut dyn FnMut(ListedMember),
    ) -> Result<Settled, ModuleError> {
        for starts_at in (0..MEMBERS).map(|member| member.saturating_mul(MEMBER_BYTES)) {
            not_read(ListedMember {
                starts_at: u64::try_from(starts_at).unwrap(),
                length: 16,
                told: ToldByItsListing {
                    compressed_size: 16,
                    real_size: 16,
                    method: 0,
                    contents: Rc::from([ToldOfItsContent {
                        check: None,
                        real_size: 16,
                        modified_at: [0; 2],
                        is_understood: true,
                    }]),
                    read_as: ReadAs::AMemberBehindItsHeader,
                },
            });
        }
        Ok(self.settled)
    }
}

fn image_that_knows_archives() -> Vec<u8> {
    let mut image = test_container_image_builder().unwrap();
    image.describe_object_kind(
        ObjectKind::Zip,
        KindDescription {
            format_name: "Archive".to_owned(),
            groups: Vec::new(),
            recognition: RecognitionRank::default(),
            own_bytes: OwnBytes::NotMatched,
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    image.finish().unwrap()
}

fn members_opened(
    settled: Settled,
    container_reading: Option<u64>,
    most_files: u64,
) -> (usize, Vec<Limit>) {
    let file: Vec<u8> = (0..MEMBERS)
        .flat_map(|member| format!("member number {member:02}").into_bytes())
        .collect();
    assert_eq!(file.len(), MEMBERS.saturating_mul(MEMBER_BYTES));
    members_opened_in(&file, settled, container_reading, most_files)
}

fn members_opened_in(
    file: &[u8],
    settled: Settled,
    container_reading: Option<u64>,
    most_files: u64,
) -> (usize, Vec<Limit>) {
    let image = image_that_knows_archives();
    let image = Image::open(&image).unwrap();
    let module = ListsMembersItDidNotRead {
        settled,
        opened: AtomicUsize::new(0),
    };
    let modules: &[&dyn FormatModule] = &[&module, &TEST_CONTAINER_MODULE];
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.most_regenerated_reading_memory = container_reading;
    settings.limits.extra_content.most_files = most_files;
    let report = scan_with_modules(
        &image,
        &file,
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    let limits = report.limits.iter().map(|event| event.limit).collect();
    (module.opened.load(Ordering::Relaxed), limits)
}

#[test]
fn the_members_an_archive_left_unread_wait_within_the_container_reading_memory() {
    let settled = Settled::EveryListedMemberIsAccountedFor;
    assert_eq!(
        members_opened(settled, None, EXTRA_FILES),
        (MEMBERS, Vec::new())
    );

    let room_for_eight_members = u64::try_from(8 * NOTED_FOR_EACH_BYTES).unwrap();
    let (opened, limits) = members_opened(settled, Some(room_for_eight_members), EXTRA_FILES);

    assert_eq!(opened, 8, "the members that found room are still scanned");
    assert_eq!(limits, [Limit::RegeneratedReadingMemory]);
}

#[test]
fn members_listed_past_the_most_files_of_extra_content_are_named() {
    let settled = Settled::EveryListedMemberIsAccountedFor;

    assert_eq!(
        members_opened(settled, None, 8),
        (8, vec![Limit::ExtraFiles])
    );
}

fn members_opened_in_a_file_of(parts: usize, part: &[u8], most_files: u64) -> (usize, Vec<Limit>) {
    let file = (0..parts)
        .fold(ContainerWriter::new(), |writer, _| {
            writer.beyond_the_reference(part)
        })
        .end()
        .finish();
    let settled = Settled::EveryListedMemberIsAccountedFor;
    let room_for_the_members = u64::try_from(MEMBERS * NOTED_FOR_EACH_BYTES).unwrap();
    members_opened_in(&file, settled, Some(room_for_the_members), most_files)
}

#[test]
fn parts_too_short_to_be_scanned_take_no_room_of_the_container_reading_memory() {
    let beside = |parts| members_opened_in_a_file_of(parts, b"short", EXTRA_FILES);

    let beside_a_hundred = beside(100);

    assert!(beside_a_hundred.0 > 0);
    assert_eq!(beside(200), beside_a_hundred);
}

#[test]
fn parts_the_queue_refuses_take_no_room_of_the_container_reading_memory() {
    const MOST_FILES: u64 = 2;
    let refused_beside_two =
        |refused: usize| members_opened_in_a_file_of(2 + refused, b"a part of its own", MOST_FILES);

    let beside_one_refused = refused_beside_two(1);

    assert_eq!(beside_one_refused.1.first(), Some(&Limit::ExtraFiles));
    assert_eq!(refused_beside_two(100), beside_one_refused);
}

#[test]
fn members_told_of_by_an_archive_that_contradicts_itself_are_scanned_and_the_archive_is_named() {
    let (opened, limits) = members_opened(Settled::Contradicted { at: 0 }, None, EXTRA_FILES);

    assert_eq!(opened, MEMBERS);
    assert_eq!(limits, [Limit::DamagedStructure]);
}

fn an_archive_of_stored(members: &[&[u8]]) -> Vec<u8> {
    let low = |value: usize| u32::try_from(value).unwrap().to_le_bytes();
    let mut archive = Vec::new();
    let mut directory = Vec::new();
    for contents in members {
        let told = [
            &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
            &low(contents.len()),
            &low(contents.len()),
            &[1, 0, 0, 0],
        ]
        .concat();
        directory.extend([b"PK\x01\x02\x0a\x00", told.as_slice(), &[0; 10]].concat());
        directory.extend(low(archive.len()));
        directory.extend(b"m");
        archive.extend([b"PK\x03\x04", told.as_slice(), b"m", contents].concat());
    }
    let count = u16::try_from(members.len()).unwrap().to_le_bytes();
    let end = [
        b"PK\x05\x06\0\0\0\0".as_slice(),
        &count,
        &count,
        &low(directory.len()),
        &low(archive.len()),
        &[0; 2],
    ]
    .concat();
    [archive, directory, end].concat()
}

fn limits_a_comparison_report_names_of_an_archive_of(members: &[&[u8]]) -> Vec<Limit> {
    let image = image_that_knows_archives();
    let image = Image::open(&image).unwrap();
    let mut file = b"other bytes before an archive no search opens".to_vec();
    file.extend(an_archive_of_stored(members));
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.extra_content.most_files = 1;
    let report = scan_for_a_comparison_report(
        &image,
        &file.as_slice(),
        &settings,
        UnprovedExtraContent::LeftOut,
        &mut Unobserved,
    );
    report.limits.iter().map(|event| event.limit).collect()
}

#[test]
fn a_comparison_report_names_an_archive_whose_unread_members_hold_something() {
    let nothing: &[u8] = b"";
    assert_eq!(
        limits_a_comparison_report_names_of_an_archive_of(&[nothing, nothing]),
        []
    );
    assert_eq!(
        limits_a_comparison_report_names_of_an_archive_of(&[nothing, b"something"]),
        [Limit::DamagedStructure]
    );
}
