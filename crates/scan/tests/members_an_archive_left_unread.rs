#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::sync::atomic::{AtomicUsize, Ordering};

use debar_formats::{
    AccountsForItself, FormatModule, Limit, ListedMember, MembersReadInside, ModuleContext,
    ModuleError, ModuleOutput, Object, PartSource, Settled, Stage, ToldByItsListing,
    ToldInSeveralWays,
};
use debar_image::{Image, KindDescription, ObjectKind, OwnBytes, RecognitionRank};
use debar_scan::{FormatModules, NotScannedRecords, ScanSettings, Unobserved, scan_with_modules};
use test_container::{SIGNED_TEST_CONTAINER_MODULE, test_container_image_builder};

const MEMBERS: usize = 40;
const MEMBER_BYTES: usize = 16;

struct HoldsNoPart;

impl<'o> PartSource<'o> for HoldsNoPart {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

#[derive(Default)]
struct ListsMembersItDidNotRead {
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
        _told_in_several_ways: ToldInSeveralWays,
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
                },
            });
        }
        Ok(Settled::EveryListedMemberIsAccountedFor)
    }
}

fn members_opened_within(container_reading: Option<u64>) -> (usize, Vec<Limit>) {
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
    let image = image.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let module = ListsMembersItDidNotRead::default();
    let modules: &[&dyn FormatModule] = &[&module];
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.most_regenerated_reading_memory = container_reading;
    let file: Vec<u8> = (0..MEMBERS)
        .flat_map(|member| format!("member number {member:02}").into_bytes())
        .collect();
    assert_eq!(file.len(), MEMBERS.saturating_mul(MEMBER_BYTES));
    let report = scan_with_modules(
        &image,
        &file.as_slice(),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    let limits = report
        .limits
        .iter()
        .map(|event| event.limit)
        .filter(|limit| *limit == Limit::RegeneratedReadingMemory)
        .collect();
    (module.opened.load(Ordering::Relaxed), limits)
}

#[test]
fn the_members_an_archive_left_unread_wait_within_the_container_reading_memory() {
    assert_eq!(members_opened_within(None), (MEMBERS, Vec::new()));

    let room_for_eight_members = 8 * 48;
    let (opened, limits) = members_opened_within(Some(room_for_eight_members));

    assert_eq!(opened, 8, "the members that found room are still scanned");
    assert_eq!(limits, [Limit::RegeneratedReadingMemory]);
}
