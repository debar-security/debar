#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object, Part,
    PartBytes, PartRole, PartSource, Stage, StoreError, StoreFault,
};
use debar_image::{FoundBy, Image, ObjectKind};
use debar_scan::{
    Completion, ExtraContentLimits, FinishedObject, FormatModules, LayerId, Limits,
    ObjectBytes as _, ObjectObserver, ScanReport, ScanSettings, ScanTime, scan_with_modules,
};
use test_container::{MAGIC, TEST_CONTAINER, test_container_image_builder};

const REQUIREMENT: &str =
    "What Is Read Again After All Else Takes No Place From Other Extra Content";
const FOUND_AT_ONCE: [&[u8]; 2] = [
    b"the first object found at once",
    b"the second object found at once",
];
const FOUND_WHEN_READ_AGAIN: &[u8] = b"the object found when it is read again";

#[derive(Clone, Copy)]
enum ReadAgain {
    BeforeWhatIsFoundAtOnce,
    AfterIt,
    AfterItWithAStoreThatFails,
}

struct ReadingAgain {
    is_failed_by_the_store: bool,
}

static READING_AGAIN: ReadingAgain = ReadingAgain {
    is_failed_by_the_store: false,
};
static READING_AGAIN_WITH_A_STORE_THAT_FAILS: ReadingAgain = ReadingAgain {
    is_failed_by_the_store: true,
};

struct Given<'o>(Vec<ModuleOutput<'o>>);

impl<'o> PartSource<'o> for Given<'o> {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.pop())
    }
}

fn extra<'o>(object: &Object<'_>, bytes: &[u8]) -> ModuleOutput<'o> {
    let mut whole = vec![0; usize::try_from(object.length()).unwrap()];
    object.read_at(0, &mut whole).unwrap();
    let offset = whole
        .windows(bytes.len())
        .position(|window| window == bytes)
        .unwrap();
    ModuleOutput::Part(Part {
        bytes: PartBytes::Window {
            offset: u64::try_from(offset).unwrap(),
            length: u64::try_from(bytes.len()).unwrap(),
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    })
}

impl FormatModule for ReadAgain {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut outputs: Vec<_> = FOUND_AT_ONCE
            .iter()
            .rev()
            .map(|bytes| extra(&object, bytes))
            .collect();
        let read_again = ModuleOutput::ReadAgainAfterAllElse(match self {
            Self::BeforeWhatIsFoundAtOnce | Self::AfterIt => &READING_AGAIN,
            Self::AfterItWithAStoreThatFails => &READING_AGAIN_WITH_A_STORE_THAT_FAILS,
        });
        match self {
            Self::BeforeWhatIsFoundAtOnce => outputs.push(read_again),
            Self::AfterIt | Self::AfterItWithAStoreThatFails => outputs.insert(0, read_again),
        }
        Ok(Box::new(Given(outputs)))
    }
}

impl FormatModule for ReadingAgain {
    fn kinds(&self) -> &[ObjectKind] {
        &[]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        if self.is_failed_by_the_store {
            return Err(ModuleError::Store(StoreError::Fault(
                StoreFault::ProducedWhileProducing,
            )));
        }
        Ok(Box::new(Given(vec![extra(&object, FOUND_WHEN_READ_AGAIN)])))
    }
}

#[derive(Default)]
struct Found {
    objects: Vec<Vec<u8>>,
    read_again: usize,
}

impl ObjectObserver for Found {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
        object.bytes.read_at(0, &mut bytes).unwrap();
        if !bytes.starts_with(MAGIC) {
            self.objects.push(bytes);
        }
    }

    fn view_pushed(&mut self, _view: LayerId, _of: LayerId) {
        self.read_again += 1;
    }
}

fn scanned_within(extra_content: ExtraContentLimits, module: ReadAgain) -> (Found, ScanReport) {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let container = [
        MAGIC,
        b"    ",
        FOUND_WHEN_READ_AGAIN,
        FOUND_AT_ONCE[0],
        FOUND_AT_ONCE[1],
    ]
    .concat();
    let settings = ScanSettings {
        limits: Limits {
            extra_content,
            ..Limits::default()
        },
        ..ScanSettings::default()
    };
    let mut found = Found::default();
    let report = scan_with_modules(
        &image,
        &container.as_slice(),
        &settings,
        FormatModules::new(&[&module]),
        &mut found,
    );
    (found, report)
}

fn named(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|event| event.limit).collect()
}

#[test]
fn what_is_read_again_after_all_else_takes_no_place_from_other_extra_content() {
    let defaults = Limits::default().extra_content;
    for module in [ReadAgain::BeforeWhatIsFoundAtOnce, ReadAgain::AfterIt] {
        let (found, report) = scanned_within(
            ExtraContentLimits {
                most_bytes_held: 0,
                ..defaults
            },
            module,
        );
        assert_eq!(
            found.objects,
            [FOUND_AT_ONCE[0], FOUND_AT_ONCE[1], FOUND_WHEN_READ_AGAIN],
            "{REQUIREMENT}: it is read last, and holds no memory while it waits"
        );
        assert_eq!(named(&report), [], "{REQUIREMENT}");

        let (found, report) = scanned_within(
            ExtraContentLimits {
                most_files: 2,
                ..defaults
            },
            module,
        );
        assert_eq!(
            found.objects, FOUND_AT_ONCE,
            "{REQUIREMENT}: it leaves its place to the other objects"
        );
        assert_eq!(found.read_again, 0, "{REQUIREMENT}");
        assert_eq!(named(&report), [], "{REQUIREMENT}");

        let (found, report) = scanned_within(
            ExtraContentLimits {
                longest_added_scan: ScanTime::from_milliseconds(0),
                ..defaults
            },
            module,
        );
        assert_eq!(found.objects, Vec::<Vec<u8>>::new(), "{REQUIREMENT}");
        assert!(
            named(&report).contains(&Limit::AddedScanTime),
            "{REQUIREMENT}: {:?}",
            report.limits
        );
    }
}

#[test]
fn what_is_read_again_after_all_else_ends_alone_when_the_store_fails() {
    let (found, report) = scanned_within(
        Limits::default().extra_content,
        ReadAgain::AfterItWithAStoreThatFails,
    );

    assert_eq!(found.objects, FOUND_AT_ONCE, "{REQUIREMENT}");
    assert!(
        !matches!(report.completion, Completion::Incomplete(_)),
        "{REQUIREMENT}: {report:?}"
    );
    assert_eq!(named(&report), [Limit::ExtraContentFailed], "{REQUIREMENT}");
}
