#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::rc::Rc;

use debar_formats::{
    AccountsForItself, DecodingEnd, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput,
    Object, ObjectWindow, Part, PartBytes, PartRole, PartSource, ReadFrom, Stage, WhereItLies,
};
use debar_image::{FoundBy, Image, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    FormatModules, NotScannedRecords, ScanSettings, Unobserved, Verdict, scan_with_modules,
};
use test_container::{MAGIC, TEST_CONTAINER, test_container_image_builder};

const DAMAGED: &[u8] = b"TOYCdamaged in this reading";
const DAMAGED_DEEPER: &[u8] = b"TOYCholds one: TOYCdamaged in this reading";
const DAMAGED_IN_EXTRA_CONTENT: &[u8] = b"TOYCwaits for: TOYCdamaged in this reading";
const HELD_AT: u64 = 15;
const UNDECODED: &[u8] = b"TOYCundecoded in this reading";
const JOINING: &[u8] = b"TOYCjoining ";
const JOINING_ANOTHER: &[u8] = b"TOYCanother ";
const ANOTHER_WITH_A_PART_TOO_SMALL_TO_SCAN: &[u8] = b"TOYCjoining \x12one of the pieces.\x05small";
const PIECE: &[u8] = b"one of the pieces.";
const PIECES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandedOn {
    WhileTheReferenceIsFollowed,
    AsExtraContent,
    DecodedAsExtraContent,
}

#[derive(Clone, Copy)]
struct Joining {
    says_it_reads_other_parts: bool,
    as_a_kept_copy: bool,
    reading: &'static [u8],
    pieces: HandedOn,
    forgotten: Option<usize>,
    cut_in_two: Option<usize>,
    pieces_come_first: bool,
}

const ALL_HANDED_ON: Joining = Joining {
    says_it_reads_other_parts: true,
    as_a_kept_copy: false,
    reading: DAMAGED,
    pieces: HandedOn::AsExtraContent,
    forgotten: None,
    cut_in_two: None,
    pieces_come_first: false,
};

struct Decoded(Vec<u8>);

impl ObjectBytes for Decoded {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

struct Outputs<'o>(std::vec::IntoIter<ModuleOutput<'o>>);

impl<'o> PartSource<'o> for Outputs<'o> {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.next())
    }
}

fn decoded<'o>(bytes: Vec<u8>, windows: &[ObjectWindow], context: &ModuleContext) -> PartBytes<'o> {
    let mut lies = WhereItLies::noted_in(context.accounts());
    for window in windows {
        lies.read_on_from(*window);
    }
    PartBytes::Decoded {
        kept: Rc::new(Decoded(bytes)),
        from: ReadFrom::TheObject(Box::new(lies)),
        ended: DecodingEnd::WhereTheFormatEndsIt,
    }
}

impl Joining {
    fn windows(object: &Object<'_>) -> Vec<ObjectWindow> {
        let start = u64::try_from(JOINING.len()).unwrap();
        let mut at = start;
        let mut windows = Vec::new();
        while at < object.length() {
            let mut length = [0];
            object.read_at(at, &mut length).unwrap();
            let window = ObjectWindow {
                offset: at + 1,
                length: u64::from(length[0]),
            };
            at = window.end();
            windows.push(window);
        }
        windows
    }

    fn pieces<'o>(
        self,
        object: &Object<'_>,
        windows: &[ObjectWindow],
        context: &ModuleContext,
    ) -> Vec<Part<'o>> {
        let mut parts = Vec::new();
        for (number, window) in windows.iter().enumerate() {
            if self.forgotten == Some(number) {
                continue;
            }
            let halves = if self.cut_in_two == Some(number) {
                let half = window.length / 2;
                vec![
                    ObjectWindow {
                        offset: window.offset,
                        length: half,
                    },
                    ObjectWindow {
                        offset: window.offset + half,
                        length: window.length - half,
                    },
                ]
            } else {
                vec![*window]
            };
            for window in halves {
                let bytes = if self.pieces == HandedOn::DecodedAsExtraContent {
                    let mut read = vec![0; usize::try_from(window.length).unwrap()];
                    object.read_at(window.offset, &mut read).unwrap();
                    decoded(read, &[window], context)
                } else {
                    PartBytes::Window {
                        offset: window.offset,
                        length: window.length,
                    }
                };
                parts.push(Part {
                    bytes,
                    role: PartRole::Child {
                        kind: None,
                        found_by: match self.pieces {
                            HandedOn::WhileTheReferenceIsFollowed => FoundBy::TheReference,
                            HandedOn::AsExtraContent | HandedOn::DecodedAsExtraContent => {
                                FoundBy::DebarAlone
                            }
                        },
                    },
                });
            }
        }
        parts
    }

    fn outputs<'o>(self, object: &Object<'_>, context: &ModuleContext) -> Vec<ModuleOutput<'o>> {
        let windows = Self::windows(object);
        let joined = Part {
            bytes: if self.as_a_kept_copy {
                PartBytes::KeptCopy {
                    kept: Rc::new(self.reading),
                    of: windows.clone(),
                }
            } else {
                decoded(self.reading.to_vec(), &windows, context)
            },
            role: if self.says_it_reads_other_parts {
                PartRole::ReadingOfOtherParts { kind: None }
            } else {
                PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                }
            },
        };
        let mut parts = self.pieces(object, &windows, context);
        let at = if self.pieces_come_first {
            parts.len()
        } else {
            0
        };
        parts.insert(at, joined);
        parts.into_iter().map(ModuleOutput::Part).collect()
    }
}

impl FormatModule for Joining {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut whole = vec![0; usize::try_from(object.length()).unwrap()];
        object.read_at(0, &mut whole)?;
        let held = |found_by| {
            vec![ModuleOutput::Part(Part {
                bytes: PartBytes::Window {
                    offset: HELD_AT,
                    length: object.length() - HELD_AT,
                },
                role: PartRole::Child {
                    kind: None,
                    found_by,
                },
            })]
        };
        let outputs = if whole.starts_with(JOINING) {
            self.outputs(&object, context)
        } else if whole.starts_with(JOINING_ANOTHER) {
            Self {
                reading: ANOTHER_WITH_A_PART_TOO_SMALL_TO_SCAN,
                ..*self
            }
            .outputs(&object, context)
        } else if whole == DAMAGED_DEEPER {
            held(FoundBy::TheReference)
        } else if whole == DAMAGED_IN_EXTRA_CONTENT {
            held(FoundBy::DebarAlone)
        } else {
            context.reached_silently(if whole == UNDECODED {
                Limit::UndecodedCompression
            } else {
                Limit::DamagedStructure
            });
            Vec::new()
        };
        Ok(Box::new(Outputs(outputs.into_iter())))
    }
}

fn file_of(pieces: &[&[u8]]) -> Vec<u8> {
    file_starting(JOINING, pieces)
}

fn file_starting(start: &[u8], pieces: &[&[u8]]) -> Vec<u8> {
    let mut file = start.to_vec();
    for piece in pieces {
        file.push(u8::try_from(piece.len()).unwrap());
        file.extend_from_slice(piece);
    }
    file
}

fn scanned(joining: Joining, file: &[u8], settings: &ScanSettings<'_>) -> (Verdict, Vec<Limit>) {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let modules: &[&dyn FormatModule] = &[&joining];
    let report = scan_with_modules(
        &image,
        &file,
        settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    let limits = report.limits.iter().map(|event| event.limit).collect();
    (report.verdict, limits)
}

fn reporting_what_it_leaves_out() -> ScanSettings<'static> {
    ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    }
}

fn limits_named(joining: Joining) -> Vec<Limit> {
    let file = file_of(&[PIECE; PIECES]);
    let (verdict, limits) = scanned(joining, &file, &reporting_what_it_leaves_out());
    assert_eq!(
        verdict,
        if limits.is_empty() {
            Verdict::NothingFound
        } else {
            Verdict::NotWhollyScanned
        }
    );
    limits
}

#[test]
fn damage_seen_only_in_a_reading_whose_parts_were_each_scanned_is_not_named() {
    assert!(DAMAGED.starts_with(MAGIC));
    for pieces in [
        HandedOn::WhileTheReferenceIsFollowed,
        HandedOn::AsExtraContent,
        HandedOn::DecodedAsExtraContent,
    ] {
        for reading in [DAMAGED, DAMAGED_DEEPER, DAMAGED_IN_EXTRA_CONTENT] {
            for as_a_kept_copy in [false, true] {
                let joining = Joining {
                    as_a_kept_copy,
                    reading,
                    pieces,
                    ..ALL_HANDED_ON
                };
                assert_eq!(limits_named(joining), [], "{pieces:?}");
                assert_eq!(
                    limits_named(Joining {
                        says_it_reads_other_parts: false,
                        ..joining
                    }),
                    [Limit::DamagedStructure],
                    "{pieces:?}"
                );
            }
        }
    }
}

#[test]
fn damage_in_a_reading_is_named_where_one_of_its_parts_was_not_handed_on() {
    for reading in [DAMAGED, DAMAGED_DEEPER, DAMAGED_IN_EXTRA_CONTENT] {
        for piece in 0..PIECES {
            for joining in [
                Joining {
                    forgotten: Some(piece),
                    ..ALL_HANDED_ON
                },
                Joining {
                    cut_in_two: Some(piece),
                    ..ALL_HANDED_ON
                },
            ] {
                let joining = Joining { reading, ..joining };
                assert_eq!(limits_named(joining), [Limit::DamagedStructure], "{piece}");
            }
        }
    }
    assert_eq!(
        limits_named(Joining {
            pieces: HandedOn::WhileTheReferenceIsFollowed,
            pieces_come_first: true,
            ..ALL_HANDED_ON
        }),
        [Limit::DamagedStructure],
        "the parts were scanned before the reading was handed on"
    );
}

#[test]
fn damage_in_a_reading_is_named_where_one_of_its_parts_was_refused_or_too_small_to_scan() {
    let file = file_of(&[PIECE; PIECES]);

    let mut few_waiting = reporting_what_it_leaves_out();
    few_waiting.limits.extra_content.most_files = 2;
    let (_, limits) = scanned(ALL_HANDED_ON, &file, &few_waiting);
    assert_eq!(limits, [Limit::ExtraFiles, Limit::DamagedStructure]);

    let mut few_files = reporting_what_it_leaves_out();
    few_files.limits.most_files = Some(4);
    let while_followed = Joining {
        pieces: HandedOn::WhileTheReferenceIsFollowed,
        ..ALL_HANDED_ON
    };
    let (_, limits) = scanned(while_followed, &file, &few_files);
    assert!(limits.contains(&Limit::MostFiles), "{limits:?}");
    assert!(limits.contains(&Limit::DamagedStructure), "{limits:?}");

    let one_is_small = file_of(&[PIECE, PIECE, b"small"]);
    let (_, limits) = scanned(
        ALL_HANDED_ON,
        &one_is_small,
        &reporting_what_it_leaves_out(),
    );
    assert_eq!(limits, [Limit::DamagedStructure]);
}

#[test]
fn only_damage_is_held_back_and_only_that_of_the_reading() {
    assert_eq!(
        limits_named(Joining {
            reading: UNDECODED,
            ..ALL_HANDED_ON
        }),
        [Limit::UndecodedCompression]
    );

    let one_is_damaged = file_of(&[PIECE, DAMAGED, PIECE]);
    let (_, limits) = scanned(
        ALL_HANDED_ON,
        &one_is_damaged,
        &reporting_what_it_leaves_out(),
    );
    assert_eq!(limits, [Limit::DamagedStructure]);
}

#[test]
fn damage_in_a_reading_is_named_where_no_account_of_its_parts_is_kept() {
    let file = file_of(&[PIECE; PIECES]);
    let (_, limits) = scanned(
        ALL_HANDED_ON,
        &file,
        &ScanSettings {
            not_scanned: NotScannedRecords::Dropped,
            ..ScanSettings::default()
        },
    );
    assert_eq!(limits, [Limit::DamagedStructure]);
}

#[test]
fn a_reading_of_more_parts_than_the_accounts_have_room_for_has_its_damage_named() {
    let pieces = vec![b"a part".as_slice(); 20_000];
    let mut settings = reporting_what_it_leaves_out();
    settings.limits.most_files = None;
    let (_, limits) = scanned(ALL_HANDED_ON, &file_of(&pieces), &settings);
    assert!(limits.contains(&Limit::DamagedStructure), "{limits:?}");
}

#[test]
fn damage_in_a_reading_inside_another_is_held_to_the_parts_of_either() {
    assert_eq!(JOINING.len(), JOINING_ANOTHER.len());
    for (pieces, named) in [
        ([PIECE, PIECE, PIECE], vec![]),
        ([PIECE, PIECE, b"small"], vec![Limit::DamagedStructure]),
    ] {
        let (_, limits) = scanned(
            ALL_HANDED_ON,
            &file_starting(JOINING_ANOTHER, &pieces),
            &reporting_what_it_leaves_out(),
        );
        assert_eq!(limits, named);
    }
    let (_, limits) = scanned(
        ALL_HANDED_ON,
        ANOTHER_WITH_A_PART_TOO_SMALL_TO_SCAN,
        &reporting_what_it_leaves_out(),
    );
    assert_eq!(limits, [Limit::DamagedStructure]);
}
