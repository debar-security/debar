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
    Accounts, AccountsForItself, AfterTheWindow, BoundedMemory, BytesInUse, ContentOwed,
    DecodedRun, DecodingEnd, Fact, FeatureSwitch, FormatModule, Holds, Limit, ModuleContext,
    ModuleError, ModuleOutput, Object, ObjectWindow, ObjectWindows, Part, PartBytes, PartRole,
    PartSource, ReadFrom, Stage, StatesBytesInUse, StoreFault, TrustJudged, TrustJudgement,
    Unsupported, WhereItLies, nothing_left_unopened,
};
use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust as RuleTrust,
    EngineFeature, FoundBy, Image, Indicator, ObjectKind,
};
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    CertificateTrust, ExtraContentLimits, FormatModules, NotScannedRecords, ScanSettings,
    SignaturePrograms, Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    MAGIC, TEST_CONTAINER, add_program_reading_every_byte, signed_test_container_image_builder,
};

const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const NOT_HANDED_ON: &str = "Content(\"content-found-and-not-handed-on\")";
const NOT_READ_WHOLE: &str = "Content(\"part-not-read-whole\")";
const NOT_CHECKED: &str = "Content(\"account-of-what-was-scanned\")";
const PROGRAM_NAME: &str = "Test.Program.NotRun";
const PROGRAM_FILE: &str = "reading-PROG.cbc";
const PROGRAM_TRIGGER: &[u8] = b"PROG";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    StoredMembers { forgotten: Option<usize> },
    CopiedPieces,
    SolidRun { forgotten: Option<usize> },
    SolidRunRefusedPart,
    SolidRunCutShort,
    RunInMorePiecesThanItsAccountHasRoomFor,
    MemberCutShort,
    NoRoomToLearnWhatIsInUse,
    ContainerOfATrustedObject,
    TrustDeclinedAndAForgottenMember,
    StreamDataAmongDictionaries { forgotten: Option<usize> },
    TrustedPartWay,
    KeptWithoutAPlace,
    KeptByAFormatNotYetOnTheAccounts,
    OwedByAFormatNotYetOnTheAccounts,
    OwedAndHeldByAPartThatWaits,
    RunWithoutAPart,
    RunHeldByAPartThatWaits,
    RunPartlyFree,
    OwedAndHandedOn,
    OwedInAPartRefused,
    OwedAndNamedByAFactThatNamesNothing,
    OwedAndNamedByAFact,
    OwedAndLeftOutUnderALimit,
    OwedAndNeverOfThisFormat,
    OwedAndForgotten,
    OwedAndHeldToTheEnd,
    AFactOfAnotherKindAndAForgottenMember,
    DamagedAndAForgottenMember,
    FirstMemberReadShort,
    FirstMemberWithoutAPlace,
    FirstMemberFoundByDebarAloneAndAForgottenOne,
}

const PIECES: u64 = 3;

struct Toy(Shape);

struct Outputs<'o> {
    shape: Shape,
    object: Object<'o>,
    handed: std::vec::IntoIter<ModuleOutput<'o>>,
    begun: bool,
    held_to_the_end: Option<ContentOwed>,
}

fn holds_another(object: &dyn ObjectBytes) -> bool {
    let mut start = [0; 8];
    object.read_at(0, &mut start).unwrap();
    &start[4..] == MAGIC
}

fn piece_of(object: &dyn ObjectBytes, piece: u64) -> ObjectWindow {
    let length = (object.length() - 4) / PIECES;
    ObjectWindow {
        offset: 4 + piece * length,
        length,
    }
}

fn child(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }
}

struct Holding {
    _run: Option<DecodedRun>,
    _owed: Option<ContentOwed>,
}

impl ObjectBytes for Holding {
    fn length(&self) -> u64 {
        40
    }

    fn read_at(&self, _: u64, into: &mut [u8]) -> Result<(), InputError> {
        into.fill(b'a');
        Ok(())
    }
}

fn waiting<'o>(holding: Holding, from: ReadFrom) -> Part<'o> {
    Part {
        bytes: PartBytes::Decoded {
            kept: Rc::new(holding),
            from,
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    }
}

fn decoded<'o>(from: ReadFrom) -> Part<'o> {
    child(PartBytes::Decoded {
        kept: Rc::new(&b"a member decoded from its archive"[..]),
        from,
        ended: DecodingEnd::WhereTheFormatEndsIt,
    })
}

impl FormatModule for Toy {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        match self.0 {
            Shape::KeptByAFormatNotYetOnTheAccounts | Shape::OwedByAFormatNotYetOnTheAccounts => {
                AccountsForItself::NotYet {
                    listed_as: "a module of a test",
                }
            }
            Shape::KeptWithoutAPlace
            | Shape::MemberCutShort
            | Shape::OwedAndHandedOn
            | Shape::OwedInAPartRefused
            | Shape::OwedAndNamedByAFactThatNamesNothing
            | Shape::OwedAndNamedByAFact
            | Shape::OwedAndLeftOutUnderALimit
            | Shape::OwedAndNeverOfThisFormat
            | Shape::OwedAndHeldToTheEnd
            | Shape::OwedAndHeldByAPartThatWaits
            | Shape::OwedAndForgotten => AccountsForItself::ByItsParts,
            _ => AccountsForItself::ByItsPartsAndItsBytesInUse(self),
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        matches!(
            self.0,
            Shape::TrustedPartWay | Shape::ContainerOfATrustedObject
        )
        .then_some(FeatureSwitch {
            feature: EngineFeature::ExecutableCertificates,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Outputs {
            shape: self.0,
            object,
            handed: Vec::new().into_iter(),
            begun: false,
            held_to_the_end: None,
        }))
    }
}

impl StatesBytesInUse for Toy {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        match self.0 {
            Shape::NoRoomToLearnWhatIsInUse => return Ok(BytesInUse::NotLearnedForWantOfRoom),
            Shape::ContainerOfATrustedObject if holds_another(object) => {}
            Shape::StreamDataAmongDictionaries { .. } => {
                each(piece_of(object, 1));
            }
            _ => {
                for piece in 0..PIECES {
                    if each(piece_of(object, piece)) == AfterTheWindow::Stop {
                        break;
                    }
                }
            }
        }
        Ok(BytesInUse::Stated)
    }
}

struct Trusting;

impl<'o> TrustJudgement<'o> for Trusting {
    fn judged(self: Box<Self>, _: &mut ModuleContext) -> Result<TrustJudged<'o>, StoreFault> {
        Ok(TrustJudged::Trusted {
            certificate_table: child(PartBytes::Produced(b"a clean certificate table".to_vec())),
        })
    }
}

impl<'o> Outputs<'o> {
    fn window(&self, piece: u64) -> PartBytes<'o> {
        let ObjectWindow { offset, length } = piece_of(&self.object, piece);
        PartBytes::Window { offset, length }
    }

    fn members(&self, forgotten: Option<usize>) -> Vec<ModuleOutput<'o>> {
        (0..PIECES)
            .zip(0usize..)
            .filter(|(_, number)| Some(*number) != forgotten)
            .map(|(piece, _)| ModuleOutput::Part(child(self.window(piece))))
            .collect()
    }

    fn decoded_run(&self, length: u64, context: &ModuleContext) -> DecodedRun {
        let run = context.decoded_run(length);
        let mut lies = WhereItLies::noted_in(context.accounts());
        for piece in 0..PIECES {
            lies.read_on_from(piece_of(&self.object, piece));
        }
        run.was_decoded_from(lies, DecodingEnd::WhereTheFormatEndsIt);
        run
    }

    fn solid_run(
        &self,
        forgotten: Option<usize>,
        ended: DecodingEnd,
        context: &ModuleContext,
    ) -> Vec<ModuleOutput<'o>> {
        let run = context.decoded_run(PIECES * 100);
        let mut lies = WhereItLies::noted_in(context.accounts());
        for piece in 0..PIECES {
            lies.read_on_from(piece_of(&self.object, piece));
        }
        run.was_decoded_from(lies, ended);
        let members = (0..PIECES).map(|member| ObjectWindow {
            offset: member * 100,
            length: 100,
        });
        members
            .zip(0usize..)
            .filter(|(_, number)| Some(*number) != forgotten)
            .map(|(window, _)| {
                let run = run.clone();
                ModuleOutput::Part(decoded(ReadFrom::ARun { run, window }))
            })
            .collect()
    }

    fn trusted_before_its_first_member(&self) -> Vec<ModuleOutput<'o>> {
        vec![
            ModuleOutput::EveryEmbeddedCertificateRead {
                trust_judgement: Some(Box::new(Trusting)),
            },
            ModuleOutput::Part(child(self.window(0))),
        ]
    }

    fn outputs(&mut self, context: &mut ModuleContext) -> Vec<ModuleOutput<'o>> {
        match self.shape {
            Shape::StoredMembers { forgotten } => self.members(forgotten),
            Shape::CopiedPieces => vec![ModuleOutput::Part(child(PartBytes::KeptCopy {
                kept: Rc::new(&b"the pieces of one member, joined"[..]),
                of: ObjectWindows::held_within(
                    &BoundedMemory::default(),
                    (0..PIECES).map(|piece| piece_of(&self.object, piece)),
                )
                .unwrap(),
            }))],
            Shape::SolidRun { forgotten } => {
                self.solid_run(forgotten, DecodingEnd::WhereTheFormatEndsIt, context)
            }
            Shape::SolidRunRefusedPart => {
                context.reached_silently(Limit::LargestFile);
                self.solid_run(Some(1), DecodingEnd::WhereTheFormatEndsIt, context)
            }
            Shape::SolidRunCutShort => self.solid_run(None, DecodingEnd::BeforeIt, context),
            Shape::StreamDataAmongDictionaries { forgotten } => forgotten
                .is_none()
                .then(|| ModuleOutput::Part(child(self.window(1))))
                .into_iter()
                .collect(),
            Shape::ContainerOfATrustedObject if holds_another(&self.object) => {
                vec![ModuleOutput::Part(child(PartBytes::Window {
                    offset: 4,
                    length: self.object.length() - 4,
                }))]
            }
            Shape::TrustedPartWay | Shape::ContainerOfATrustedObject => {
                self.trusted_before_its_first_member()
            }
            Shape::MemberCutShort => vec![ModuleOutput::Part(child(PartBytes::Decoded {
                kept: Rc::new(&b"the first half of a member"[..]),
                from: ReadFrom::BytesOtherPartsHold,
                ended: DecodingEnd::BeforeIt,
            }))],
            Shape::NoRoomToLearnWhatIsInUse => Vec::new(),
            Shape::TrustDeclinedAndAForgottenMember => {
                context.trust_declined_for(Limit::SignatureTrustMemory);
                self.members(Some(1))
            }
            Shape::KeptWithoutAPlace | Shape::KeptByAFormatNotYetOnTheAccounts => {
                vec![ModuleOutput::Part(child(PartBytes::Kept(Rc::new(
                    &b"a member that says nothing of its end"[..],
                ))))]
            }
            Shape::AFactOfAnotherKindAndAForgottenMember => {
                let mut outputs = self.members(Some(1));
                outputs.push(ModuleOutput::Fact(Fact::Macros(
                    debar_formats::MacroLanguage::VisualBasic,
                )));
                outputs
            }
            Shape::DamagedAndAForgottenMember => {
                let mut outputs = self.members(Some(1));
                outputs.push(ModuleOutput::Fact(Fact::BrokenStructure { at: 0 }));
                outputs
            }
            Shape::FirstMemberReadShort => (0..PIECES)
                .map(|piece| {
                    let mut lies = WhereItLies::noted_in(context.accounts());
                    lies.read_on_from(piece_of(&self.object, piece));
                    if piece == 0 {
                        lies.now_holds(Holds::LessThanItDeclares);
                    }
                    ModuleOutput::Part(decoded(ReadFrom::TheObject(Box::new(lies))))
                })
                .collect(),
            Shape::FirstMemberFoundByDebarAloneAndAForgottenOne => {
                vec![ModuleOutput::Part(Part {
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::DebarAlone,
                    },
                    ..child(self.window(0))
                })]
            }
            Shape::FirstMemberWithoutAPlace => {
                let mut outputs = vec![ModuleOutput::Part(child(PartBytes::Kept(Rc::new(
                    &b"a member that says nothing of its end"[..],
                ))))];
                outputs.extend(self.members(None));
                outputs
            }
            Shape::OwedAndHeldToTheEnd
            | Shape::OwedAndHandedOn
            | Shape::OwedInAPartRefused
            | Shape::OwedAndNamedByAFactThatNamesNothing
            | Shape::OwedAndNamedByAFact
            | Shape::OwedAndLeftOutUnderALimit
            | Shape::OwedAndNeverOfThisFormat
            | Shape::OwedAndHeldByAPartThatWaits
            | Shape::OwedByAFormatNotYetOnTheAccounts
            | Shape::OwedAndForgotten => self.outputs_settling_what_is_owed(context),
            Shape::RunInMorePiecesThanItsAccountHasRoomFor
            | Shape::RunWithoutAPart
            | Shape::RunPartlyFree
            | Shape::RunHeldByAPartThatWaits => self.outputs_of_one_run(context),
        }
    }

    fn outputs_of_one_run(&self, context: &ModuleContext) -> Vec<ModuleOutput<'o>> {
        match self.shape {
            Shape::RunInMorePiecesThanItsAccountHasRoomFor => {
                let run = self.decoded_run(10_000_000, context);
                for piece in 0..100_000 {
                    run.was_scanned(ObjectWindow {
                        offset: piece * 100,
                        length: 50,
                    });
                }
                Vec::new()
            }
            Shape::RunWithoutAPart => {
                drop(self.decoded_run(100, context));
                Vec::new()
            }
            Shape::RunPartlyFree => {
                let run = self.decoded_run(100, context);
                run.is_free(
                    ObjectWindow {
                        offset: 0,
                        length: 40,
                    },
                    "an index the toy read",
                );
                let window = ObjectWindow {
                    offset: 40,
                    length: 60,
                };
                vec![ModuleOutput::Part(decoded(ReadFrom::ARun { run, window }))]
            }
            Shape::RunHeldByAPartThatWaits => {
                let run = self.decoded_run(100, context);
                let window = ObjectWindow {
                    offset: 0,
                    length: 100,
                };
                vec![ModuleOutput::Part(waiting(
                    Holding {
                        _run: Some(run.clone()),
                        _owed: None,
                    },
                    ReadFrom::ARun { run, window },
                ))]
            }
            _ => Vec::new(),
        }
    }

    fn outputs_settling_what_is_owed(
        &mut self,
        context: &mut ModuleContext,
    ) -> Vec<ModuleOutput<'o>> {
        match self.shape {
            Shape::OwedAndHeldByAPartThatWaits => {
                let owed = context.content_owed();
                vec![ModuleOutput::Part(waiting(
                    Holding {
                        _run: None,
                        _owed: Some(owed),
                    },
                    ReadFrom::BytesOtherPartsHold,
                ))]
            }
            Shape::OwedByAFormatNotYetOnTheAccounts => {
                drop(context.content_owed());
                Vec::new()
            }
            Shape::OwedAndHeldToTheEnd => {
                self.held_to_the_end = Some(context.content_owed());
                Vec::new()
            }
            Shape::OwedAndHandedOn => {
                vec![
                    context
                        .content_owed()
                        .handed_on_as(decoded(ReadFrom::BytesOtherPartsHold)),
                ]
            }
            Shape::OwedInAPartRefused => {
                drop(
                    context
                        .content_owed()
                        .handed_on_as(decoded(ReadFrom::BytesOtherPartsHold)),
                );
                Vec::new()
            }
            Shape::OwedAndNamedByAFactThatNamesNothing => vec![
                context
                    .content_owed()
                    .named_by(Fact::Macros(debar_formats::MacroLanguage::VisualBasic)),
            ],
            Shape::OwedAndNamedByAFact => {
                vec![
                    context
                        .content_owed()
                        .named_by(Fact::Unsupported(Unsupported::VbaProjectCodePage)),
                ]
            }
            Shape::OwedAndLeftOutUnderALimit => {
                let owed = context.content_owed();
                context
                    .left_out_under(Limit::DamagedStructure)
                    .settles(owed);
                Vec::new()
            }
            Shape::OwedAndNeverOfThisFormat => {
                context
                    .content_owed()
                    .was_never_of_this_format("a toy that says so");
                Vec::new()
            }
            Shape::OwedAndForgotten => {
                let _forgotten = context.content_owed();
                Vec::new()
            }
            _ => Vec::new(),
        }
    }
}

impl<'o> PartSource<'o> for Outputs<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if !std::mem::replace(&mut self.begun, true) {
            self.handed = self.outputs(context).into_iter();
        }
        Ok(self.handed.next())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Seen {
    verdict: Verdict,
    not_scanned: Vec<String>,
    limits: Vec<Limit>,
}

fn blocking_rule_that_has_certificates_listed_in_every_scan() -> CertificateRule {
    CertificateRule {
        reported_name: "Test.Block".to_owned(),
        indicator: Indicator::Strong,
        trust: RuleTrust::Blocked,
        subject: [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
        serial: [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
        compares_serial: false,
        modulus: vec![0xc7; 128],
        exponent: 65537,
        code_signing: true,
        time_stamping: true,
        certificate_signing: true,
        not_before: 0,
    }
}

fn scanned_holding(shape: Shape, first_words: &[u8]) -> Seen {
    scanned_with(shape, first_words, ExtraContentLimits::default())
}

fn scanned_with(shape: Shape, first_words: &[u8], extra_content: ExtraContentLimits) -> Seen {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_program_reading_every_byte(&mut builder, PROGRAM_NAME, PROGRAM_TRIGGER).unwrap();
    builder.add_certificate_rule(blocking_rule_that_has_certificates_listed_in_every_scan());
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let toy = Toy(shape);
    let modules: &[&dyn FormatModule] = &[&toy];
    let mut file = [MAGIC, first_words].concat();
    file.extend((0u32..200).flat_map(|line| format!("line {line} of a member ").into_bytes()));
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        certificate_trust: CertificateTrust::ByTrustingRules,
        programs: SignaturePrograms::NotRun,
        ..ScanSettings::default()
    };
    settings.limits.extra_content = extra_content;
    let report = scan_with_modules(
        &image,
        &file.as_slice(),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    );
    Seen {
        verdict: report.verdict,
        not_scanned: report
            .not_scanned
            .iter()
            .map(|left| format!("{:?}", left.what))
            .collect(),
        limits: report
            .limits
            .iter()
            .filter(|event| !event.declined_trust_only)
            .map(|event| event.limit)
            .collect(),
    }
}

fn clean() -> Seen {
    Seen {
        verdict: Verdict::NothingFound,
        not_scanned: Vec::new(),
        limits: Vec::new(),
    }
}

fn naming(what: &str) -> Seen {
    Seen {
        verdict: Verdict::NotWhollyScanned,
        not_scanned: vec![what.to_owned()],
        limits: Vec::new(),
    }
}

fn under(limit: Limit) -> Seen {
    Seen {
        verdict: Verdict::NotWhollyScanned,
        not_scanned: Vec::new(),
        limits: vec![limit],
    }
}

#[test]
fn each_shape_of_format_accounts_for_all_of_itself_or_is_named() {
    for (shape, expected) in [
        (Shape::StoredMembers { forgotten: None }, clean()),
        (
            Shape::StoredMembers { forgotten: Some(2) },
            naming(BYTES_IN_USE),
        ),
        (Shape::CopiedPieces, clean()),
        (Shape::SolidRun { forgotten: None }, clean()),
        (
            Shape::SolidRun { forgotten: Some(0) },
            naming(NOT_HANDED_ON),
        ),
        (
            Shape::SolidRun { forgotten: Some(1) },
            naming(NOT_HANDED_ON),
        ),
        (
            Shape::SolidRun { forgotten: Some(2) },
            naming(NOT_HANDED_ON),
        ),
        (Shape::SolidRunRefusedPart, under(Limit::LargestFile)),
        (Shape::SolidRunCutShort, naming(NOT_HANDED_ON)),
        (Shape::FirstMemberReadShort, naming(NOT_READ_WHOLE)),
        (Shape::FirstMemberWithoutAPlace, naming(NOT_HANDED_ON)),
        (
            Shape::DamagedAndAForgottenMember,
            under(Limit::DamagedStructure),
        ),
        (Shape::MemberCutShort, naming(NOT_HANDED_ON)),
        (Shape::RunWithoutAPart, naming(NOT_HANDED_ON)),
        (Shape::RunHeldByAPartThatWaits, naming(NOT_HANDED_ON)),
        (Shape::RunPartlyFree, clean()),
        (
            Shape::RunInMorePiecesThanItsAccountHasRoomFor,
            naming(NOT_CHECKED),
        ),
        (Shape::NoRoomToLearnWhatIsInUse, naming(NOT_CHECKED)),
        (
            Shape::TrustDeclinedAndAForgottenMember,
            naming(BYTES_IN_USE),
        ),
        (
            Shape::StreamDataAmongDictionaries { forgotten: None },
            clean(),
        ),
        (
            Shape::StreamDataAmongDictionaries { forgotten: Some(0) },
            naming(BYTES_IN_USE),
        ),
    ] {
        assert_eq!(scanned_holding(shape, b""), expected, "{shape:?}");
    }
}

#[test]
fn an_object_trusted_part_way_through_its_module_is_not_named_for_what_was_not_read() {
    let alone = scanned_holding(Shape::TrustedPartWay, b"");
    assert_eq!(alone.verdict, Verdict::Trusted);
    assert_eq!(alone.not_scanned, Vec::<String>::new());

    assert_eq!(
        scanned_holding(Shape::ContainerOfATrustedObject, MAGIC),
        clean()
    );
}

#[test]
fn a_part_that_does_not_say_where_it_lies_is_named_once_its_format_states_what_is_in_use() {
    assert_eq!(
        scanned_holding(Shape::KeptWithoutAPlace, b""),
        naming(NOT_HANDED_ON)
    );
    assert_eq!(
        scanned_holding(Shape::KeptByAFormatNotYetOnTheAccounts, b""),
        clean()
    );
}

#[test]
fn content_owed_is_settled_only_by_what_reached_the_scan() {
    for (shape, expected) in [
        (Shape::OwedAndHandedOn, clean()),
        (Shape::OwedInAPartRefused, naming(NOT_HANDED_ON)),
        (
            Shape::OwedAndNamedByAFactThatNamesNothing,
            naming(NOT_HANDED_ON),
        ),
        (
            Shape::OwedAndNamedByAFact,
            naming("Content(\"vba-project-code-page\")"),
        ),
        (
            Shape::OwedAndLeftOutUnderALimit,
            under(Limit::DamagedStructure),
        ),
        (Shape::OwedAndNeverOfThisFormat, clean()),
        (Shape::OwedAndForgotten, naming(NOT_HANDED_ON)),
        (Shape::OwedAndHeldToTheEnd, naming(NOT_HANDED_ON)),
        (Shape::OwedAndHeldByAPartThatWaits, naming(NOT_HANDED_ON)),
        (
            Shape::OwedByAFormatNotYetOnTheAccounts,
            naming(NOT_HANDED_ON),
        ),
    ] {
        assert_eq!(scanned_holding(shape, b""), expected, "{shape:?}");
    }
}

#[test]
fn what_is_named_about_a_signature_and_not_about_content_hides_no_content_left_out() {
    let program = format!("SignatureProgram({PROGRAM_FILE:?})");

    assert_eq!(
        scanned_holding(Shape::StoredMembers { forgotten: Some(1) }, PROGRAM_TRIGGER).not_scanned,
        [program, BYTES_IN_USE.to_owned()]
    );
    assert_eq!(
        scanned_holding(Shape::AFactOfAnotherKindAndAForgottenMember, b""),
        naming(BYTES_IN_USE)
    );
}

#[test]
fn content_a_module_forgot_is_named_beside_a_part_the_queue_of_extra_content_left_out() {
    let without_files = ExtraContentLimits {
        most_files: 0,
        ..ExtraContentLimits::default()
    };
    let seen = scanned_with(
        Shape::FirstMemberFoundByDebarAloneAndAForgottenOne,
        b"",
        without_files,
    );

    assert_eq!(seen.not_scanned, [BYTES_IN_USE]);
    assert_eq!(seen.limits, [Limit::ExtraFiles]);
}
