use debar_formats::{
    AfterTheEntry, ByteStore, ChargedRoom, ContainerEntry, ContextOfTheObject, DecoderHistoryHeld,
    Fact, FormatModule, HeaderCheck, Limit, ModuleContext, ModuleError, ModuleOutput, Object, Part,
    PartBytes, PartOutcome, PartRole, PartSource, PictureFingerprint, ProducedBytesHeld,
    ProgramBounds, ProgramLimit, Reached, RunEnd, ScanTimeCharge, SignatureTrust,
    SignatureTrustMemory, Stage, StoreError, TrustJudged, TrustJudgement, WhyNoFingerprint,
    executable_icons, fingerprint_picture, holds_an_mbr_partition_table, recognised_picture,
    run_program_charged, starts_with_an_arj_main_header,
};
use debar_image::{
    EngineAlert, EngineFeature, IconGroups, Image, ImageError, IndexedProgram, Indicator, KindView,
    LogicalOutcome, ObjectKind, OffsetAction, OwnBytes, ProgramCode, ProgramIndex, ProgramRules,
    SecondsSinceTheEpoch, SectionKind, SignatureProgramId, TypingRules,
};
use debar_matching::{
    BacktrackingBound, BlockedCertificates, BlockingRules, ExecutableSection, GroupSelection,
    IconLikeness, LogicalEvent, MatchedGroups, MeasuredIcon, ObjectContext, PatternDetection,
    PatternRequest, PatternSettings, ProgramTrigger, ScanStop, SignatureOutcome, Trust,
    TrustingRules, TypeFindsHeld, TypeFound, WorkMeter, container_entry_detections,
    executable_section_detections, executable_section_digest_need,
    selection_tests_picture_fingerprints, whole_object_detections, whole_object_digest_need,
    whole_object_trust, whole_object_trust_digest_need,
};

use std::sync::Arc;

use debar_platform::clock;
use debar_platform::input::InputError;
use std::rc::Rc;

use crate::byte_store::KeptBytes;
use crate::evidence::{Alert, Alerting};
use crate::format_modules::FormatModules;
use crate::layers::{Arrival, Layer, Layers, OwnBytesPass};
use crate::ledger::{Ledger, RoomOfAModuleRun};
use crate::not_scanned::{
    ContentNotScanned, FoundInside, LONGEST_START_TESTED, LeftUnscanned, NotScannedCause,
    OBJECT_FOUND_PAST_THE_RECORDED_COUNT, Structure, SwitchedOff, WhatWasNotScanned,
    kind_left_unopened, left_unscanned_by,
};
use crate::object_bytes::ObjectBytes;
use crate::own_bytes::match_own_bytes;
use crate::program_runs::{ReadThroughAWindow, RunAllowance, TriggerFactsHeld, run_allowance};
use crate::report::{
    Completion, FailureOfTheTableExamination, LayerId, LimitEvent, MadeOrder, ObjectFact, Reported,
    ScanFailure, ScanReport, Verdict,
};
use crate::scan_end::completion_of;
use crate::scan_time::PROGRAM_WORK_IN_A_UNIT_OF_SCAN_TIME;
use crate::section_digests::{SectionWindow, WindowsToHash};
use crate::settings::{
    CertificateTrust, Facts, Matching, NotScannedRecords, ObjectSteps, PictureHashes, ScanSettings,
    SignaturePrograms, UnsignedPrograms, ValidityMoment,
};
use crate::sightings::{AlertClass, EntrySeen, ReadsWatched, Sight, Sighting};
use crate::typing::{
    TypedFromFirstBytes, TypingError, kind_after_full_scan, kind_from_first_bytes_and_structure,
};

pub use debar_formats::LARGEST_OBJECT_LEFT_UNSCANNED;

pub struct FinishedObject<'o> {
    pub layer: LayerId,
    pub parent: Option<LayerId>,
    pub depth: u32,
    pub kind: Option<ObjectKind>,
    pub cacheable: bool,
    pub bytes: &'o dyn ObjectBytes,
}

pub trait ObjectObserver {
    fn object_finished(&mut self, object: &FinishedObject<'_>);

    fn view_pushed(&mut self, view: LayerId, of: LayerId) {
        let _ = (view, of);
    }

    fn records_sightings(&self) -> bool {
        false
    }

    fn sighted(&mut self, sighting: Sighting) {
        let _ = sighting;
    }
}

pub struct Unobserved;

impl ObjectObserver for Unobserved {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}
}

pub fn scan(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_with_modules(image, object, settings, FormatModules::built_in(), observer)
}

pub fn scan_with_modules(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    modules: FormatModules<'_>,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_stopped_by(image, object, settings, modules, None, observer)
}

pub fn scan_unless_stopped(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    stop: &ScanStop,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_stopped_by(
        image,
        object,
        settings,
        FormatModules::built_in(),
        Some(stop),
        observer,
    )
}

pub fn scan_with_modules_unless_stopped(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    modules: FormatModules<'_>,
    stop: &ScanStop,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_stopped_by(image, object, settings, modules, Some(stop), observer)
}

fn scan_stopped_by(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    modules: FormatModules<'_>,
    stop: Option<&ScanStop>,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    let ledger = Ledger::new(&settings.limits, stop);
    let layers = Layers::with_top_level(object, ledger.shared_work());
    let held_by_modules = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        Arc::clone(settings.spill.0),
        settings.kept_bytes_settings(),
        &held_by_modules,
        ledger.shared_work(),
    );
    let mut scan = Scan {
        image,
        settings,
        modules,
        ledger,
        layers,
        reported: Vec::new(),
        detections_made: 0,
        limits: Vec::new(),
        limit_alerted: false,
        facts: Vec::new(),
        not_scanned: Vec::new(),
        held_by_modules,
        decoder_history_held: DecoderHistoryHeld::default(),
        kept: &kept,
        uncounted_outputs: 0,
        uncounted_outputs_allowed: settings.limits.most_uncounted_module_outputs,
        observer,
        blocking_rules: None,
        signature_trust: TrustingRulesLoaded::NotYet,
        signature_trust_declined_in_this_run: false,
        examining_a_certificate_table: false,
    };
    let ended = scan.scan_top_level();
    let completion = completion_of(
        ended.map(|_| ()),
        scan.ledger.stopped_for(),
        scan.limits
            .iter()
            .any(|event| !event.declined_trust_only && leaves_the_scan_short(event.limit)),
    );
    scan.report(completion)
}

#[derive(Debug, Clone)]
enum TrustingRulesLoaded {
    NotYet,
    Loaded(Option<Rc<SignatureTrust>>),
}

impl TrustingRulesLoaded {
    fn loaded(&self) -> Option<&Rc<SignatureTrust>> {
        match self {
            Self::NotYet | Self::Loaded(None) => None,
            Self::Loaded(Some(trust)) => Some(trust),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustsWork {
    Continues,
    Ended,
}

enum Stepped<T> {
    On(T),
    Ended(Flow),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModuleRunFor {
    Scanning,
    SignatureTrustAlone,
}

struct ModuleRun {
    last_part: Option<PartOutcome>,
    blocked: BlockedCertificates,
    trust: Option<Rc<SignatureTrust>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustWork {
    UnstoppedForADetection,
    Charged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Continue,
    Abort,
}

enum PassEnd {
    Finished {
        types_found: Vec<TypeFound>,
        matched_groups: MatchedGroups,
    },
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Child {
    Scanned,
    Trusted,
    Refused(Limit),
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableExamination {
    WholeAndClean,
    NotWholeOrNotClean,
    Aborted,
}

impl Child {
    const fn of_part(self) -> Option<PartOutcome> {
        match self {
            Self::Scanned => Some(PartOutcome::Scanned),
            Self::Trusted => Some(PartOutcome::Trusted),
            Self::Refused(limit) => Some(PartOutcome::Refused(limit)),
            Self::Aborted => None,
        }
    }
}

struct Scan<'i, 'm, 's, 'r, 'o, 'b> {
    image: &'i Image<'m>,
    settings: &'s ScanSettings<'s>,
    modules: FormatModules<'r>,
    ledger: Ledger,
    layers: Layers<'o>,
    reported: Vec<Reported>,
    detections_made: usize,
    limits: Vec<LimitEvent>,
    limit_alerted: bool,
    facts: Vec<ObjectFact>,
    not_scanned: Vec<ContentNotScanned>,
    held_by_modules: ProducedBytesHeld,
    decoder_history_held: DecoderHistoryHeld,
    kept: &'b KeptBytes,
    uncounted_outputs: u64,
    uncounted_outputs_allowed: u64,
    observer: &'b mut dyn ObjectObserver,
    blocking_rules: Option<BlockingRules>,
    signature_trust: TrustingRulesLoaded,
    signature_trust_declined_in_this_run: bool,
    examining_a_certificate_table: bool,
}

impl<'i, 'm, 's, 'r, 'o, 'b> Scan<'i, 'm, 's, 'r, 'o, 'b> {
    fn scan_top_level(&mut self) -> Result<Flow, ScanFailure> {
        let flow = self.top_level_steps();
        let flow = self.stopped_if_the_work_was_spent(flow);
        let flow = flow.and_then(|flow| self.trust_resolved_before_the_verdict().map(|()| flow));
        let flow = match self.kept.take_fault() {
            Some(not_kept) => Err(ScanFailure::Store(not_kept)),
            None => flow,
        };
        self.finish_layer_after(&flow);
        flow
    }

    fn top_level_steps(&mut self) -> Result<Flow, ScanFailure> {
        let length = self.current().bytes.length();
        if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Flow::Continue);
        }
        if self
            .settings
            .limits
            .largest_file
            .is_some_and(|largest| length > largest)
        {
            return self.limit_reached(Limit::LargestFile);
        }
        self.object_steps(None)
    }

    fn scan_child(
        &mut self,
        arrival: Arrival,
        given_kind: Option<ObjectKind>,
        bytes: Object<'o>,
    ) -> Result<Child, ScanFailure> {
        if self.nested_in_a_certificate_table() {
            return Ok(Child::Aborted);
        }
        if bytes.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Child::Scanned);
        }
        if let Some(refused) = self.refused_at_the_push(bytes.length())? {
            return Ok(refused);
        }
        self.scanned_once_admitted(arrival, given_kind, bytes)
    }

    fn nested_in_a_certificate_table(&mut self) -> bool {
        if !self.ledger.charges_signature_trust() {
            return false;
        }
        self.end_signature_trusts_work();
        true
    }

    fn rescanned(&mut self, kind: ObjectKind, bytes: Object<'o>) -> Result<Child, ScanFailure> {
        if self.nested_in_a_certificate_table() {
            return Ok(Child::Aborted);
        }
        if bytes.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Child::Scanned);
        }
        let admitted = if self.ledger.scan_time_spent() {
            Err(Limit::ScanTime)
        } else {
            self.admission(bytes.length())
        };
        if let Err(limit) = admitted {
            self.record_the_limit(limit);
            return Ok(match self.alert_the_limit(limit)? {
                Flow::Continue => Child::Refused(limit),
                Flow::Abort => Child::Aborted,
            });
        }
        self.scanned_once_admitted(Arrival::Retyped, Some(kind), bytes)
    }

    fn scanned_once_admitted(
        &mut self,
        arrival: Arrival,
        given_kind: Option<ObjectKind>,
        bytes: Object<'o>,
    ) -> Result<Child, ScanFailure> {
        self.layers.push(arrival, bytes);
        let flow = self.object_steps(given_kind);
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.finish_layer_after(&flow);
        self.popped_after(flow)
    }

    fn scan_view(
        &mut self,
        matched_as: ObjectKind,
        bytes: Object<'o>,
    ) -> Result<Child, ScanFailure> {
        if bytes.length() == 0 {
            return Ok(Child::Scanned);
        }
        if let Some(refused) = self.refused_at_the_push(bytes.length())? {
            return Ok(refused);
        }
        let of = self.current().id;
        self.layers.push(Arrival::View, bytes);
        self.current_mut().kind = Some(matched_as);
        self.observer.view_pushed(self.current().id, of);
        let flow = match self.pass(
            GroupSelection::ForKind(matched_as),
            &MatchedGroups::default(),
        ) {
            Ok(PassEnd::Finished { .. }) => Ok(Flow::Continue),
            Ok(PassEnd::Aborted) => Ok(Flow::Abort),
            Err(failure) => Err(failure),
        };
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.popped_after(flow)
    }

    fn admission(&mut self, length: u64) -> Result<(), Limit> {
        self.ledger
            .admit(length)
            .and_then(|()| self.ledger.admits_a_level_below(self.current().depth))
    }

    fn refused_at_the_push(&mut self, length: u64) -> Result<Option<Child>, ScanFailure> {
        let Err(limit) = self.admission(length) else {
            return Ok(None);
        };
        Ok(Some(match self.limit_reached(limit)? {
            Flow::Continue => Child::Refused(limit),
            Flow::Abort => Child::Aborted,
        }))
    }

    fn popped_after(&mut self, flow: Result<Flow, ScanFailure>) -> Result<Child, ScanFailure> {
        let trusted = self.layers.pop().is_some_and(|popped| popped.trusted);
        Ok(match flow? {
            Flow::Abort => Child::Aborted,
            Flow::Continue if trusted => Child::Trusted,
            Flow::Continue => Child::Scanned,
        })
    }

    fn object_steps(&mut self, given_kind: Option<ObjectKind>) -> Result<Flow, ScanFailure> {
        let length = self.current().bytes.length();
        if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Flow::Continue);
        }
        if let Err(limit) = self.ledger.count(length) {
            return self.limit_reached(limit);
        }
        let kind = if let Some(kind) = given_kind {
            kind
        } else {
            let kind = self.kind_of_the_object()?;
            if self.ledger.scan_time_spent() {
                return self.limit_reached(Limit::ScanTime);
            }
            kind
        };
        self.current_mut().kind = Some(kind);
        if self.settings.object_steps == ObjectSteps::RawOnly {
            let flow = self.raw_only_pass()?;
            if flow == Flow::Continue {
                self.record_triggerless_hooks_left_unrun(kind);
            }
            return Ok(flow);
        }
        self.note_a_kind_left_unopened(kind)?;
        if self.run_modules(kind, Stage::BeforeOwnBytes)? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        if self.current().trusted_by_its_signature {
            return Ok(Flow::Continue);
        }
        let PassEnd::Finished { matched_groups, .. } = self.own_bytes(kind)? else {
            return Ok(Flow::Abort);
        };
        if self.current().trusted_by_its_signature {
            return Ok(Flow::Continue);
        }
        self.record_triggerless_hooks_left_unrun(kind);
        if self.extra_pass(kind, &matched_groups)? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        self.run_modules(kind, Stage::AfterOwnBytes)
    }

    fn raw_only_pass(&mut self) -> Result<Flow, ScanFailure> {
        Ok(
            match self.pass(
                GroupSelection::ForKind(ObjectKind::Untyped),
                &MatchedGroups::default(),
            )? {
                PassEnd::Finished { .. } => Flow::Continue,
                PassEnd::Aborted => Flow::Abort,
            },
        )
    }

    fn run_modules(&mut self, kind: ObjectKind, stage: Stage) -> Result<Flow, ScanFailure> {
        for module in self.modules.for_kind(kind, stage) {
            let run_for = if self.module_runs(module)? {
                ModuleRunFor::Scanning
            } else {
                self.note_what_a_switched_off_module_leaves_unopened(module)?;
                ModuleRunFor::SignatureTrustAlone
            };
            if self.run_module(module, run_for)? == Flow::Abort {
                return Ok(Flow::Abort);
            }
            if self.current().trusted_by_its_signature {
                break;
            }
        }
        Ok(Flow::Continue)
    }

    fn run_module(
        &mut self,
        module: &'r dyn FormatModule,
        run_for: ModuleRunFor,
    ) -> Result<Flow, ScanFailure> {
        if self.ledger.charges_signature_trust() {
            return self.module_run(module, run_for);
        }
        let declined_around_this_run =
            std::mem::replace(&mut self.signature_trust_declined_in_this_run, false);
        let flow = self.module_run(module, run_for);
        self.signature_trust_declined_in_this_run = declined_around_this_run;
        flow
    }

    fn module_run(
        &mut self,
        module: &'r dyn FormatModule,
        run_for: ModuleRunFor,
    ) -> Result<Flow, ScanFailure> {
        match run_for {
            ModuleRunFor::Scanning => self.module_scanned(module),
            ModuleRunFor::SignatureTrustAlone => self.listed_and_judged_for_trust_alone(module),
        }
    }

    fn module_scanned(&mut self, module: &'r dyn FormatModule) -> Result<Flow, ScanFailure> {
        let room = self.ledger.room_of_a_module_run();
        let trust = self.trust_the_module_judges(module)?;
        let object = self.current().bytes.clone();
        self.uncounted_outputs_allowed = self
            .uncounted_outputs_allowed
            .saturating_add(object.length());
        let trust_work = trust.as_ref().map(|trust| trust.work.clone());
        let context = self.module_context(None, trust.as_ref(), &room)?;
        let opened = self.module_opened(module, object, context);
        self.stop_seen_by_trust_carried_to_the_scan(trust_work.as_ref());
        let mut parts = match opened? {
            Stepped::On(parts) => parts,
            Stepped::Ended(flow) => return Ok(flow),
        };
        let mut run = ModuleRun {
            last_part: None,
            blocked: BlockedCertificates::default(),
            trust,
        };
        loop {
            let handled = self.module_output_handled(&mut *parts, &mut run, &room);
            self.stop_seen_by_trust_carried_to_the_scan(trust_work.as_ref());
            if let Stepped::Ended(flow) = handled? {
                return Ok(flow);
            }
        }
    }

    fn stop_seen_by_trust_carried_to_the_scan(&mut self, trust_work: Option<&WorkMeter>) {
        if let Some(trust_work) = trust_work {
            self.ledger.work().stopped_as(trust_work);
        }
    }

    fn module_opened(
        &mut self,
        module: &'r dyn FormatModule,
        object: Object<'o>,
        mut context: ModuleContext,
    ) -> Result<Stepped<Box<dyn PartSource<'o> + 'o>>, ScanFailure> {
        let opened =
            match self.returned_before_its_refusals(module.open(object, &mut context), context)? {
                Stepped::On(opened) => opened,
                Stepped::Ended(flow) => return Ok(Stepped::Ended(flow)),
            };
        match opened {
            Ok(parts) => Ok(Stepped::On(parts)),
            Err(error) => Ok(Stepped::Ended(self.module_stopped(error)?)),
        }
    }

    fn module_output_handled(
        &mut self,
        parts: &mut dyn PartSource<'o>,
        run: &mut ModuleRun,
        room: &RoomOfAModuleRun,
    ) -> Result<Stepped<()>, ScanFailure> {
        let output =
            match self.next_module_output(parts, run.last_part, run.trust.as_ref(), room)? {
                Stepped::On(output) => output,
                Stepped::Ended(flow) => return Ok(Stepped::Ended(flow)),
            };
        if let Ok(Some(output)) = &output {
            self.count_uncounted(output)?;
        }
        let flow = match output {
            Ok(None) => return Ok(Stepped::Ended(Flow::Continue)),
            Err(error) => return Ok(Stepped::Ended(self.module_stopped(error)?)),
            Ok(Some(ModuleOutput::Part(part))) => {
                let child = if matches!(part.role, PartRole::Child { .. })
                    && self.nested_in_a_certificate_table()
                {
                    Child::Aborted
                } else {
                    self.scan_part(part)?
                };
                run.last_part = child.of_part();
                if child == Child::Aborted {
                    Flow::Abort
                } else {
                    Flow::Continue
                }
            }
            Ok(Some(ModuleOutput::Entry(entry))) => {
                self.container_entry(self.current_kind(), &entry)?
            }
            Ok(Some(ModuleOutput::Fact(fact))) => self.module_fact(fact)?,
            Ok(Some(ModuleOutput::ExecutableSections(sections))) => {
                self.executable_sections(&sections)?
            }
            Ok(Some(ModuleOutput::EmbeddedCertificate(certificate))) => {
                run.blocked.saw(self.blocking_rules()?, &certificate);
                Flow::Continue
            }
            Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement })) => {
                self.every_embedded_certificate_read(run, trust_judgement)?
            }
        };
        Ok(match flow {
            Flow::Abort => Stepped::Ended(Flow::Abort),
            Flow::Continue if self.current().trusted_by_its_signature => {
                Stepped::Ended(Flow::Continue)
            }
            Flow::Continue => Stepped::On(()),
        })
    }

    fn every_embedded_certificate_read(
        &mut self,
        run: &mut ModuleRun,
        trust_judgement: Option<Box<dyn TrustJudgement<'o> + 'o>>,
    ) -> Result<Flow, ScanFailure> {
        let none_blocked = run.blocked.is_empty();
        let trust = run.trust.take();
        if self.certificates_blocked(std::mem::take(&mut run.blocked))? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        match (trust, trust_judgement) {
            (Some(trust), Some(judgement))
                if none_blocked && self.signature_trust_still_offered() =>
            {
                self.signature_trust_judged_on_its_ledger(&trust, judgement)
            }
            (Some(_) | None, Some(_) | None) => Ok(Flow::Continue),
        }
    }

    fn signature_trust_judged_on_its_ledger(
        &mut self,
        trust: &Rc<SignatureTrust>,
        judgement: Box<dyn TrustJudgement<'o> + 'o>,
    ) -> Result<Flow, ScanFailure> {
        self.trusts_own_step(trust, |scan| {
            let room = scan.ledger.room_of_a_module_run();
            scan.signature_trust_judged(trust, judgement, &room)
        })
    }

    fn listed_and_judged_for_trust_alone(
        &mut self,
        module: &'r dyn FormatModule,
    ) -> Result<Flow, ScanFailure> {
        let Some(trust) = self.trust_judged_alone_by(module)? else {
            return Ok(Flow::Continue);
        };
        let object = self.current().bytes.read_again_on(trust.work.clone());
        let listings_allowed = self
            .uncounted_outputs_allowed
            .saturating_sub(self.uncounted_outputs)
            .saturating_add(object.length());
        self.trusts_own_step(&trust, |scan| {
            let room = scan.ledger.room_of_a_module_run();
            let mut context = scan.module_context(None, Some(&trust), &room)?;
            let opened = module.open(object, &mut context);
            let Some(mut parts) = scan.trusts_own_pull(opened, context)? else {
                return Ok(Flow::Continue);
            };
            for slots_left in (0..=listings_allowed).rev() {
                let mut context = scan.module_context(None, Some(&trust), &room)?;
                let pulled = parts.next(&mut context);
                let Some(Some(output)) = scan.trusts_own_pull(pulled, context)? else {
                    break;
                };
                if slots_left == 0 {
                    break;
                }
                match output {
                    ModuleOutput::EmbeddedCertificate(_) => {}
                    ModuleOutput::EveryEmbeddedCertificateRead {
                        trust_judgement: Some(judgement),
                    } => return scan.signature_trust_judged(&trust, judgement, &room),
                    ModuleOutput::EveryEmbeddedCertificateRead {
                        trust_judgement: None,
                    }
                    | ModuleOutput::Part(_)
                    | ModuleOutput::Entry(_)
                    | ModuleOutput::Fact(_)
                    | ModuleOutput::ExecutableSections(_) => break,
                }
            }
            scan.end_signature_trusts_work();
            Ok(Flow::Continue)
        })
    }

    fn trusts_own_pull<T>(
        &mut self,
        pulled: Result<T, ModuleError>,
        context: ModuleContext,
    ) -> Result<Option<T>, ScanFailure> {
        let pulled = match self.returned_before_its_refusals(pulled, context)? {
            Stepped::On(pulled) => pulled,
            Stepped::Ended(_) => return Ok(None),
        };
        match pulled {
            Ok(pulled) => Ok(Some(pulled)),
            Err(ModuleError::Store(StoreError::Fault(fault))) => Err(ScanFailure::Store(fault)),
            Err(
                ModuleError::Input(_)
                | ModuleError::Damaged { .. }
                | ModuleError::Store(StoreError::Refused(_)),
            ) => Ok(None),
        }
    }

    fn signature_trust_judged(
        &mut self,
        trust: &Rc<SignatureTrust>,
        judgement: Box<dyn TrustJudgement<'o> + 'o>,
        room: &RoomOfAModuleRun,
    ) -> Result<Flow, ScanFailure> {
        if self.ledger.signature_trusts_work_ended() || !self.signature_trust_still_offered() {
            return Ok(Flow::Continue);
        }
        let mut context = self.module_context(None, Some(trust), room)?;
        let judged = judgement.judged(&mut context).map_err(ScanFailure::Store)?;
        if self.limits_the_module_reached(context)? == Flow::Abort {
            return Ok(Flow::Continue);
        }
        match judged {
            TrustJudged::Trusted { certificate_table } => {
                self.trusted_if_its_certificate_table_is_clean(certificate_table)
            }
            TrustJudged::NotTrusted => Ok(Flow::Continue),
        }
    }

    fn trusts_own_step(
        &mut self,
        trust: &Rc<SignatureTrust>,
        step: impl FnOnce(&mut Self) -> Result<Flow, ScanFailure>,
    ) -> Result<Flow, ScanFailure> {
        let stepped = self.on_signature_trusts_ledger(&trust.work, step);
        self.stop_seen_by_trust_carried_to_the_scan(Some(&trust.work));
        Ok(match stepped? {
            (_, TrustsWork::Ended) => Flow::Continue,
            (flow, TrustsWork::Continues) => flow,
        })
    }

    fn on_signature_trusts_ledger<T>(
        &mut self,
        trust_work: &WorkMeter,
        work: impl FnOnce(&mut Self) -> Result<T, ScanFailure>,
    ) -> Result<(T, TrustsWork), ScanFailure> {
        let the_scans_ledger = self.ledger.charging_trust_instead(trust_work.clone());
        let the_scans_store_work = self.kept.charge_to(trust_work.clone());
        let outputs_before = (self.uncounted_outputs, self.uncounted_outputs_allowed);
        let done = work(self);
        self.kept.charge_to(the_scans_store_work);
        let ended_or_not = if self.ledger.signature_trusts_work_ended() {
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
            TrustsWork::Ended
        } else {
            TrustsWork::Continues
        };
        self.ledger = the_scans_ledger;
        (self.uncounted_outputs, self.uncounted_outputs_allowed) = outputs_before;
        Ok((done?, ended_or_not))
    }

    fn next_module_output(
        &mut self,
        parts: &mut dyn PartSource<'o>,
        last_part: Option<PartOutcome>,
        trust: Option<&Rc<SignatureTrust>>,
        room: &RoomOfAModuleRun,
    ) -> Result<Stepped<Result<Option<ModuleOutput<'o>>, ModuleError>>, ScanFailure> {
        let mut context = self.module_context(last_part, trust, room)?;
        self.returned_before_its_refusals(parts.next(&mut context), context)
    }

    fn trusted_if_its_certificate_table_is_clean(
        &mut self,
        certificate_table: Part<'o>,
    ) -> Result<Flow, ScanFailure> {
        let examined = match self.certificate_table_examined(certificate_table) {
            Ok(examined) => examined,
            Err(failure) => match failure.reached_examining_the_certificate_table() {
                FailureOfTheTableExamination::DeclinesTrust => {
                    self.end_signature_trusts_work();
                    TableExamination::NotWholeOrNotClean
                }
                FailureOfTheTableExamination::ReachesTheCaller => return Err(failure),
            },
        };
        Ok(match examined {
            TableExamination::Aborted => Flow::Abort,
            TableExamination::WholeAndClean
                if !self.ledger.signature_trusts_work_ended()
                    && self.signature_trust_still_offered() =>
            {
                self.trust_the_current_by_its_signature();
                Flow::Continue
            }
            TableExamination::WholeAndClean | TableExamination::NotWholeOrNotClean => {
                Flow::Continue
            }
        })
    }

    fn certificate_table_examined(
        &mut self,
        certificate_table: Part<'o>,
    ) -> Result<TableExamination, ScanFailure> {
        let PartRole::Child { kind } = certificate_table.role else {
            return Ok(TableExamination::NotWholeOrNotClean);
        };
        if !self.ledger.charges_signature_trust() || self.ledger.signature_trusts_work_ended() {
            return Ok(TableExamination::NotWholeOrNotClean);
        }
        let examined = self.table_examined(kind, certificate_table.bytes)?;
        Ok(if self.ledger.signature_trusts_work_ended() {
            TableExamination::NotWholeOrNotClean
        } else {
            examined
        })
    }

    fn table_examined(
        &mut self,
        kind: Option<ObjectKind>,
        table_bytes: PartBytes<'o>,
    ) -> Result<TableExamination, ScanFailure> {
        let Some((bytes, produced)) = self.certificate_table_bytes(table_bytes)? else {
            self.limit_reached_silently(Limit::MostProducedBytesHeld);
            return Ok(TableExamination::NotWholeOrNotClean);
        };
        let _held_while_examined =
            (produced > 0).then(|| ChargedRoom::charged_to(&self.held_by_modules, produced));
        if bytes.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(TableExamination::NotWholeOrNotClean);
        }
        match self.refused_at_the_push(bytes.length())? {
            Some(Child::Aborted) => return Ok(TableExamination::Aborted),
            Some(_) => return Ok(TableExamination::NotWholeOrNotClean),
            None => {}
        }
        self.table_scanned(kind, bytes)
    }

    fn table_scanned(
        &mut self,
        kind: Option<ObjectKind>,
        bytes: Object<'o>,
    ) -> Result<TableExamination, ScanFailure> {
        let alerts_before = self.current().evidence.alerts_recorded();
        let reported_before = self.reported.len();
        self.layers.push(Arrival::Part, bytes);
        let examining_around_this_table =
            std::mem::replace(&mut self.examining_a_certificate_table, true);
        let flow = self.object_steps(kind);
        self.examining_a_certificate_table = examining_around_this_table;
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.finish_layer_after(&flow);
        let table = self.layers.pop();
        if flow? == Flow::Abort {
            return Ok(TableExamination::Aborted);
        }
        let examined_whole = table
            .is_some_and(|table| table.own_bytes_pass == OwnBytesPass::Finished && !table.trusted);
        let clean = self.current().evidence.alerts_recorded() == alerts_before
            && self.reported.len() == reported_before;
        Ok(if examined_whole && clean {
            TableExamination::WholeAndClean
        } else {
            TableExamination::NotWholeOrNotClean
        })
    }

    fn certificate_table_bytes(
        &self,
        bytes: PartBytes<'o>,
    ) -> Result<Option<(Object<'o>, u64)>, ScanFailure> {
        match bytes {
            PartBytes::Window { offset, length } => Ok(Some((
                self.window_of_the_current(offset, length)?
                    .read_again_on(self.ledger.shared_work()),
                0,
            ))),
            PartBytes::Produced(produced) => {
                let length = ObjectBytes::length(produced.as_slice());
                if length > self.room_made_for(length) {
                    return Ok(None);
                }
                Ok(Some((
                    Object::held(produced, self.ledger.shared_work()),
                    length,
                )))
            }
            bytes @ (PartBytes::HeldElsewhere { .. }
            | PartBytes::Regenerable(_)
            | PartBytes::Kept(_)) => self.part_bytes(bytes).map(Some),
        }
    }

    fn trust_the_current_by_its_signature(&mut self) {
        let trusted = self.current().id;
        self.reported.retain(|reported| reported.layer < trusted);
        self.layers.trust_the_current_by_its_signature();
    }

    fn count_uncounted(&mut self, output: &ModuleOutput<'_>) -> Result<(), ScanFailure> {
        if let ModuleOutput::Part(Part {
            role: PartRole::Child { .. },
            ..
        }) = output
        {
            return Ok(());
        }
        self.uncounted_outputs = self.uncounted_outputs.saturating_add(1);
        if self.uncounted_outputs > self.uncounted_outputs_allowed {
            return Err(ScanFailure::ModuleOutputsBeyondBound {
                most: self.uncounted_outputs_allowed,
            });
        }
        Ok(())
    }

    fn trust_the_module_judges(
        &mut self,
        module: &dyn FormatModule,
    ) -> Result<Option<Rc<SignatureTrust>>, ScanFailure> {
        if module
            .feature_switch()
            .is_none_or(|switch| switch.feature != EngineFeature::ExecutableCertificates)
        {
            return Ok(None);
        }
        Ok(self.signature_trust_for_the_current()?.cloned())
    }

    fn signature_trust_for_the_current(
        &mut self,
    ) -> Result<Option<&Rc<SignatureTrust>>, ScanFailure> {
        if self.current().bytes.is_regenerated()
            || self.ledger.charges_signature_trust()
            || !self.signature_trust_still_offered()
        {
            return Ok(None);
        }
        self.signature_trust()
    }

    fn module_context<'c>(
        &self,
        last_part: Option<PartOutcome>,
        trust: Option<&Rc<SignatureTrust>>,
        room: &'c RoomOfAModuleRun,
    ) -> Result<ModuleContext<'c>, ScanFailure>
    where
        'b: 'c,
    {
        let text_normalised_in_pieces_of = self
            .image
            .object_kinds()?
            .and_then(|kinds| kinds.text_normalisation())
            .map(|text| u64::from(text.normalised_in_pieces_of));
        let mut context = ModuleContext::new(
            ContextOfTheObject {
                room: self.ledger.room(),
                room_to_produce: self.room_beside_what_modules_hold(),
                largest_decoder_history: self.settings.limits.largest_decoder_history,
                most_files: self.settings.limits.most_files,
                deepest_level: self.settings.limits.deepest_level.level(),
                most_decoded_script_bytes: self.settings.limits.most_decoded_script_bytes,
                largest_page_normalised: self.settings.limits.largest_page_normalised,
                largest_page_without_tags: self.settings.limits.largest_page_without_tags,
                largest_text_normalised: self.settings.limits.largest_text_normalised,
                largest_vba_module: self.settings.limits.largest_vba_module,
                deepest_rtf_object_data: self.settings.limits.deepest_rtf_object_data,
                found_inside_another: self.current().arrival == Arrival::Embedded,
                facts_wanted: self.settings.facts == Facts::Gathered
                    || self.examining_a_certificate_table,
                records_wanted: self.content_left_unscanned_matters(),
                current_kind: self.current().kind.unwrap_or(ObjectKind::Untyped),
                text_normalised_in_pieces_of,
            },
            last_part,
            self.ledger.shared_work(),
            &self.held_by_modules,
            &self.decoder_history_held,
        )
        .keeping_produced_bytes_in(self.kept)
        .watching_the_room_of(room);
        if let Some(trust) = trust {
            context.judging_trust_with(Rc::clone(trust));
        }
        Ok(context)
    }

    fn room_to_produce(&self) -> u64 {
        self.room_free_now()
            .saturating_add(self.kept.memory_it_can_give_back())
    }

    fn room_free_now(&self) -> u64 {
        self.room_beside_what_modules_hold()
            .saturating_sub(self.held_by_modules.bytes())
    }

    fn room_made_for(&self, bytes: u64) -> u64 {
        let free = self.room_free_now();
        if bytes > free {
            self.kept.give_back_memory(bytes.saturating_sub(free));
        }
        self.room_free_now()
    }

    fn room_made_for_admitted(&self, bytes: u64) -> Result<u64, ScanFailure> {
        let free = self.room_free_now();
        if bytes > free {
            self.kept
                .make_room_for_admitted(bytes.saturating_sub(free))
                .map_err(ScanFailure::Store)?;
        }
        Ok(self.room_free_now())
    }

    fn room_beside_what_modules_hold(&self) -> u64 {
        self.settings
            .limits
            .most_produced_bytes_held
            .unwrap_or(u64::MAX)
    }

    fn returned_before_its_refusals<T>(
        &mut self,
        returned: Result<T, ModuleError>,
        context: ModuleContext,
    ) -> Result<Stepped<Result<T, ModuleError>>, ScanFailure> {
        if let Err(ModuleError::Store(StoreError::Fault(fault))) = returned {
            return Err(ScanFailure::Store(fault));
        }
        if self.limits_the_module_reached(context)? == Flow::Abort {
            return Ok(Stepped::Ended(Flow::Abort));
        }
        Ok(Stepped::On(returned))
    }

    fn limits_the_module_reached(&mut self, context: ModuleContext) -> Result<Flow, ScanFailure> {
        if let Some(fault) = self.kept.take_fault() {
            return Err(ScanFailure::Store(fault));
        }
        let mut flow = Flow::Continue;
        for reached in context.into_refusals() {
            flow = match (flow, reached) {
                (_, Reached::DecliningTrust(limit)) => {
                    self.trust_declined_for(limit);
                    flow
                }
                (Flow::Abort, Reached::Alerting(_) | Reached::Silently(_)) => Flow::Abort,
                (Flow::Continue, Reached::Alerting(limit)) => self.limit_reached(limit)?,
                (Flow::Continue, Reached::Silently(limit)) => self.limit_reached_silently(limit),
            };
        }
        Ok(flow)
    }

    fn stopped_if_the_work_was_spent(
        &mut self,
        flow: Result<Flow, ScanFailure>,
    ) -> Result<Flow, ScanFailure> {
        match flow {
            Err(failure) if failure.is_work_spent() => self.limit_reached(Limit::ScanTime),
            flow => flow,
        }
    }

    fn module_stopped(&mut self, error: ModuleError) -> Result<Flow, ScanFailure> {
        match error {
            ModuleError::Input(InputError::WorkSpent) => self.limit_reached(Limit::ScanTime),
            ModuleError::Input(error) => Err(ScanFailure::Input(error)),
            ModuleError::Damaged { at } => {
                if self.ledger.charges_signature_trust() {
                    self.end_signature_trusts_work();
                    return Ok(Flow::Abort);
                }
                self.record_fact(Fact::BrokenStructure { at });
                Ok(Flow::Continue)
            }
            ModuleError::Store(StoreError::Refused(limit)) => self.limit_reached(limit),
            ModuleError::Store(StoreError::Fault(fault)) => Err(ScanFailure::Store(fault)),
        }
    }

    fn scan_part(&mut self, part: Part<'o>) -> Result<Child, ScanFailure> {
        let (bytes, produced) = self.part_bytes(part.bytes)?;
        let held_while_scanned =
            (produced > 0).then(|| ChargedRoom::charged_to(&self.held_by_modules, produced));
        let child = match part.role {
            PartRole::Child { kind } => self.scan_child(Arrival::Part, kind, bytes),
            PartRole::View { matched_as } => self.scan_view(matched_as, bytes),
        };
        drop(held_while_scanned);
        child
    }

    fn part_bytes(&self, bytes: PartBytes<'o>) -> Result<(Object<'o>, u64), ScanFailure> {
        match bytes {
            PartBytes::Window { offset, length } => {
                let window = self.window_of_the_current(offset, length)?;
                if self.current().bytes.is_regenerated() {
                    return self.held_if_it_fits(window);
                }
                Ok((window, 0))
            }
            PartBytes::Produced(produced) => {
                let length = ObjectBytes::length(produced.as_slice());
                let room = self.room_made_for_admitted(length)?;
                if length > room {
                    return Err(ScanFailure::ProducedBeyondRoom { length, room });
                }
                Ok((Object::held(produced, self.ledger.shared_work()), length))
            }
            PartBytes::HeldElsewhere {
                bytes,
                offset,
                length,
            } => {
                let held = Object::shared(bytes, self.ledger.shared_work());
                let window =
                    held.window(offset, length)
                        .ok_or(ScanFailure::PartOutsideItsObject {
                            offset,
                            length,
                            object_length: held.length(),
                        })?;
                Ok((window, 0))
            }
            PartBytes::Regenerable(producer) => {
                Ok((Object::regenerable(producer, self.ledger.shared_work()), 0))
            }
            PartBytes::Kept(kept) => Ok((Object::kept(kept, self.ledger.shared_work()), 0)),
        }
    }

    fn window_of_the_current(&self, offset: u64, length: u64) -> Result<Object<'o>, ScanFailure> {
        let object = &self.current().bytes;
        object
            .window(offset, length)
            .ok_or(ScanFailure::PartOutsideItsObject {
                offset,
                length,
                object_length: object.length(),
            })
    }

    fn held_if_it_fits(&self, window: Object<'o>) -> Result<(Object<'o>, u64), ScanFailure> {
        let length = window.length();
        let room = self
            .room_to_produce()
            .min(self.ledger.room().largest_admitted().unwrap_or(u64::MAX));
        if length > room || length > self.room_made_for(length) {
            return Ok((window, 0));
        }
        let Ok(fitting) = usize::try_from(length) else {
            return Ok((window, 0));
        };
        let mut held = vec![0u8; fitting];
        window.read_at(0, &mut held)?;
        Ok((Object::held(held, self.ledger.shared_work()), length))
    }

    fn current_kind(&self) -> ObjectKind {
        self.current().kind.unwrap_or(ObjectKind::Untyped)
    }

    fn container_entry(
        &mut self,
        container: ObjectKind,
        entry: &ContainerEntry,
    ) -> Result<Flow, ScanFailure> {
        let tested = debar_matching::ContainerEntry {
            container,
            container_size: self.current().bytes.length(),
            name: entry.name.as_deref(),
            compressed_size: entry.compressed_size,
            real_size: entry.real_size,
            encrypted: entry.encrypted,
            position: entry.position,
        };
        if self.observer.records_sightings() {
            self.sighted(Sight::Entry(EntrySeen::of(&tested)));
        }
        let every_match = self.settings.matching == Matching::EveryMatch;
        for detection in container_entry_detections(self.image, &tested, every_match)? {
            if self.alert(detection.name, detection.indicator)? == Flow::Abort {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn executable_sections(&mut self, sections: &[ExecutableSection]) -> Result<Flow, ScanFailure> {
        if !self.feature_switched_on(EngineFeature::ExecutableSectionHashes)? {
            return Ok(Flow::Continue);
        }
        let hashes = self.settings.hashes();
        let windows: Vec<(u64, SectionWindow)> = sections
            .iter()
            .filter_map(|section| {
                SectionWindow::of(*section).map(|window| (u64::from(section.length), window))
            })
            .collect();
        let mut to_hash = WindowsToHash::default();
        for &(length, window) in &windows {
            let need = executable_section_digest_need(self.image, length, hashes)?;
            if !need.is_empty() {
                to_hash.add(window, need);
            }
        }
        if self.ledger.scan_time_spent() {
            return self.limit_reached(Limit::ScanTime);
        }
        let layer = self.current();
        let hashed_before = layer.section_bytes_hashed;
        let bytes_left = self
            .settings
            .limits
            .section_hash_bytes_per_object_byte
            .saturating_mul(layer.bytes.length())
            .saturating_sub(hashed_before);
        let selected = to_hash.within(bytes_left);
        let work = self.ledger.shared_work();
        let hashed_windows = work.unstopped_while(|| selected.digests(&layer.bytes))?;
        self.current_mut().section_bytes_hashed = hashed_before.saturating_add(selected.bytes);
        if selected.cut_at_the_cap {
            self.limit_reached_silently(Limit::SectionHashBytesPerObjectByte);
        }
        let cut_by_the_scan_time = self.ledger.scan_time_spent();
        for &(length, window) in &windows {
            let Some(found) = hashed_windows.of(window) else {
                continue;
            };
            if self.observer.records_sightings() {
                self.sighted(Sight::SectionHashed {
                    start: window.start(),
                    length: window.length(),
                    digests: *found,
                });
            }
            for detection in executable_section_detections(self.image, length, found, hashes)? {
                if self.alert(detection.name, detection.indicator)? == Flow::Abort {
                    if cut_by_the_scan_time {
                        self.record_the_limit(Limit::ScanTime);
                    }
                    return Ok(Flow::Abort);
                }
            }
        }
        if cut_by_the_scan_time {
            return self.limit_reached(Limit::ScanTime);
        }
        Ok(Flow::Continue)
    }

    fn blocking_rules(&mut self) -> Result<&BlockingRules, ScanFailure> {
        let rules = match self.blocking_rules.take() {
            Some(rules) => rules,
            None => BlockingRules::of(self.image)?,
        };
        Ok(self.blocking_rules.insert(rules))
    }

    fn signature_trust(&mut self) -> Result<Option<&Rc<SignatureTrust>>, ScanFailure> {
        if matches!(self.signature_trust, TrustingRulesLoaded::NotYet) {
            self.signature_trust =
                TrustingRulesLoaded::Loaded(self.signature_trust_to_load()?.map(Rc::new));
        }
        Ok(self.signature_trust.loaded())
    }

    fn signature_trust_to_load(&self) -> Result<Option<SignatureTrust>, ScanFailure> {
        if self.settings.certificate_trust == CertificateTrust::Never {
            return Ok(None);
        }
        let rules = TrustingRules::of(self.image)?;
        if rules.is_empty() {
            return Ok(None);
        }
        let moment = match self.settings.validity_moment {
            ValidityMoment::ScanTime => {
                Some(SecondsSinceTheEpoch(clock::seconds_since_the_epoch_now()))
            }
            ValidityMoment::DatabasesBuildTime => self.image.newest_signed_database_build_time()?,
            ValidityMoment::Fixed(moment) => Some(moment),
        };
        Ok(Some(SignatureTrust {
            rules: Rc::new(rules),
            moment,
            memory: SignatureTrustMemory::bounded_by(
                self.settings.limits.most_signature_trust_memory,
            ),
            work: self
                .ledger
                .meter_stopped_with_the_scan(self.settings.limits.longest_certificate_trust),
        }))
    }

    fn certificates_blocked(&mut self, blocked: BlockedCertificates) -> Result<Flow, ScanFailure> {
        let detections = blocked.detections(self.blocking_rules()?);
        for detection in detections {
            if self.alert(detection.name, detection.indicator)? == Flow::Abort {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn module_runs(&mut self, module: &dyn FormatModule) -> Result<bool, ScanFailure> {
        let Some(switch) = module.feature_switch() else {
            return Ok(true);
        };
        if !self.feature_switched_on(switch.feature)? {
            return Ok(false);
        }
        Ok(switch.feature != EngineFeature::ExecutableCertificates
            || !self.blocking_rules()?.is_empty())
    }

    fn trust_judged_alone_by(
        &mut self,
        module: &dyn FormatModule,
    ) -> Result<Option<Rc<SignatureTrust>>, ScanFailure> {
        if !self.feature_switched_on(EngineFeature::ExecutableCertificates)? {
            return Ok(None);
        }
        self.trust_the_module_judges(module)
    }

    fn a_running_module_claims(&mut self, kind: ObjectKind) -> Result<bool, ScanFailure> {
        let modules = self.modules;
        for module in modules.claiming(kind) {
            if self.module_runs(module)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn note_what_a_switched_off_module_leaves_unopened(
        &mut self,
        module: &dyn FormatModule,
    ) -> Result<(), ScanFailure> {
        if !self.content_left_unscanned_matters() {
            return Ok(());
        }
        let Some(switch) = module.feature_switch() else {
            return Ok(());
        };
        let object = self.current().bytes.clone();
        if let Some(unopened) = (switch.left_unopened_when_off)(&object)?
            && let Some(left) = left_unscanned_by(Fact::Unsupported(unopened))
        {
            self.record_left_unscanned(left);
        }
        Ok(())
    }

    fn feature_switched_on(&self, needed: EngineFeature) -> Result<bool, ScanFailure> {
        Ok(self
            .image
            .engine_features()?
            .is_some_and(|features| features.contains(needed)))
    }

    fn module_fact(&mut self, fact: Fact) -> Result<Flow, ScanFailure> {
        self.record_fact(fact);
        if self.ledger.charges_signature_trust() && matches!(fact, Fact::BrokenStructure { .. }) {
            self.end_signature_trusts_work();
            return Ok(Flow::Abort);
        }
        if let Some(left) = left_unscanned_by(fact) {
            self.record_left_unscanned(left);
            if self.ledger.charges_signature_trust() {
                return Ok(Flow::Abort);
            }
        }
        let Some(alert) = alerted_for(fact) else {
            return Ok(Flow::Continue);
        };
        let Some(name) = self.image.engine_alert_name(alert)? else {
            return Ok(Flow::Continue);
        };
        self.alert(name.text, name.indicator)
    }

    fn note_a_kind_left_unopened(&mut self, kind: ObjectKind) -> Result<(), ScanFailure> {
        if !self.content_left_unscanned_matters() {
            return Ok(());
        }
        let Some(unopened) = kind_left_unopened(kind) else {
            return Ok(());
        };
        if self.modules.claim(kind) {
            return Ok(());
        }
        let mut start = Vec::new();
        if unopened.depends_on_its_start() {
            let bytes = &self.current().bytes;
            let tested = bytes.length().min(LONGEST_START_TESTED);
            start = vec![0u8; usize::try_from(tested).unwrap_or(0)];
            bytes.read_at(0, &mut start)?;
        }
        let Some(left) = unopened.left_unscanned_when_it_starts(&start) else {
            return Ok(());
        };
        let object = self.current().bytes.clone();
        if shows_its_structure(unopened.shown_by(), &object)? {
            self.record_left_unscanned(left);
        }
        Ok(())
    }

    fn found_kind_left_unopened(
        &mut self,
        found: &TypeFound,
    ) -> Result<Option<LeftUnscanned>, ScanFailure> {
        if !self.content_left_unscanned_matters() {
            return Ok(None);
        }
        let Some(unopened) = kind_left_unopened(found.kind) else {
            return Ok(None);
        };
        if unopened.found_inside() != FoundInside::Recorded
            || self.a_running_module_claims(found.kind)?
        {
            return Ok(None);
        }
        let Some(from) = self.current().bytes.onward_from(found.offset) else {
            return Ok(None);
        };
        Ok(shows_its_structure(unopened.shown_by(), &from)?.then(|| unopened.left_unscanned()))
    }

    fn would_act_past_the_count(
        &mut self,
        action: OffsetAction,
        description: &KindView<'m>,
        kind: ObjectKind,
        passed_as: ObjectKind,
    ) -> Result<bool, ScanFailure> {
        Ok(match action {
            OffsetAction::Recorded => {
                kind_left_unopened(kind)
                    .is_some_and(|unopened| unopened.found_inside() == FoundInside::Recorded)
                    && !self.a_running_module_claims(kind)?
            }
            OffsetAction::RetypesTheObject => {
                description.acts_in(self.current().kind.unwrap_or(passed_as))
            }
            OffsetAction::Embedded(_) => description.acts_in(passed_as),
        })
    }

    fn content_left_unscanned_matters(&self) -> bool {
        self.settings.not_scanned == NotScannedRecords::Kept
            || self.ledger.charges_signature_trust()
    }

    fn record_left_unscanned(&mut self, left: LeftUnscanned) {
        self.record_not_scanned(WhatWasNotScanned::Content(left.what), left.cause);
    }

    fn program_triggered(&mut self, trigger: &ProgramTrigger) -> Result<Flow, ScanFailure> {
        match self.what_a_trigger_asks(trigger.outcome)? {
            TriggerAsks::Run(program, code) => self.run_a_triggered_program(program, code, trigger),
            TriggerAsks::RecordLeftUnrun(program) => {
                self.record_a_program_left_unrun(program.identifier);
                Ok(Flow::Continue)
            }
            TriggerAsks::Nothing => Ok(Flow::Continue),
        }
    }

    fn what_a_trigger_asks(
        &self,
        outcome: LogicalOutcome,
    ) -> Result<TriggerAsks<'i, 'm>, ScanFailure> {
        let (program, runs_here) = match outcome {
            LogicalOutcome::RunProgram(program) => (self.indexed_program(program)?, true),
            LogicalOutcome::HookTriggered(program) => {
                let program = self.indexed_program(program)?;
                if !program.kind.hooks_into(self.current().kind) {
                    return Ok(TriggerAsks::Nothing);
                }
                (program, false)
            }
            LogicalOutcome::Detection => return Ok(TriggerAsks::Nothing),
        };
        if program.proven_inert || !self.programs_switched_on_for(program) {
            return Ok(TriggerAsks::Nothing);
        }
        Ok(match &program.code {
            Some(code) if runs_here => TriggerAsks::Run(program, code),
            Some(_) | None if !self.content_left_unscanned_matters() => TriggerAsks::Nothing,
            Some(_) | None => TriggerAsks::RecordLeftUnrun(program),
        })
    }

    fn programs_switched_on_for(&self, program: &IndexedProgram<'_>) -> bool {
        match (self.settings.programs, self.settings.unsigned_programs) {
            (SignaturePrograms::NotRun, _) => false,
            (SignaturePrograms::Run, UnsignedPrograms::Run) => true,
            (SignaturePrograms::Run, UnsignedPrograms::NotRun) => program.from_signed_container,
        }
    }

    fn run_a_triggered_program(
        &mut self,
        program: &'i IndexedProgram<'m>,
        code: &'i ProgramCode<'m>,
        trigger: &ProgramTrigger,
    ) -> Result<Flow, ScanFailure> {
        let rules = self.program_rules()?;
        let allowance = run_allowance(
            self.settings.limits.most_program_work,
            self.ledger.work_left(),
        );
        let facts = TriggerFactsHeld::of(&trigger.subsignatures);
        let object = self.current().bytes.clone();
        let meter = self.ledger.shared_work();
        let run = run_program_charged(
            rules,
            code,
            &ReadThroughAWindow::over(&object),
            facts.facts(),
            ProgramBounds {
                work: allowance.work,
                state_bytes: self
                    .settings
                    .limits
                    .largest_program_state
                    .unwrap_or(u64::MAX),
            },
            ScanTimeCharge {
                meter: &meter,
                program_work_in_a_unit: PROGRAM_WORK_IN_A_UNIT_OF_SCAN_TIME,
            },
        )?;
        let flow = self.program_run_ended(program, rules, run.end, allowance)?;
        if flow == Flow::Continue && self.ledger.scan_time_spent() {
            return self.limit_reached(Limit::ScanTime);
        }
        Ok(flow)
    }

    fn program_run_ended(
        &mut self,
        program: &IndexedProgram<'_>,
        rules: &ProgramRules,
        end: RunEnd,
        allowance: RunAllowance,
    ) -> Result<Flow, ScanFailure> {
        match end {
            RunEnd::Finished {
                detection: Some(name),
                ..
            } => {
                let indicator = rules.name_classes.class_of(&name);
                self.alert(String::from_utf8_lossy(&name).into_owned(), indicator)
            }
            RunEnd::Finished {
                detection: None, ..
            } => Ok(Flow::Continue),
            RunEnd::Fault(_) => {
                self.record_not_scanned(
                    WhatWasNotScanned::SignatureProgram(program.identifier.to_owned()),
                    NotScannedCause::ProgramFault,
                );
                Ok(Flow::Continue)
            }
            RunEnd::LimitReached(ProgramLimit::Work) => {
                if allowance.ends_with == Limit::ScanTime {
                    self.ledger.work().refuse_further_work();
                }
                self.limit_reached(allowance.ends_with)
            }
            RunEnd::LimitReached(ProgramLimit::State) => self.limit_reached(Limit::ProgramState),
        }
    }

    fn program_rules(&self) -> Result<&'i ProgramRules, ScanFailure> {
        let image = self.image;
        Ok(image.program_index().map(ProgramIndex::rules).ok_or(
            ImageError::CarriedSectionMalformed(SectionKind::SignaturePrograms),
        )?)
    }

    fn record_triggerless_hooks_left_unrun(&mut self, typed_as: ObjectKind) {
        if !self.content_left_unscanned_matters() {
            return;
        }
        let image = self.image;
        let Some(index) = image.program_index() else {
            return;
        };
        let kind = self.current().kind;
        for program in index.triggerless_hooks_not_proven_inert() {
            if (program.kind.hooks_into(Some(typed_as)) || program.kind.hooks_into(kind))
                && self.programs_switched_on_for(program)
            {
                self.record_a_program_left_unrun(program.identifier);
            }
        }
    }

    fn indexed_program(
        &self,
        program: SignatureProgramId,
    ) -> Result<&'i IndexedProgram<'m>, ScanFailure> {
        let image = self.image;
        Ok(image
            .program_index()
            .and_then(|index| index.program(program))
            .ok_or(ImageError::CarriedSectionMalformed(
                SectionKind::SignaturePrograms,
            ))?)
    }

    fn record_a_program_left_unrun(&mut self, identifier: &str) {
        self.record_not_scanned(
            WhatWasNotScanned::SignatureProgram(identifier.to_owned()),
            NotScannedCause::NotBuilt,
        );
    }

    fn record_not_scanned(&mut self, what: WhatWasNotScanned, cause: NotScannedCause) {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return;
        }
        if !self.content_left_unscanned_matters() {
            return;
        }
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        if let Some(record) = self
            .not_scanned
            .iter_mut()
            .find(|record| record.what == what && record.cause == cause)
        {
            record.at_least = record.at_least.saturating_add(1);
            return;
        }
        self.not_scanned.push(ContentNotScanned {
            first: self.layers.nearest_object_and_its_parent().0,
            what,
            cause,
            at_least: 1,
        });
    }

    fn record_fact(&mut self, fact: Fact) {
        if self.ledger.charges_signature_trust() {
            return;
        }
        self.record_fact_about_the_object(fact);
    }

    fn record_fact_about_the_object(&mut self, fact: Fact) {
        if self.observer.records_sightings() {
            self.sighted(Sight::Fact(fact));
        }
        let found = ObjectFact {
            layer: self.current().id,
            fact,
        };
        if self.settings.facts == Facts::Gathered && !self.facts.contains(&found) {
            self.facts.push(found);
        }
    }

    fn own_bytes(&mut self, kind: ObjectKind) -> Result<PassEnd, ScanFailure> {
        let OwnBytes::Matched {
            as_kind,
            recognising_types,
        } = self.description(kind)?.own_bytes
        else {
            return Ok(PassEnd::Finished {
                types_found: Vec::new(),
                matched_groups: MatchedGroups::default(),
            });
        };
        let matched_as = as_kind.unwrap_or(kind);
        let selection = if recognising_types && self.current().arrival != Arrival::Embedded {
            GroupSelection::ForKindRecognisingTypes(matched_as)
        } else {
            GroupSelection::ForKind(matched_as)
        };
        if self.fingerprint_the_picture(selection)? == Flow::Abort {
            return Ok(PassEnd::Aborted);
        }
        let passed = self.pass(selection, &MatchedGroups::default())?;
        self.current_mut().picture_fingerprint = None;
        let PassEnd::Finished {
            types_found,
            matched_groups,
        } = passed
        else {
            return Ok(PassEnd::Aborted);
        };
        self.current_mut().own_bytes_pass = OwnBytesPass::Finished;
        if self.found_at_offsets(kind, &types_found)? == Flow::Abort {
            return Ok(PassEnd::Aborted);
        }
        if self.current().trusted_by_its_signature {
            return Ok(PassEnd::Finished {
                types_found,
                matched_groups,
            });
        }
        let found_kind = kind_after_full_scan(self.image, kind, &types_found)?;
        if found_kind != kind && self.retype(found_kind)? == Flow::Abort {
            return Ok(PassEnd::Aborted);
        }
        Ok(PassEnd::Finished {
            types_found,
            matched_groups,
        })
    }

    fn fingerprint_the_picture(&mut self, selection: GroupSelection) -> Result<Flow, ScanFailure> {
        let Some(kind_switch) = picture_kind_switch(selection.kind()) else {
            return Ok(Flow::Continue);
        };
        if !selection_tests_picture_fingerprints(self.image, selection)? {
            return Ok(Flow::Continue);
        }
        let object = self.current().bytes.clone();
        let format = match recognised_picture(&object) {
            Ok(Some(format)) => format,
            Ok(None) => return Ok(Flow::Continue),
            Err(InputError::WorkSpent) => return self.limit_reached(Limit::ScanTime),
            Err(failure) => return Err(failure.into()),
        };
        let switched_off = !self.feature_switched_on(EngineFeature::OtherImageFuzzyHash)?
            || match kind_switch {
                PictureSwitch::AndTheKind(feature) => !self.feature_switched_on(feature)?,
                PictureSwitch::FingerprintsOnly => false,
            };
        if switched_off {
            self.record_a_picture_without_fingerprint(NotScannedCause::NotBuilt);
            return Ok(Flow::Continue);
        }
        if self.settings.picture_hashes == PictureHashes::NotMade {
            self.record_a_picture_without_fingerprint(NotScannedCause::SwitchedOff(
                SwitchedOff::PictureHashes,
            ));
            return Ok(Flow::Continue);
        }
        match fingerprint_picture(&object, format, self.settings.limits.largest_picture) {
            Ok(PictureFingerprint::Made(fingerprint)) => {
                self.current_mut().picture_fingerprint = Some(fingerprint);
                Ok(Flow::Continue)
            }
            Ok(PictureFingerprint::NotAPicture) => Ok(Flow::Continue),
            Ok(PictureFingerprint::NotMade(why)) => self.picture_left_without_fingerprint(why),
            Err(InputError::WorkSpent) => self.limit_reached(Limit::ScanTime),
            Err(failure) => Err(failure.into()),
        }
    }

    fn picture_left_without_fingerprint(
        &mut self,
        why: WhyNoFingerprint,
    ) -> Result<Flow, ScanFailure> {
        match why {
            WhyNoFingerprint::NotBuilt => {
                self.record_a_picture_without_fingerprint(NotScannedCause::NotBuilt);
            }
            WhyNoFingerprint::Damaged | WhyNoFingerprint::DecoderPanicked => {
                self.record_fact(Fact::BrokenStructure { at: 0 });
                self.record_a_picture_without_fingerprint(NotScannedCause::Damage);
            }
            WhyNoFingerprint::BeyondTheReferenceBound | WhyNoFingerprint::VariantNotRead => {
                self.record_a_picture_without_fingerprint(NotScannedCause::Unsupported);
            }
            WhyNoFingerprint::MemoryLimit => return self.limit_reached(Limit::PictureMemory),
        }
        Ok(Flow::Continue)
    }

    fn record_a_picture_without_fingerprint(&mut self, cause: NotScannedCause) {
        self.record_not_scanned(WhatWasNotScanned::Fact(PICTURE_FINGERPRINT), cause);
    }

    fn found_at_offsets(
        &mut self,
        passed_as: ObjectKind,
        types_found: &[TypeFound],
    ) -> Result<Flow, ScanFailure> {
        let most_recorded = u64::from(self.typing_rules()?.most_found_at_offsets);
        let mut recorded = 0u64;
        let mut last_taken = 0u64;
        for found in types_found {
            let description = self.description(found.kind)?;
            let Some(action) = description.offset_action else {
                continue;
            };
            let cap = match action {
                OffsetAction::Embedded(embedded) if embedded.recorded_up_to_the_file_count => {
                    self.settings.limits.most_files
                }
                OffsetAction::Recorded
                | OffsetAction::RetypesTheObject
                | OffsetAction::Embedded(_) => Some(most_recorded),
            };
            if cap.is_some_and(|cap| recorded >= cap) {
                if found.offset > last_taken
                    && self.content_left_unscanned_matters()
                    && self.would_act_past_the_count(action, &description, found.kind, passed_as)?
                {
                    self.record_left_unscanned(OBJECT_FOUND_PAST_THE_RECORDED_COUNT);
                }
                continue;
            }
            recorded = recorded.saturating_add(1);
            if found.offset <= last_taken {
                continue;
            }
            last_taken = found.offset;
            let current_kind = self.current().kind.unwrap_or(passed_as);
            match action {
                OffsetAction::Recorded => {
                    if let Some(left) = self.found_kind_left_unopened(found)? {
                        self.record_left_unscanned(left);
                    }
                }
                OffsetAction::RetypesTheObject => {
                    if description.acts_in(current_kind) && self.retype(found.kind)? == Flow::Abort
                    {
                        return Ok(Flow::Abort);
                    }
                    if self.current().trusted_by_its_signature {
                        return Ok(Flow::Continue);
                    }
                }
                OffsetAction::Embedded(embedded) => {
                    let before = u64::from(embedded.starts_before_the_match);
                    if !description.acts_in(passed_as) || found.offset <= before {
                        continue;
                    }
                    let Some(from) = self
                        .current()
                        .bytes
                        .onward_from(found.offset.saturating_sub(before))
                    else {
                        continue;
                    };
                    let host_kind = self.current_kind();
                    let modules = self.modules;
                    let mut tested = Ok(Flow::Continue);
                    let check = modules.header_check(embedded.scanned_as, &from, &mut |entry| {
                        self.entry_tested_while(host_kind, &entry, &mut tested)
                    });
                    if tested? == Flow::Abort {
                        return Ok(Flow::Abort);
                    }
                    let bytes = match check {
                        Ok(HeaderCheck::NotNeeded) => from,
                        Ok(HeaderCheck::Fails) | Err(ModuleError::Damaged { .. }) => continue,
                        Err(ModuleError::Input(error)) => return Err(error.into()),
                        Err(ModuleError::Store(StoreError::Fault(fault))) => {
                            return Err(ScanFailure::Store(fault));
                        }
                        Err(ModuleError::Store(StoreError::Refused(limit))) => {
                            if self.limit_reached(limit)? == Flow::Abort {
                                return Ok(Flow::Abort);
                            }
                            continue;
                        }
                        Ok(HeaderCheck::Holds { length }) => {
                            last_taken = end_of_checked_header(found.offset, length);
                            checked_extent(from, length)
                        }
                    };
                    if self.scan_child(Arrival::Embedded, Some(embedded.scanned_as), bytes)?
                        == Child::Aborted
                    {
                        return Ok(Flow::Abort);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn retype(&mut self, kind: ObjectKind) -> Result<Flow, ScanFailure> {
        self.current_mut().kind = Some(kind);
        self.note_a_kind_left_unopened(kind)?;
        self.run_modules(kind, Stage::BeforeOwnBytes)
    }

    fn extra_pass(
        &mut self,
        typed_from_first_bytes: ObjectKind,
        matched_before: &MatchedGroups,
    ) -> Result<Flow, ScanFailure> {
        let Some(again_as) = self.description(typed_from_first_bytes)?.matched_again_as else {
            return Ok(Flow::Continue);
        };
        Ok(
            match self.pass(GroupSelection::ForKind(again_as), matched_before)? {
                PassEnd::Finished { .. } => Flow::Continue,
                PassEnd::Aborted => Flow::Abort,
            },
        )
    }

    fn pass(
        &mut self,
        selection: GroupSelection,
        matched_before: &MatchedGroups,
    ) -> Result<PassEnd, ScanFailure> {
        let bytes = self.current().bytes.clone();
        let length = bytes.length();
        let hashes = self.settings.hashes();
        let digest_need = whole_object_digest_need(self.image, length, hashes)?;
        let ancestors = self.layers.ancestor_kinds();
        let context = ObjectContext {
            ancestors: &ancestors,
            retyped: self.current().arrival == Arrival::Retyped,
        };
        let missing_digests = self.current().digests.missing_from(digest_need);
        let watched = ReadsWatched::new(&bytes, self.observer.records_sightings());
        let matched = match_own_bytes(
            self.image,
            &watched,
            self.pattern_request(selection, length, context),
            missing_digests,
            matched_before,
            self.ledger.work(),
        );
        if let Some(reads) = watched.finish() {
            self.sighted(Sight::Matched {
                matched_as: selection.kind(),
                length,
                reads,
            });
        }
        let matched = matched?;
        if matched.outcomes.regular_expressions_skipped {
            self.limit_reached_silently(Limit::LargestRegularExpressionObject);
        }
        if matched.outcomes.waiting_candidates_given_up {
            self.limit_reached_silently(Limit::WaitingCandidates);
        }
        self.type_finds_limits_reached(matched.outcomes.type_finds);
        for bound in &matched.outcomes.backtracking_bounds_reached {
            self.limit_reached_silently(limit_of_the_bound(*bound));
        }
        if let Some(digests) = matched.digests_while_read {
            let layer = self.current_mut();
            layer.digests = layer.digests.joined_with(digests);
        }
        if self.ledger.scan_time_spent() {
            return self.stopped_by_the_scan_time_limit(matched.outcomes.detections);
        }
        let mut outcomes = matched.outcomes;
        let matched_groups = std::mem::take(&mut outcomes.matched_groups);
        if outcomes.logical.do_not_cache {
            self.current_mut().do_not_cache = true;
        }
        for detection in outcomes.detections {
            if self.alert(detection.name, detection.indicator)? == Flow::Abort {
                return Ok(PassEnd::Aborted);
            }
        }
        let digests = self.current_mut().digests(digest_need)?;
        if self.observer.records_sightings() && !digest_need.is_empty() {
            self.sighted(Sight::Hashed(digests));
        }
        for detection in whole_object_detections(self.image, length, &digests, hashes)? {
            if self.alert(detection.name, detection.indicator)? == Flow::Abort {
                return Ok(PassEnd::Aborted);
            }
        }
        self.settled_events(
            outcomes.logical.events,
            &bytes,
            matched_groups,
            outcomes.types_found,
        )
    }

    fn settled_events(
        &mut self,
        events: Vec<LogicalEvent>,
        bytes: &Object<'o>,
        matched_groups: MatchedGroups,
        types_found: Vec<TypeFound>,
    ) -> Result<PassEnd, ScanFailure> {
        let mut icons = None;
        let mut a_rescan_was_refused = false;
        for event in events {
            if self.compares_icons_for_nothing(&event)? {
                continue;
            }
            let event = match self.with_its_icons_compared(event, &mut icons, bytes)? {
                IconsSettled::Event(event) => event,
                IconsSettled::NotAlike => continue,
                IconsSettled::Aborted => return Ok(PassEnd::Aborted),
            };
            let child = match event {
                LogicalEvent::Detection(detection) => {
                    match self.alert(detection.name, detection.indicator)? {
                        Flow::Continue => Child::Scanned,
                        Flow::Abort => Child::Aborted,
                    }
                }
                LogicalEvent::Rescan(kind) => self.rescanned(kind, bytes.clone())?,
                LogicalEvent::ProgramTrigger(trigger) => match self.program_triggered(&trigger)? {
                    Flow::Continue => Child::Scanned,
                    Flow::Abort => Child::Aborted,
                },
                LogicalEvent::IfIconsMatch { .. } => Child::Scanned,
            };
            match child {
                Child::Scanned | Child::Trusted => {}
                Child::Aborted => return Ok(PassEnd::Aborted),
                Child::Refused(_) => a_rescan_was_refused = true,
            }
        }
        Ok(PassEnd::Finished {
            types_found: if a_rescan_was_refused {
                Vec::new()
            } else {
                types_found
            },
            matched_groups,
        })
    }

    fn compares_icons_for_nothing(&self, event: &LogicalEvent) -> Result<bool, ScanFailure> {
        let LogicalEvent::IfIconsMatch {
            then: SignatureOutcome::ProgramTrigger(trigger),
            ..
        } = event
        else {
            return Ok(false);
        };
        Ok(matches!(
            self.what_a_trigger_asks(trigger.outcome)?,
            TriggerAsks::Nothing
        ))
    }

    fn with_its_icons_compared(
        &mut self,
        event: LogicalEvent,
        icons: &mut Option<IconLikeness>,
        bytes: &dyn ObjectBytes,
    ) -> Result<IconsSettled, ScanFailure> {
        let LogicalEvent::IfIconsMatch { icon_groups, then } = event else {
            return Ok(IconsSettled::Event(event));
        };
        let compared = match icons {
            Some(compared) => compared,
            None => icons.insert(IconLikeness::of(self.icon_signatures()?)),
        };
        let named = icon_groups.as_names().map(Vec::as_slice);
        if !compared.names_a_signature(named) {
            return Ok(IconsSettled::NotAlike);
        }
        if !compared.has_icons() {
            if self.ledger.scan_time_spent() {
                return self.icons_out_of_time();
            }
            let measured = self.measured_icons(bytes)?;
            if self.ledger.scan_time_spent() {
                return self.icons_out_of_time();
            }
            compared.set_icons(measured);
        }
        match compared.any_alike(named, &self.ledger.shared_work()) {
            Ok(true) => Ok(IconsSettled::Event(then.into_event())),
            Ok(false) => Ok(IconsSettled::NotAlike),
            Err(InputError::WorkSpent) => self.icons_out_of_time(),
            Err(failure) => Err(failure.into()),
        }
    }

    fn icons_out_of_time(&mut self) -> Result<IconsSettled, ScanFailure> {
        self.record_the_limit(Limit::ScanTime);
        Ok(match self.alert_the_limit(Limit::ScanTime)? {
            Flow::Continue => IconsSettled::NotAlike,
            Flow::Abort => IconsSettled::Aborted,
        })
    }

    fn icon_signatures(&self) -> Result<IconGroups, ScanFailure> {
        let switched_on = self
            .image
            .engine_features()?
            .is_some_and(|features| features.contains(EngineFeature::ExecutableIcons));
        Ok(match self.image.icon_groups()? {
            Some(signatures) if switched_on => signatures,
            Some(_) | None => IconGroups::default(),
        })
    }

    fn measured_icons(
        &mut self,
        bytes: &dyn ObjectBytes,
    ) -> Result<Vec<MeasuredIcon>, ScanFailure> {
        let work = self.ledger.shared_work();
        let measured =
            executable_icons(bytes, &work, self.settings.limits.most_icon_group_entries)?;
        if measured.icon_entry_limit_reached {
            self.limit_reached_silently(Limit::IconGroupEntries);
        }
        Ok(measured.icons)
    }

    fn stopped_by_the_scan_time_limit(
        &mut self,
        found_before: Vec<PatternDetection>,
    ) -> Result<PassEnd, ScanFailure> {
        for detection in found_before {
            if self.alert(detection.name, detection.indicator)? == Flow::Abort {
                self.record_the_limit(Limit::ScanTime);
                return Ok(PassEnd::Aborted);
            }
        }
        self.limit_reached(Limit::ScanTime)?;
        Ok(PassEnd::Aborted)
    }

    fn pattern_request<'q>(
        &self,
        selection: GroupSelection,
        length: u64,
        context: ObjectContext<'q>,
    ) -> PatternRequest<'q>
    where
        's: 'q,
    {
        PatternRequest {
            selection,
            settings: PatternSettings {
                bounds: &self.settings.limits.matching,
                potentially_unwanted: self.settings.potentially_unwanted,
                unwanted_categories: self.settings.unwanted_categories,
                every_match: self.settings.matching == Matching::EveryMatch,
                largest_object_for_regular_expressions: self
                    .settings
                    .largest_object_for_regular_expressions,
                most_files: self.settings.limits.most_files,
            },
            object_length: length,
            context,
            image_fuzzy_hash: if picture_kind_switch(selection.kind()).is_some() {
                self.current().picture_fingerprint
            } else {
                None
            },
        }
    }

    fn alert(&mut self, name: String, indicator: Indicator) -> Result<Flow, ScanFailure> {
        let class = match indicator {
            Indicator::Weak => AlertClass::Weak,
            Indicator::Strong => AlertClass::Strong,
            Indicator::PotentiallyUnwanted if self.settings.heuristic_precedence => {
                AlertClass::Strong
            }
            Indicator::PotentiallyUnwanted => AlertClass::PotentiallyUnwanted,
        };
        let alerting = match class {
            AlertClass::Weak => None,
            AlertClass::Strong => Some(Alerting::Strong),
            AlertClass::PotentiallyUnwanted => Some(Alerting::PotentiallyUnwanted),
        };
        if self.ledger.charges_signature_trust() {
            if alerting.is_some() {
                self.end_signature_trusts_work();
                return Ok(Flow::Abort);
            }
            return Ok(Flow::Continue);
        }
        let trust_checked = alerting.map(|_| {
            self.trusted_by_a_layer_each_from_the_current_up(TrustWork::UnstoppedForADetection)
        });
        if self.observer.records_sightings() {
            self.sighted(Sight::Alert {
                name: name.clone(),
                class,
                trusted: trust_checked
                    .as_ref()
                    .and_then(|checked| checked.as_ref().ok())
                    .copied(),
            });
        }
        let trusted = trust_checked.transpose()?;
        let Some(alerting) = alerting else {
            return Ok(Flow::Continue);
        };
        if trusted == Some(true) {
            return Ok(Flow::Continue);
        }
        let layer = self.current().id;
        let object = self.layers.nearest_object();
        let made = MadeOrder(self.detections_made);
        self.detections_made = self.detections_made.saturating_add(1);
        if alerting == Alerting::Strong {
            self.reported.push(Reported {
                name: name.clone(),
                layer,
                object,
                made,
            });
        }
        self.current_mut().evidence.record(Alert {
            name,
            alerting,
            layer,
            object,
            made,
        });
        let ends_the_scan =
            alerting == Alerting::Strong && self.settings.matching == Matching::FirstMatch;
        Ok(if ends_the_scan {
            Flow::Abort
        } else {
            Flow::Continue
        })
    }

    fn trust_resolved_before_the_verdict(&mut self) -> Result<(), ScanFailure> {
        let nothing_else_decides = self.layers.top_level().verdict() == Verdict::NothingFound;
        let content_left_unread = !self.not_scanned.is_empty()
            || self
                .limits
                .iter()
                .any(|event| !event.declined_trust_only && leaves_content_unread(event.limit));
        if !nothing_else_decides || !content_left_unread {
            return Ok(());
        }
        match self.trusted_by_a_layer_each_from_the_current_up(TrustWork::Charged) {
            Err(failure) if failure.is_work_spent() => {
                self.limit_reached(Limit::ScanTime)?;
                Ok(())
            }
            checked => checked.map(|_| ()),
        }
    }

    fn trusted_by_a_layer_each_from_the_current_up(
        &mut self,
        work: TrustWork,
    ) -> Result<bool, ScanFailure> {
        let image = self.image;
        let mut trusted_from = None;
        let mut levels_up = 0;
        loop {
            let read = {
                let Some(layer) = self.layers.each_from_the_current_up().nth(levels_up) else {
                    break;
                };
                let length = layer.bytes.length();
                let need = whole_object_trust_digest_need(image, length)?;
                if need.is_empty() {
                    None
                } else {
                    let digests = match work {
                        TrustWork::UnstoppedForADetection => {
                            let meter = layer.bytes.work();
                            meter.unstopped_while(|| layer.digests(need))?
                        }
                        TrustWork::Charged => layer.digests(need)?,
                    };
                    Some((length, layer.id, digests))
                }
            };
            if let Some((length, id, digests)) = read {
                if self.observer.records_sightings() {
                    let sighting = self
                        .layers
                        .sighting_from(levels_up, Sight::TrustTested(digests));
                    self.observer.sighted(sighting);
                }
                if whole_object_trust(image, length, &digests)? == Trust::Trusted {
                    trusted_from = Some(id);
                    break;
                }
            }
            levels_up = levels_up.saturating_add(1);
        }
        if let Some(highest) = trusted_from {
            self.layers.trust_each_from_the_current_up_to(highest);
        }
        Ok(trusted_from.is_some())
    }

    fn limit_reached_silently(&mut self, limit: Limit) -> Flow {
        self.record_the_limit(limit);
        Flow::Continue
    }

    fn record_the_limit(&mut self, limit: Limit) {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return;
        }
        self.limit_event_recorded(limit, false);
    }

    fn signature_trust_still_offered(&self) -> bool {
        !self.signature_trust_declined_in_this_run && !self.ledger.scan_time_spent()
    }

    fn trust_declined_for(&mut self, limit: Limit) -> Flow {
        if limit == Limit::ScanTime {
            return self.limit_reached_silently(limit);
        }
        self.signature_trust_declined_in_this_run = true;
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
        }
        self.limit_event_recorded(limit, true);
        Flow::Continue
    }

    fn limit_event_recorded(&mut self, limit: Limit, declined_trust_only: bool) {
        if self.stopped_and_not_out_of_time(limit) {
            return;
        }
        if self.observer.records_sightings() {
            self.sighted(Sight::Limit(limit));
        }
        let reached = LimitEvent {
            limit,
            layer: self.current().id,
            declined_trust_only,
        };
        if !self.limits.contains(&reached) {
            self.limits.push(reached);
        }
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
    }

    fn limit_reached(&mut self, limit: Limit) -> Result<Flow, ScanFailure> {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return Ok(Flow::Abort);
        }
        self.record_the_limit(limit);
        let flow = self.alert_the_limit(limit)?;
        Ok(match limit {
            Limit::ScanTime => Flow::Abort,
            Limit::LargestFile
            | Limit::LargestScan
            | Limit::MostFiles
            | Limit::DeepestLevel
            | Limit::LargestVbaModule
            | Limit::MostDecodedScriptBytes
            | Limit::MostProducedBytesHeld
            | Limit::SpillSpace
            | Limit::LargestDecoderHistory
            | Limit::LargestDecodedFolder
            | Limit::UndecodedCompression
            | Limit::NotBuilt
            | Limit::DamagedStructure
            | Limit::MissingVolume
            | Limit::AlternateDataStream
            | Limit::ServiceData
            | Limit::Encrypted
            | Limit::SectionHashBytesPerObjectByte
            | Limit::LargestHashedSection
            | Limit::IconGroupEntries
            | Limit::RtfObjectDataDepth
            | Limit::EmailLineFolds
            | Limit::EmailHeaderBytes
            | Limit::EmailHeaders
            | Limit::EmailMimeArguments
            | Limit::EmailMimeParts
            | Limit::LargestRegularExpressionObject
            | Limit::RegularExpressionSteps
            | Limit::RegularExpressionChoices
            | Limit::RegularExpressionStack
            | Limit::RegularExpressionInstructionsPerStep
            | Limit::WaitingCandidates
            | Limit::HeldTypeFinds
            | Limit::TypeFindsLeftOut
            | Limit::SignatureTrustMemory
            | Limit::ProgramWork
            | Limit::ProgramState
            | Limit::PictureMemory => flow,
        })
    }

    fn stopped_and_not_out_of_time(&self, limit: Limit) -> bool {
        limit == Limit::ScanTime && self.ledger.stopped_for().is_some()
    }

    fn alert_the_limit(&mut self, limit: Limit) -> Result<Flow, ScanFailure> {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return Ok(Flow::Abort);
        }
        if self.stopped_and_not_out_of_time(limit) {
            return Ok(Flow::Continue);
        }
        let Some(alert) = exceeded(limit) else {
            return Ok(Flow::Continue);
        };
        if !self.settings.alert_on_limits || self.limit_alerted {
            return Ok(Flow::Continue);
        }
        self.limit_alerted = true;
        let Some(name) = self.image.engine_alert_name(alert)? else {
            return Ok(Flow::Continue);
        };
        self.alert(name.text, name.indicator)
    }

    fn type_finds_limits_reached(&mut self, type_finds: TypeFindsHeld) {
        if type_finds.bound_reached {
            self.limit_reached_silently(Limit::HeldTypeFinds);
        }
        if type_finds.left_out {
            self.limit_reached_silently(Limit::TypeFindsLeftOut);
        }
    }

    fn typing_rules(&self) -> Result<TypingRules, ScanFailure> {
        let kinds = self.image.object_kinds()?.ok_or(TypingError::NoKinds)?;
        Ok(kinds.typing_rules())
    }

    fn kind_of_the_object(&mut self) -> Result<ObjectKind, ScanFailure> {
        let typed = self.kind_from_first_bytes()?;
        for bound in typed.backtracking_bounds_reached {
            self.limit_reached_silently(limit_of_the_bound(bound));
        }
        self.type_finds_limits_reached(typed.type_finds);
        let typed = typed.kind;
        let bytes = self.current().bytes.clone();
        let modules = self.modules;
        let mut tested = Ok(Flow::Continue);
        let refined = modules.refined_kind(typed, &bytes, &mut |entry| {
            self.entry_tested_while(ObjectKind::Untyped, &entry, &mut tested)
        });
        tested?;
        match refined {
            Ok(refined) => Ok(refined.unwrap_or(typed)),
            Err(ModuleError::Damaged { .. }) => {
                if self.ledger.charges_signature_trust() {
                    self.end_signature_trusts_work();
                }
                Ok(typed)
            }
            Err(ModuleError::Input(error)) => Err(error.into()),
            Err(ModuleError::Store(StoreError::Fault(fault))) => Err(ScanFailure::Store(fault)),
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                self.limit_reached(limit)?;
                Ok(typed)
            }
        }
    }

    fn entry_tested_while(
        &mut self,
        container: ObjectKind,
        entry: &ContainerEntry,
        tested: &mut Result<Flow, ScanFailure>,
    ) -> AfterTheEntry {
        if matches!(tested, Ok(Flow::Continue)) {
            *tested = self.container_entry(container, entry);
        }
        match tested {
            Ok(Flow::Continue) => AfterTheEntry::GoOn,
            Ok(Flow::Abort) | Err(_) => AfterTheEntry::Stop,
        }
    }

    fn kind_from_first_bytes(&mut self) -> Result<TypedFromFirstBytes, ScanFailure> {
        let work = self.ledger.work().clone();
        let bytes = &self.current().bytes;
        let prefix_length = u64::from(self.typing_rules()?.prefix_length).min(bytes.length());
        let mut first_bytes = vec![0u8; usize::try_from(prefix_length).unwrap_or(0)];
        bytes.read_at(0, &mut first_bytes)?;
        let modules = self.modules;
        Ok(kind_from_first_bytes_and_structure(
            self.image,
            &first_bytes,
            &self.settings.limits.matching,
            &work,
            &|first_bytes| modules.kind_in_binary_data(first_bytes),
        )?)
    }

    fn description(&self, kind: ObjectKind) -> Result<KindView<'m>, ScanFailure> {
        let kinds = self.image.object_kinds()?.ok_or(TypingError::NoKinds)?;
        kinds
            .describe(kind)
            .map_err(TypingError::Kinds)?
            .ok_or(ScanFailure::KindNotDescribed(kind))
    }

    fn end_signature_trusts_work(&mut self) {
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        self.ledger.end_signature_trusts_work();
    }

    fn finish_layer_after(&mut self, flow: &Result<Flow, ScanFailure>) {
        if flow.is_err() || self.ledger.scan_time_spent() {
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
        }
        self.finish_layer();
    }

    fn finish_layer(&mut self) {
        if self.ledger.asked_to_stop() {
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
        }
        let layer = self.layers.current();
        let observer = &mut self.observer;
        self.ledger.shared_work().uncharged_while(|| {
            observer.object_finished(&FinishedObject {
                layer: layer.id,
                parent: layer.parent,
                depth: layer.depth,
                kind: layer.kind,
                cacheable: !layer.do_not_cache,
                bytes: &layer.bytes,
            });
        });
    }

    fn report(self, completion: Completion) -> ScanReport {
        let top_level = self.layers.top_level();
        let verdict = match (top_level.verdict(), &completion) {
            (Verdict::NothingFound, Completion::LimitReached | Completion::Incomplete(_)) => {
                Verdict::NotWhollyScanned
            }
            (Verdict::NothingFound, Completion::Complete) if !self.not_scanned.is_empty() => {
                Verdict::NotWhollyScanned
            }
            (verdict, _) => verdict,
        };
        let mut reported = self.reported;
        let deferred = top_level
            .evidence
            .potentially_unwanted()
            .map(|alert| Reported {
                name: alert.name.clone(),
                layer: alert.layer,
                object: alert.object,
                made: alert.made,
            });
        match self.settings.matching {
            Matching::EveryMatch => reported.extend(deferred),
            Matching::FirstMatch => {
                if verdict == Verdict::PotentiallyUnwanted {
                    reported.extend(deferred.last());
                }
            }
        }
        ScanReport {
            verdict,
            reported,
            completion,
            limits: self.limits,
            facts: self.facts,
            not_scanned: self.not_scanned,
            work_spent: self.ledger.work_spent(),
            pages_opened_from_the_spill: self.kept.pages_opened_from_the_spill(),
        }
    }

    fn sighted(&mut self, sight: Sight) {
        let sighting = self.layers.sighting_from(0, sight);
        self.observer.sighted(sighting);
    }

    fn current(&self) -> &Layer<'o> {
        self.layers.current()
    }

    fn current_mut(&mut self) -> &mut Layer<'o> {
        self.layers.current_mut()
    }
}

fn shows_its_structure(
    structure: Option<Structure>,
    from: &Object<'_>,
) -> Result<bool, ScanFailure> {
    Ok(match structure {
        None => true,
        Some(Structure::ArjMainHeader) => starts_with_an_arj_main_header(from)?,
        Some(Structure::MbrPartitionTable) => holds_an_mbr_partition_table(from)?,
    })
}

fn end_of_checked_header(offset: u64, length: u64) -> u64 {
    match length.checked_sub(1) {
        Some(after_the_first_byte) => offset.saturating_add(after_the_first_byte),
        None => offset.saturating_sub(1),
    }
}

fn checked_extent(from: Object<'_>, length: u64) -> Object<'_> {
    if length == 0 {
        return from;
    }
    let within = length.min(from.length());
    from.window(0, within).unwrap_or(from)
}

const fn alerted_for(fact: Fact) -> Option<EngineAlert> {
    match fact {
        Fact::OverlappingParts => Some(EngineAlert::OverlappingParts),
        Fact::ObfuscatedNames => Some(EngineAlert::ObfuscatedNames),
        Fact::Macros(_)
        | Fact::Script(_)
        | Fact::ExecutableContent
        | Fact::Encrypted { .. }
        | Fact::DocumentAction(_)
        | Fact::ExternalLink
        | Fact::KindDisagreesWithName
        | Fact::Expansion { .. }
        | Fact::BrokenStructure { .. }
        | Fact::Unsupported(_) => None,
    }
}

const PICTURE_FINGERPRINT: &str = "picture-fingerprint";

#[derive(Clone, Copy)]
enum PictureSwitch {
    FingerprintsOnly,
    AndTheKind(EngineFeature),
}

const fn picture_kind_switch(kind: ObjectKind) -> Option<PictureSwitch> {
    match kind {
        ObjectKind::Graphics => Some(PictureSwitch::FingerprintsOnly),
        ObjectKind::Png => Some(PictureSwitch::AndTheKind(EngineFeature::OtherPng)),
        ObjectKind::Gif => Some(PictureSwitch::AndTheKind(EngineFeature::OtherGif)),
        ObjectKind::Jpeg => Some(PictureSwitch::AndTheKind(EngineFeature::OtherJpeg)),
        ObjectKind::Tiff => Some(PictureSwitch::AndTheKind(EngineFeature::OtherTiff)),
        ObjectKind::Untyped
        | ObjectKind::Text
        | ObjectKind::TextUtf8
        | ObjectKind::TextUtf16LittleEndian
        | ObjectKind::TextUtf16BigEndian
        | ObjectKind::BinaryData
        | ObjectKind::Unreadable
        | ObjectKind::WindowsExecutable
        | ObjectKind::Elf
        | ObjectKind::MachO
        | ObjectKind::MachOUniversal
        | ObjectKind::PosixTar
        | ObjectKind::OldTar
        | ObjectKind::CpioOld
        | ObjectKind::CpioOdc
        | ObjectKind::CpioNewc
        | ObjectKind::CpioCrc
        | ObjectKind::Gzip
        | ObjectKind::Zip
        | ObjectKind::Bzip2
        | ObjectKind::Rar
        | ObjectKind::Arj
        | ObjectKind::MicrosoftSzdd
        | ObjectKind::Ole2
        | ObjectKind::MicrosoftCabinet
        | ObjectKind::MicrosoftHelp
        | ObjectKind::SymbianInstaller
        | ObjectKind::ScriptEncoded
        | ObjectKind::Riff
        | ObjectKind::BinHex
        | ObjectKind::Tnef
        | ObjectKind::CryptFf
        | ObjectKind::Pdf
        | ObjectKind::Uuencoded
        | ObjectKind::Script
        | ObjectKind::HtmlUtf16
        | ObjectKind::RichText
        | ObjectKind::SevenZip
        | ObjectKind::Flash
        | ObjectKind::JavaClass
        | ObjectKind::Xar
        | ObjectKind::Xz
        | ObjectKind::OfficeOpenWord
        | ObjectKind::OfficeOpenPresentation
        | ObjectKind::OfficeOpenSpreadsheet
        | ObjectKind::ScannerMetadata
        | ObjectKind::Hangul3
        | ObjectKind::HangulOpen
        | ObjectKind::PostScript
        | ObjectKind::Egg
        | ObjectKind::OneNote
        | ObjectKind::PythonCompiled
        | ObjectKind::Lha
        | ObjectKind::AiModel
        | ObjectKind::AnyPartition
        | ObjectKind::HfsPlusPartition
        | ObjectKind::MasterBootRecord
        | ObjectKind::Html
        | ObjectKind::Mail
        | ObjectKind::SelfExtracting
        | ObjectKind::ZipSelfExtracting
        | ObjectKind::RarSelfExtracting
        | ObjectKind::SevenZipSelfExtracting
        | ObjectKind::CabinetSelfExtracting
        | ObjectKind::ArjSelfExtracting
        | ObjectKind::EggSelfExtracting
        | ObjectKind::NullsoftInstaller
        | ObjectKind::AutoIt
        | ObjectKind::InstallShieldMsi
        | ObjectKind::Iso9660
        | ObjectKind::AppleDiskImage
        | ObjectKind::GuidPartitionTable
        | ObjectKind::ApplePartitionMap
        | ObjectKind::XmlDataPackage
        | ObjectKind::XmlWord
        | ObjectKind::XmlSpreadsheet
        | ObjectKind::XmlHangul
        | ObjectKind::HangulOle2
        | ObjectKind::Mhtml
        | ObjectKind::WindowsShortcut
        | ObjectKind::Udf
        | ObjectKind::Alz
        | ObjectKind::Other
        | ObjectKind::Ignored => None,
    }
}

const fn exceeded(limit: Limit) -> Option<EngineAlert> {
    match limit {
        Limit::ScanTime => Some(EngineAlert::ScanTimeLimitExceeded),
        Limit::LargestScan => Some(EngineAlert::ScanSizeLimitExceeded),
        Limit::LargestFile => Some(EngineAlert::FileSizeLimitExceeded),
        Limit::MostFiles => Some(EngineAlert::FileCountLimitExceeded),
        Limit::DeepestLevel => Some(EngineAlert::RecursionLimitExceeded),
        Limit::LargestVbaModule
        | Limit::MostDecodedScriptBytes
        | Limit::MostProducedBytesHeld
        | Limit::SpillSpace
        | Limit::LargestDecoderHistory
        | Limit::LargestDecodedFolder
        | Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::SectionHashBytesPerObjectByte
        | Limit::LargestHashedSection
        | Limit::IconGroupEntries
        | Limit::RtfObjectDataDepth
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::LargestRegularExpressionObject
        | Limit::RegularExpressionSteps
        | Limit::RegularExpressionChoices
        | Limit::RegularExpressionStack
        | Limit::RegularExpressionInstructionsPerStep
        | Limit::WaitingCandidates
        | Limit::HeldTypeFinds
        | Limit::TypeFindsLeftOut
        | Limit::SignatureTrustMemory
        | Limit::ProgramWork
        | Limit::ProgramState
        | Limit::PictureMemory => None,
    }
}

const fn leaves_the_scan_short(limit: Limit) -> bool {
    match limit {
        Limit::SignatureTrustMemory => false,
        Limit::ScanTime
        | Limit::LargestFile
        | Limit::LargestScan
        | Limit::MostFiles
        | Limit::DeepestLevel
        | Limit::LargestVbaModule
        | Limit::MostDecodedScriptBytes
        | Limit::MostProducedBytesHeld
        | Limit::LargestDecoderHistory
        | Limit::LargestDecodedFolder
        | Limit::SectionHashBytesPerObjectByte
        | Limit::LargestHashedSection
        | Limit::IconGroupEntries
        | Limit::RtfObjectDataDepth
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::LargestRegularExpressionObject
        | Limit::RegularExpressionSteps
        | Limit::RegularExpressionChoices
        | Limit::RegularExpressionStack
        | Limit::RegularExpressionInstructionsPerStep
        | Limit::WaitingCandidates
        | Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::SpillSpace
        | Limit::HeldTypeFinds
        | Limit::TypeFindsLeftOut
        | Limit::ProgramWork
        | Limit::ProgramState
        | Limit::PictureMemory => true,
    }
}

const fn leaves_content_unread(limit: Limit) -> bool {
    match limit {
        Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::SpillSpace
        | Limit::HeldTypeFinds
        | Limit::TypeFindsLeftOut
        | Limit::ProgramWork
        | Limit::ProgramState
        | Limit::PictureMemory => true,
        Limit::ScanTime
        | Limit::LargestFile
        | Limit::LargestScan
        | Limit::MostFiles
        | Limit::DeepestLevel
        | Limit::LargestVbaModule
        | Limit::MostDecodedScriptBytes
        | Limit::MostProducedBytesHeld
        | Limit::LargestDecoderHistory
        | Limit::LargestDecodedFolder
        | Limit::SectionHashBytesPerObjectByte
        | Limit::LargestHashedSection
        | Limit::IconGroupEntries
        | Limit::RtfObjectDataDepth
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::LargestRegularExpressionObject
        | Limit::RegularExpressionSteps
        | Limit::RegularExpressionChoices
        | Limit::RegularExpressionStack
        | Limit::RegularExpressionInstructionsPerStep
        | Limit::WaitingCandidates
        | Limit::SignatureTrustMemory => false,
    }
}

const fn limit_of_the_bound(bound: BacktrackingBound) -> Limit {
    match bound {
        BacktrackingBound::Steps => Limit::RegularExpressionSteps,
        BacktrackingBound::Choices => Limit::RegularExpressionChoices,
        BacktrackingBound::Stack => Limit::RegularExpressionStack,
        BacktrackingBound::InstructionsPerStep => Limit::RegularExpressionInstructionsPerStep,
    }
}

enum TriggerAsks<'i, 'm> {
    Run(&'i IndexedProgram<'m>, &'i ProgramCode<'m>),
    RecordLeftUnrun(&'i IndexedProgram<'m>),
    Nothing,
}

enum IconsSettled {
    Event(LogicalEvent),
    NotAlike,
    Aborted,
}
