use debar_formats::{
    AccountsForItself, AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleContext,
    ModuleError, ModuleOutput, Object, OpenedByAMarkAlone, PARTITIONS_OF_ANY_KIND, PartSource,
    Stage,
};
use debar_image::{
    ByteSet, Category, FoundAtAnOffset, Hosts, Image, ImageBuilder, KindDescription, MagicTable,
    MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature,
    Placement, RecognitionRank, SignatureGroup, TypeFinding, TypingRules,
};
use debar_platform::input::InputError;
use debar_scan::{
    FinishedObject, FormatModules, ObjectObserver, ScanReport, ScanSettings, scan_with_modules,
};

pub struct Scanned {
    pub report: ScanReport,
    pub objects: Vec<Vec<u8>>,
}

impl Scanned {
    pub fn times_holding(&self, bytes: &[u8]) -> usize {
        self.objects
            .iter()
            .filter(|object| *object == bytes)
            .count()
    }

    pub fn named(&self) -> Vec<String> {
        self.report
            .not_scanned
            .iter()
            .map(|left| format!("{:?}", left.what))
            .chain(
                self.report
                    .limits
                    .iter()
                    .map(|event| format!("{:?}", event.limit)),
            )
            .collect()
    }
}

#[allow(dead_code)]
pub const MARK: [u8; 16] = [0xda; 16];

struct FirstLevel {
    objects: Vec<Vec<u8>>,
}

impl ObjectObserver for FirstLevel {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.depth == 1 {
            let mut bytes = vec![0u8; usize::try_from(object.bytes.length()).unwrap()];
            object.bytes.read_at(0, &mut bytes).unwrap();
            self.objects.push(bytes);
        }
    }
}

pub struct OneFormat {
    pub modules: &'static [&'static dyn FormatModule],
    pub for_any_kind: &'static [&'static dyn OpenedByAMarkAlone],
    pub typed_by: (u32, &'static [u8]),
}

struct Forgetting {
    module: &'static dyn FormatModule,
    the_part: Option<usize>,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    to_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        self.module.kinds()
    }

    fn stage(&self) -> Stage {
        self.module.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.module.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: self.module.open(object, context)?,
            to_the_part: self.the_part,
        }))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        self.module.header_check(from, entries)
    }

    fn refined_kind(
        &self,
        object: &Object<'_>,
        typed_as: ObjectKind,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        self.module.refined_kind(object, typed_as, entries)
    }
}

struct ForgettingForAnyKind {
    marked: &'static dyn OpenedByAMarkAlone,
    forgetting: Forgetting,
}

impl FormatModule for ForgettingForAnyKind {
    fn kinds(&self) -> &[ObjectKind] {
        self.forgetting.kinds()
    }

    fn stage(&self) -> Stage {
        self.forgetting.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.forgetting.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        self.forgetting.open(object, context)
    }
}

impl OpenedByAMarkAlone for ForgettingForAnyKind {
    fn is_marked(&self, object: &Object<'_>) -> Result<bool, InputError> {
        self.marked.is_marked(object)
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            if !output.as_ref().is_some_and(ModuleOutput::hands_a_part_on) {
                return Ok(output);
            }
            match self.to_the_part {
                Some(0) => self.to_the_part = None,
                Some(left) => {
                    self.to_the_part = Some(left - 1);
                    return Ok(output);
                }
                None => return Ok(output),
            }
        }
    }
}

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);

fn retype_where_it_is_found(builder: &mut ImageBuilder, marked: ObjectKind, mark: &[u8], at: u32) {
    let pattern = Pattern {
        before: None,
        elements: mark
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    };
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::FromStart {
                distance: at,
                shift: 0,
            },
            report_rank: 0,
            pattern: &pattern,
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: marked,
                required: None,
            }),
        })
        .unwrap();
}

fn image_typing_marked_files(
    modules: &[&dyn FormatModule],
    (at, mark): (u32, &'static [u8]),
) -> Vec<u8> {
    let marked = modules[0].kinds()[0];
    let is_opened_where_its_mark_is_found = modules
        .iter()
        .any(|module| module.stage() == Stage::WhereItsMarkIsFound);
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, at, mark, marked);
    if is_opened_where_its_mark_is_found {
        retype_where_it_is_found(&mut builder, marked, mark, at);
    }
    for kind in [
        marked,
        ObjectKind::AnyPartition,
        ObjectKind::Text,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![GENERIC],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: is_opened_where_its_mark_is_found,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: (is_opened_where_its_mark_is_found && kind == marked)
                    .then_some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
                executable: false,
            },
        );
    }
    builder.finish().unwrap()
}

impl OneFormat {
    pub fn scanned(&self, file: &[u8]) -> Scanned {
        self.scanned_with(file, None)
    }

    pub fn scanned_forgetting(&self, file: &[u8], the_part: usize) -> Scanned {
        self.scanned_with(file, Some(the_part))
    }

    fn scanned_with(&self, file: &[u8], the_part: Option<usize>) -> Scanned {
        let image = image_typing_marked_files(self.modules, self.typed_by);
        let image = Image::open(&image).unwrap();
        let forgetting: Vec<_> = self
            .modules
            .iter()
            .map(|module| Forgetting {
                module: *module,
                the_part,
            })
            .collect();
        let mut modules: Vec<&dyn FormatModule> = vec![&PARTITIONS_OF_ANY_KIND];
        for module in &forgetting {
            modules.push(module);
        }
        let forgetting_for_any_kind: Vec<_> = self
            .for_any_kind
            .iter()
            .map(|marked| ForgettingForAnyKind {
                marked: *marked,
                forgetting: Forgetting {
                    module: *marked,
                    the_part,
                },
            })
            .collect();
        let for_any_kind: Vec<_> = forgetting_for_any_kind
            .iter()
            .map(|marked| -> &dyn OpenedByAMarkAlone { marked })
            .collect();
        let mut seen = FirstLevel {
            objects: Vec::new(),
        };
        let report = scan_with_modules(
            &image,
            &file,
            &ScanSettings::default(),
            FormatModules::new(&modules).with_those_for_any_kind(&for_any_kind),
            &mut seen,
        );
        Scanned {
            report,
            objects: seen.objects,
        }
    }
}
