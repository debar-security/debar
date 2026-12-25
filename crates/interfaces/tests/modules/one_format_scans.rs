use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object,
    PARTITIONS_OF_ANY_KIND, PartSource, Stage,
};
use debar_image::{
    ByteSet, EngineFeature, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    ContentNotScanned, FinishedObject, FormatModules, Limits, ObjectObserver, ScanReport,
    ScanSettings, UnprovedExtraContent, WhatWasNotScanned, scan_for_a_comparison_report,
    scan_with_modules,
};

pub struct Scanned {
    pub report: ScanReport,
    pub objects: Vec<Vec<u8>>,
}

const EVERY_VOLUME_IS_NAMED: WhatWasNotScanned = WhatWasNotScanned::Content("hfs-plus-partition");

impl Scanned {
    pub fn is_silent(&self) -> bool {
        self.named().is_empty()
    }

    pub fn times_holding(&self, bytes: &[u8]) -> usize {
        self.objects
            .iter()
            .filter(|object| *object == bytes)
            .count()
    }

    pub fn left_unscanned(&self) -> impl Iterator<Item = &ContentNotScanned> {
        self.report
            .not_scanned
            .iter()
            .filter(|left| left.what != EVERY_VOLUME_IS_NAMED)
    }

    pub fn named(&self) -> Vec<String> {
        self.left_unscanned()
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

fn settings_within(limits: &Limits) -> ScanSettings<'static> {
    ScanSettings {
        limits: *limits,
        ..ScanSettings::default()
    }
}

pub struct OneFormat {
    pub module: &'static dyn FormatModule,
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

fn image_typing_marked_files(marked: ObjectKind, switched_on: &[EngineFeature]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, &MARK, marked);
    let marked_alone = (![ObjectKind::AnyPartition, ObjectKind::HfsPlusPartition]
        .contains(&marked))
    .then_some(marked);
    for kind in marked_alone.into_iter().chain([
        ObjectKind::HfsPlusPartition,
        ObjectKind::AnyPartition,
        ObjectKind::Text,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ]) {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    if !switched_on.is_empty() {
        builder.set_engine_features(switched_on);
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

    #[allow(dead_code)]
    pub fn scanned_within(&self, file: &[u8], limits: &Limits) -> Scanned {
        self.scanned_as(self.module.kinds()[0], file, None, limits)
    }

    #[allow(dead_code)]
    pub fn scanned_typed_as(&self, kind: ObjectKind, file: &[u8]) -> Scanned {
        self.scanned_as(kind, file, None, &Limits::default())
    }

    #[allow(dead_code)]
    pub fn scanned_typed_as_forgetting(
        &self,
        kind: ObjectKind,
        file: &[u8],
        the_part: usize,
    ) -> Scanned {
        self.scanned_as(kind, file, Some(the_part), &Limits::default())
    }

    #[allow(dead_code)]
    pub fn compared_within(&self, file: &[u8], limits: &Limits) -> Scanned {
        let switched_on: Vec<_> = self
            .module
            .feature_switch()
            .map(|switch| switch.feature)
            .into_iter()
            .chain([EngineFeature::DocumentScript])
            .collect();
        let image = image_typing_marked_files(self.module.kinds()[0], &switched_on);
        let image = Image::open(&image).unwrap();
        let mut seen = FirstLevel {
            objects: Vec::new(),
        };
        let report = scan_for_a_comparison_report(
            &image,
            &file,
            &settings_within(limits),
            UnprovedExtraContent::LeftOut,
            &mut seen,
        );
        Scanned {
            report,
            objects: seen.objects,
        }
    }

    fn scanned_with(&self, file: &[u8], the_part: Option<usize>) -> Scanned {
        self.scanned_as(self.module.kinds()[0], file, the_part, &Limits::default())
    }

    fn scanned_as(
        &self,
        kind: ObjectKind,
        file: &[u8],
        the_part: Option<usize>,
        limits: &Limits,
    ) -> Scanned {
        let image = image_typing_marked_files(kind, &[]);
        let image = Image::open(&image).unwrap();
        let module = Forgetting {
            module: self.module,
            the_part,
        };
        let mut seen = FirstLevel {
            objects: Vec::new(),
        };
        let report = scan_with_modules(
            &image,
            &file,
            &settings_within(limits),
            FormatModules::new(&[&module, &PARTITIONS_OF_ANY_KIND]),
            &mut seen,
        );
        Scanned {
            report,
            objects: seen.objects,
        }
    }
}
