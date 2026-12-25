use debar_formats::{
    APPLE_DISK_IMAGES, AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput,
    Object, PARTITIONS_OF_ANY_KIND, PartSource, Stage,
};
use debar_image::{
    ByteSet, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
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

struct Forgetting {
    the_part: Option<usize>,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    to_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        APPLE_DISK_IMAGES.kinds()
    }

    fn stage(&self) -> Stage {
        APPLE_DISK_IMAGES.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        APPLE_DISK_IMAGES.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: APPLE_DISK_IMAGES.open(object, context)?,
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

fn image_knowing_disk_images() -> Vec<u8> {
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
    builder.add_type_magic(MagicTable::Files, 0, &MARK, ObjectKind::AppleDiskImage);
    for kind in [
        ObjectKind::AppleDiskImage,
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
    builder.finish().unwrap()
}

pub fn scanned(file: &[u8]) -> Scanned {
    scanned_by(&Forgetting { the_part: None }, file)
}

pub fn scanned_forgetting(file: &[u8], the_part: usize) -> Scanned {
    let the_part = Some(the_part);
    scanned_by(&Forgetting { the_part }, file)
}

fn scanned_by(module: &dyn FormatModule, file: &[u8]) -> Scanned {
    let image = image_knowing_disk_images();
    let image = Image::open(&image).unwrap();
    let mut seen = FirstLevel {
        objects: Vec::new(),
    };
    let report = scan_with_modules(
        &image,
        &file,
        &ScanSettings::default(),
        FormatModules::new(&[module, &PARTITIONS_OF_ANY_KIND]),
        &mut seen,
    );
    Scanned {
        report,
        objects: seen.objects,
    }
}
