use std::io::{self, BufRead, Read, Seek, SeekFrom};

use debar_image_decoding::{
    NoFingerprint, PictureFormat, PictureWork, Refusal, picture_fingerprint,
};
use debar_matching::{ByteWork, PictureCounts, SetupWork};
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const MARK_LENGTH: usize = 8;
const READ_SIZE: usize = 64 * 1024;
const PASSES_OVER_THE_OBJECT: u64 = 2;
const READ_SIZE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureFingerprint {
    Made(u64),
    NotAPicture,
    NotMade(WhyNoFingerprint),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhyNoFingerprint {
    Damaged,
    DecoderPanicked,
    BeyondTheReferenceBound,
    VariantNotRead,
    MemoryLimit,
    NotBuilt,
}

pub fn recognised_picture(object: &Object<'_>) -> Result<Option<PictureFormat>, InputError> {
    let length = object.length();
    let mut mark = [0_u8; MARK_LENGTH];
    let readable = usize::try_from(length)
        .unwrap_or(MARK_LENGTH)
        .min(MARK_LENGTH);
    let Some(mark) = mark.get_mut(..readable) else {
        return Ok(None);
    };
    object.read_at(0, mark)?;
    Ok(PictureFormat::recognised(length, mark))
}

pub fn fingerprint_picture(
    object: &Object<'_>,
    format: PictureFormat,
    memory: Option<u64>,
) -> Result<PictureFingerprint, InputError> {
    if matches!(
        format,
        PictureFormat::Jpeg | PictureFormat::Tiff | PictureFormat::Bmp
    ) {
        return Ok(PictureFingerprint::NotMade(WhyNoFingerprint::NotBuilt));
    }
    let work = object.work();
    let length = object.length();
    let reads = length.div_ceil(READ_SIZE_BYTES).saturating_add(1);
    for _ in 0..PASSES_OVER_THE_OBJECT {
        work.charge_bytes_within_the_budget(ByteWork::Read, length)?;
        for _ in 0..reads.min(u64::from(u32::MAX)) {
            work.charge_bytes_within_the_budget(ByteWork::Read, 0)?;
        }
    }
    let mut reader = ObjectReader::new(object, Parsing::of(format));
    let outcome = picture_fingerprint(
        format,
        &mut reader,
        length,
        memory,
        |picture: PictureWork| {
            work.charge_setup_within_the_budget(SetupWork::PictureFingerprint(PictureCounts {
                decoded_pixels: picture.decoded_pixels,
                picture_pixels: picture.picture_pixels,
                rows: picture.rows,
                shrinking_terms: picture.shrinking_terms,
                kernel_evaluations: picture.kernel_evaluations,
                profile_bytes_inflated: picture.inflated_bytes,
                ..PictureCounts::NONE
            }))
        },
    );
    if let Some(error) = reader.first_error {
        return Err(error);
    }
    match outcome {
        Ok(fingerprint) => Ok(PictureFingerprint::Made(fingerprint)),
        Err(NoFingerprint::Unpaid(error)) => Err(error),
        Err(NoFingerprint::Damaged) => Ok(PictureFingerprint::NotMade(WhyNoFingerprint::Damaged)),
        Err(NoFingerprint::DecoderPanicked) => Ok(PictureFingerprint::NotMade(
            WhyNoFingerprint::DecoderPanicked,
        )),
        Err(NoFingerprint::Refused(refusal)) => Ok(PictureFingerprint::NotMade(match refusal {
            Refusal::BeyondTheReferenceBound => WhyNoFingerprint::BeyondTheReferenceBound,
            Refusal::VariantNotRead => WhyNoFingerprint::VariantNotRead,
            Refusal::MemoryLimit => WhyNoFingerprint::MemoryLimit,
            Refusal::NotBuilt => WhyNoFingerprint::NotBuilt,
        })),
    }
}

#[derive(Clone, Copy)]
enum Parsing {
    Png,
    Gif,
}

impl Parsing {
    const fn of(format: PictureFormat) -> Self {
        match format {
            PictureFormat::Gif => Self::Gif,
            PictureFormat::Png | PictureFormat::Jpeg | PictureFormat::Tiff | PictureFormat::Bmp => {
                Self::Png
            }
        }
    }

    fn counts_for(self, bytes: u64) -> PictureCounts {
        match self {
            Self::Png => PictureCounts {
                png_bytes_parsed: bytes,
                ..PictureCounts::NONE
            },
            Self::Gif => PictureCounts {
                gif_bytes_parsed: bytes,
                ..PictureCounts::NONE
            },
        }
    }
}

struct ObjectReader<'r, 'o> {
    object: &'r Object<'o>,
    parsing: Parsing,
    position: u64,
    buffer: Vec<u8>,
    buffer_start: u64,
    first_error: Option<InputError>,
}

impl<'r, 'o> ObjectReader<'r, 'o> {
    fn new(object: &'r Object<'o>, parsing: Parsing) -> Self {
        Self {
            object,
            parsing,
            position: 0,
            buffer: Vec::new(),
            buffer_start: 0,
            first_error: None,
        }
    }

    fn buffer_end(&self) -> u64 {
        self.buffer_start.saturating_add(as_u64(self.buffer.len()))
    }

    fn holds_position(&self) -> bool {
        self.position >= self.buffer_start && self.position < self.buffer_end()
    }

    fn refill(&mut self) -> io::Result<()> {
        let left = self.object.length().saturating_sub(self.position);
        let wanted = usize::try_from(left).unwrap_or(READ_SIZE).min(READ_SIZE);
        self.buffer.resize(wanted, 0);
        let object = self.object;
        let position = self.position;
        let buffer = &mut self.buffer;
        let read = object
            .work()
            .charge_setup_within_the_budget(SetupWork::PictureFingerprint(
                self.parsing.counts_for(as_u64(wanted)),
            ))
            .and_then(|()| {
                object
                    .work()
                    .uncharged_while(|| object.read_at(position, buffer))
            });
        match read {
            Ok(()) => {
                self.buffer_start = position;
                Ok(())
            }
            Err(error) => {
                self.buffer.clear();
                self.first_error.get_or_insert(error);
                Err(io::Error::other("the object could not be read"))
            }
        }
    }
}

impl Read for ObjectReader<'_, '_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let count = available.len().min(into.len());
        if let (Some(target), Some(source)) = (into.get_mut(..count), available.get(..count)) {
            target.copy_from_slice(source);
        }
        self.consume(count);
        Ok(count)
    }
}

impl BufRead for ObjectReader<'_, '_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.holds_position() {
            if self.position >= self.object.length() {
                return Ok(&[]);
            }
            self.refill()?;
        }
        let from =
            usize::try_from(self.position.saturating_sub(self.buffer_start)).unwrap_or(usize::MAX);
        Ok(self.buffer.get(from..).unwrap_or_default())
    }

    fn consume(&mut self, amount: usize) {
        self.position = self.position.saturating_add(as_u64(amount));
    }
}

impl Seek for ObjectReader<'_, '_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(back) => self.object.length().checked_add_signed(back),
            SeekFrom::Current(step) => self.position.checked_add_signed(step),
        }
        .ok_or_else(|| io::Error::other("a seek before the start of the object"))?;
        self.position = target;
        Ok(target)
    }
}

fn as_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
