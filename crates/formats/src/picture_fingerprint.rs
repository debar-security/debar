use std::io::{self, BufRead, Read, Seek, SeekFrom};

use debar_image_decoding::{
    NoFingerprint, PictureFormat, PicturePlanes, PictureWork, Plane, Refusal, picture_fingerprint,
};
use debar_matching::{PictureCounts, SetupWork};
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ModuleError;
use crate::object::Object;
use crate::picture_plane_pages::{PicturePlane, PicturePlanePages};

const MARK_LENGTH: usize = 8;
const READ_SIZE: usize = 64 * 1024;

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
    pages: &dyn PicturePlanePages,
) -> Result<PictureFingerprint, ModuleError> {
    let work = object.work();
    let length = object.length();
    let mut reader = ObjectReader::new(object, Parsing::of(format));
    let mut planes = PlanesInPages::kept_in(pages);
    let outcome = picture_fingerprint(
        format,
        &mut reader,
        length,
        memory.map(|memory| memory.saturating_sub(as_u64(READ_SIZE))),
        |picture: PictureWork| {
            work.charge_setup_within_the_budget(SetupWork::PictureFingerprint(PictureCounts {
                decoded_pixels: picture.decoded_pixels,
                picture_pixels: picture.picture_pixels,
                rows: picture.rows,
                shrinking_terms: picture.shrinking_terms,
                kernel_evaluations: picture.kernel_evaluations,
                profile_bytes_inflated: picture.inflated_bytes,
                jpeg_blocks_scanned: picture.blocks_scanned,
                tiff_reads_handed: picture.reads_handed,
                tiff_bytes_handed: picture.bytes_handed,
                tiff_chunks_read: picture.chunks_read,
                tiff_decoders_started: picture.decoders_started,
                tiff_directory_entries: picture.directory_entries,
                tiff_clear_codes: picture.clear_codes,
                ..PictureCounts::NONE
            }))
            .map_err(ModuleError::Input)
        },
        &mut planes,
    );
    drop(planes);
    if let Some(error) = reader.first_error {
        return Err(ModuleError::Input(error));
    }
    match outcome {
        Ok(fingerprint) => Ok(PictureFingerprint::Made(fingerprint)),
        Err(NoFingerprint::Unpaid(error) | NoFingerprint::PlanesNotKept(error)) => Err(error),
        Err(NoFingerprint::Damaged) => Ok(PictureFingerprint::NotMade(WhyNoFingerprint::Damaged)),
        Err(NoFingerprint::DecoderPanicked) => Ok(PictureFingerprint::NotMade(
            WhyNoFingerprint::DecoderPanicked,
        )),
        Err(NoFingerprint::Refused(refusal)) => Ok(PictureFingerprint::NotMade(match refusal {
            Refusal::BeyondTheReferenceBound => WhyNoFingerprint::BeyondTheReferenceBound,
            Refusal::VariantNotRead => WhyNoFingerprint::VariantNotRead,
            Refusal::MemoryLimit => WhyNoFingerprint::MemoryLimit,
        })),
    }
}

struct PlanesInPages<'p> {
    pages: &'p dyn PicturePlanePages,
    first: Option<PicturePlane>,
}

impl<'p> PlanesInPages<'p> {
    const fn kept_in(pages: &'p dyn PicturePlanePages) -> Self {
        Self { pages, first: None }
    }
}

impl PicturePlanes<ModuleError> for PlanesInPages<'_> {
    fn memory_held_for(&self, plane_bytes: u64) -> u64 {
        self.pages.memory_held_for(plane_bytes)
    }

    fn planes(&mut self, lengths: &[u64]) -> Result<Vec<Plane>, ModuleError> {
        let planes = self
            .pages
            .allocate_planes(lengths)
            .map_err(ModuleError::Store)?;
        if let Some(first) = planes.first() {
            self.first.get_or_insert(*first);
        }
        Ok(planes.iter().map(|plane| Plane(plane.0)).collect())
    }

    fn read(&mut self, plane: Plane, at: u64, into: &mut [u8]) -> Result<(), ModuleError> {
        self.pages
            .read_plane(PicturePlane(plane.0), at, into)
            .map_err(ModuleError::Store)
    }

    fn write(&mut self, plane: Plane, at: u64, bytes: &[u8]) -> Result<(), ModuleError> {
        self.pages
            .write_plane(PicturePlane(plane.0), at, bytes)
            .map_err(ModuleError::Store)
    }
}

impl Drop for PlanesInPages<'_> {
    fn drop(&mut self) {
        if let Some(first) = self.first {
            self.pages.free_planes_from(first);
        }
    }
}

#[derive(Clone, Copy)]
enum Parsing {
    Png,
    Gif,
    Jpeg,
    Bmp,
    Tiff,
}

impl Parsing {
    const fn of(format: PictureFormat) -> Self {
        match format {
            PictureFormat::Gif => Self::Gif,
            PictureFormat::Jpeg => Self::Jpeg,
            PictureFormat::Bmp => Self::Bmp,
            PictureFormat::Tiff => Self::Tiff,
            PictureFormat::Png => Self::Png,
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
            Self::Jpeg => PictureCounts {
                jpeg_bytes_parsed: bytes,
                ..PictureCounts::NONE
            },
            Self::Bmp => PictureCounts {
                bmp_bytes_parsed: bytes,
                ..PictureCounts::NONE
            },
            Self::Tiff => PictureCounts {
                tiff_bytes_read: bytes,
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
            .and_then(|()| object.read_at(position, buffer));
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
