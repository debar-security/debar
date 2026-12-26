use crate::caught_panics::caught;
use std::cell::RefCell;
use std::io::{self, Read, Seek, SeekFrom};

use tiff::decoder::ifd::Value;
use tiff::decoder::{Decoder, Limits};
use tiff::tags::Tag;
use tiff::{ColorType, TiffError, TiffFormatError};

use crate::fingerprint_bits::fingerprint_of;
use crate::float_conversions::{saturated_byte, saturated_wide};
use crate::jpeg_pictures::{largest_frame_declared, names_a_side_past_the_decoders_limit};
use crate::jpeg_segments::MarksCounted;
use crate::lzw_table_restarts::clear_codes_in;
use crate::pixel_colours::{grey_of_rgb, level_of_unit_float, narrowed};
use crate::shrinking::{PictureSize, ShrinkingPlan};
use crate::{
    NoFingerprint, PictureWork, REFERENCE_PICTURE_BOUND, Refusal, TermShares, allowance_after,
    held_beyond_what_a_size_counts,
};

const LITTLE_ENDIAN_MARK: [u8; 2] = *b"II";
const BIG_ENDIAN_MARK: [u8; 2] = *b"MM";
const CLASSIC_VERSION: u16 = 42;
const ENTRY_LENGTH: usize = 12;
const TAGS_THE_DECODER_READS: [u16; 17] = [
    256, 257, 258, 259, 262, 273, 277, 278, 279, 284, 317, 322, 323, 324, 325, 339, 347,
];
const ASCII_TYPE: u16 = 2;
const DECODER_VALUE_BYTES: u64 = 32;
const CONVERTED_VALUE_BYTES: u64 = 8;
const READS_OF_A_VALUE_LIST: u64 = 2;
const VALUES_IN_AN_ENTRY: u64 = 4;
const LARGEST_VALUE_LIST: u64 = REFERENCE_DECODING_BOUND / DECODER_VALUE_BYTES;
const LARGEST_TEXT_VALUE: u64 = REFERENCE_DECODING_BOUND;
const REFERENCE_DECODING_BOUND: u64 = 256 * 1024 * 1024;
const DIRECTORY_BYTES_PER_ENTRY: u64 = 64;
const READS_OF_THE_DIRECTORY: u64 = 2;
const DECODER_FIXED_BYTES: u64 = 256 * 1024;
const GROUP_4_BYTES_PER_COLUMN: u64 = 8;
const READINGS_OF_A_JPEG_CHUNK: u64 = 1;
const JPEG_DECODER_FIXED_BYTES: u64 = 256 * 1024;
const LARGEST_JPEG_SIDE: u32 = 16_384;
const LARGEST_GROUP_4_SIDE: u32 = 65_535;
const READS_PREPAID: u64 = 64;
const BYTES_PREPAID: u64 = 4 * 1024;
const SAMPLE_FORMAT_UNSIGNED: u16 = 1;
const SAMPLE_FORMAT_FLOAT: u16 = 3;
const LARGEST_UNSIGNED_BITS: u8 = 16;
const FLOAT_BITS: u8 = 32;
const PLANES_INTERLEAVED: u16 = 1;
const NO_PREDICTOR: u16 = 1;
const FLOAT_PREDICTOR: u16 = 3;
const COMPRESSION_NONE: u16 = 1;
const COMPRESSION_GROUP_4: u16 = 4;
const COMPRESSION_LZW: u16 = 5;
const COMPRESSION_JPEG: u16 = 7;
const COMPRESSIONS_WALKED_BEFORE_DECODING: [u16; 2] = [COMPRESSION_LZW, COMPRESSION_JPEG];
const COMPRESSION_DEFLATE: u16 = 8;
const COMPRESSION_OLD_DEFLATE: u16 = 32_946;
const COMPRESSIONS_STARTING_A_DECODER_EACH_CHUNK: [u16; 3] = [
    COMPRESSION_JPEG,
    COMPRESSION_DEFLATE,
    COMPRESSION_OLD_DEFLATE,
];
const JPEG_START_LENGTH: u64 = 2;
const JPEG_END_LENGTH: usize = 2;
const GROWTH_OF_THE_DECODERS_COPY: u64 = 2;

pub(crate) fn tiff_fingerprint<R: Read + Seek, E>(
    reader: R,
    object_length: u64,
    memory: Option<u64>,
    pay: impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let payer = RefCell::new(Payer { pay, refusal: None });
    let mut reader = PaidReader::new(reader, &payer);
    let directory = FirstDirectory::read(&mut reader, &payer)?;
    let directory_bytes = directory.held_bytes(object_length);
    allowance_after(memory, directory_bytes)?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|_| NoFingerprint::Damaged)?;
    let mut decoder = decoded(&payer, || Decoder::new(reader))?;
    let picture = Picture::described_by(&mut decoder, &payer)?;
    let bounds = ReferenceBounds::of(&picture)?;
    let chunk_places = if COMPRESSIONS_WALKED_BEFORE_DECODING.contains(&picture.compression) {
        Some(ChunkPlaces::declared_by(&mut decoder, &payer, &picture)?)
    } else {
        None
    };
    let mut decoder = decoder.with_limits(bounds.decoder_limits());
    let chunking = Chunking::of(&mut decoder, &payer, &picture)?;
    let plan = ShrinkingPlan::new(picture.size, true);
    let held_bytes = directory_bytes.saturating_add(chunking.held_bytes(&picture, &plan, memory));
    allowance_after(memory, held_bytes)?;
    payer.borrow_mut().pay(PictureWork {
        kernel_evaluations: plan.kernel_evaluations(),
        ..PictureWork::NONE
    })?;
    let mut streaming = Streaming {
        decoder,
        payer: &payer,
        picture: &picture,
        bounds: &bounds,
        chunking: &chunking,
        chunk_places,
        memory,
        held_bytes,
        object_length,
        terms: TermShares::over_rows(plan.weighted_terms(), picture.size.height),
        shrinking: plan.start(),
        chunk: Vec::new(),
        band: Vec::new(),
        grey: vec![0; usize_of(u64::from(picture.size.width))],
    };
    streaming.every_row()?;
    let shrunken = streaming.shrinking.finish();
    Ok(fingerprint_of(&shrunken))
}

struct Payer<P, E> {
    pay: P,
    refusal: Option<E>,
}

impl<P: FnMut(PictureWork) -> Result<(), E>, E> Payer<P, E> {
    fn pay(&mut self, work: PictureWork) -> Result<(), NoFingerprint<E>> {
        if let Some(refusal) = self.refusal.take() {
            return Err(NoFingerprint::Unpaid(refusal));
        }
        (self.pay)(work).map_err(NoFingerprint::Unpaid)
    }

    fn outcome_of(&mut self, error: &TiffError) -> NoFingerprint<E> {
        self.refusal
            .take()
            .map_or_else(|| cause_of(error), NoFingerprint::Unpaid)
    }

    fn refused_meanwhile(&mut self) -> Result<(), NoFingerprint<E>> {
        self.refusal
            .take()
            .map_or(Ok(()), |refusal| Err(NoFingerprint::Unpaid(refusal)))
    }
}

struct PaidReader<'p, R, P, E> {
    inner: R,
    payer: &'p RefCell<Payer<P, E>>,
    reads_prepaid: u64,
    bytes_prepaid: u64,
}

impl<'p, R, P, E> PaidReader<'p, R, P, E> {
    const fn new(inner: R, payer: &'p RefCell<Payer<P, E>>) -> Self {
        Self {
            inner,
            payer,
            reads_prepaid: 0,
            bytes_prepaid: 0,
        }
    }
}

impl<R: Read, P: FnMut(PictureWork) -> Result<(), E>, E> Read for PaidReader<'_, R, P, E> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let handed = self.inner.read(into)?;
        let bytes = u64::try_from(handed).unwrap_or(u64::MAX);
        if self.reads_prepaid == 0 || self.bytes_prepaid < bytes {
            let prepaid = PictureWork {
                reads_handed: READS_PREPAID,
                bytes_handed: bytes.max(BYTES_PREPAID),
                ..PictureWork::NONE
            };
            let mut payer = self
                .payer
                .try_borrow_mut()
                .map_err(|_| io::Error::other("the picture's work is being paid elsewhere"))?;
            if let Err(refusal) = (payer.pay)(prepaid) {
                payer.refusal.get_or_insert(refusal);
                return Err(io::Error::other(
                    "the scan time left cannot pay for the picture",
                ));
            }
            self.reads_prepaid = self.reads_prepaid.saturating_add(prepaid.reads_handed);
            self.bytes_prepaid = self.bytes_prepaid.saturating_add(prepaid.bytes_handed);
        }
        self.reads_prepaid = self.reads_prepaid.saturating_sub(1);
        self.bytes_prepaid = self.bytes_prepaid.saturating_sub(bytes);
        Ok(handed)
    }
}

impl<R: Seek, P, E> Seek for PaidReader<'_, R, P, E> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

fn decoded<T, P: FnMut(PictureWork) -> Result<(), E>, E>(
    payer: &RefCell<Payer<P, E>>,
    call: impl FnOnce() -> Result<T, TiffError>,
) -> Result<T, NoFingerprint<E>> {
    match caught(call) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(payer.borrow_mut().outcome_of(&error)),
        Err(_) => {
            payer.borrow_mut().refused_meanwhile()?;
            Err(NoFingerprint::DecoderPanicked)
        }
    }
}

fn cause_of<E>(error: &TiffError) -> NoFingerprint<E> {
    match error {
        TiffError::UnsupportedError(_) => NoFingerprint::Refused(Refusal::VariantNotRead),
        TiffError::LimitsExceeded => NoFingerprint::Refused(Refusal::BeyondTheReferenceBound),
        TiffError::FormatError(TiffFormatError::CompressedDataCorrupt(message))
            if names_a_side_past_the_decoders_limit(message) =>
        {
            NoFingerprint::Refused(Refusal::BeyondTheReferenceBound)
        }
        TiffError::FormatError(_)
        | TiffError::IoError(_)
        | TiffError::IntSizeError
        | TiffError::UsageError(_) => NoFingerprint::Damaged,
    }
}

#[derive(Clone, Copy)]
struct DeclaredEntry {
    kind: u16,
    count: u32,
}

impl DeclaredEntry {
    const fn value_bytes(self) -> u64 {
        match self.kind {
            3 | 8 => 2,
            4 | 9 | 11 | 13 => 4,
            5 | 10 | 12 | 16..=18 => 8,
            _ => 1,
        }
    }

    fn held_bytes(self, object_length: u64) -> u64 {
        let count = u64::from(self.count);
        let in_the_entry = count.saturating_mul(self.value_bytes()) <= VALUES_IN_AN_ENTRY;
        if count <= 1 || in_the_entry {
            return 0;
        }
        if self.kind == ASCII_TYPE {
            if count > LARGEST_TEXT_VALUE {
                return 0;
            }
            let converted = if count <= object_length {
                count.saturating_mul(CONVERTED_VALUE_BYTES)
            } else {
                0
            };
            return count
                .saturating_add(converted)
                .saturating_mul(READS_OF_A_VALUE_LIST);
        }
        if count > LARGEST_VALUE_LIST {
            return 0;
        }
        count
            .saturating_mul(DECODER_VALUE_BYTES.saturating_add(CONVERTED_VALUE_BYTES))
            .saturating_mul(READS_OF_A_VALUE_LIST)
    }
}

struct FirstDirectory {
    entries: u64,
    read: [Option<DeclaredEntry>; TAGS_THE_DECODER_READS.len()],
}

impl FirstDirectory {
    fn read<R: Read + Seek, P: FnMut(PictureWork) -> Result<(), E>, E>(
        reader: &mut R,
        payer: &RefCell<Payer<P, E>>,
    ) -> Result<Self, NoFingerprint<E>> {
        let [first, second, third, fourth, offset @ ..] = read_array::<8, _, _, _>(reader, payer)?;
        let big_endian = match [first, second] {
            LITTLE_ENDIAN_MARK => false,
            BIG_ENDIAN_MARK => true,
            _ => return Err(NoFingerprint::Damaged),
        };
        let half = |bytes: [u8; 2]| {
            if big_endian {
                u16::from_be_bytes(bytes)
            } else {
                u16::from_le_bytes(bytes)
            }
        };
        let whole = |bytes: [u8; 4]| {
            if big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            }
        };
        if half([third, fourth]) != CLASSIC_VERSION {
            return Err(NoFingerprint::Damaged);
        }
        reader
            .seek(SeekFrom::Start(u64::from(whole(offset))))
            .map_err(|_| NoFingerprint::Damaged)?;
        let entries = u64::from(half(read_array(reader, payer)?));
        payer.borrow_mut().pay(PictureWork {
            directory_entries: entries.saturating_mul(READS_OF_THE_DIRECTORY),
            ..PictureWork::NONE
        })?;
        let mut read = [None; TAGS_THE_DECODER_READS.len()];
        for _ in 0..entries {
            let [tag_0, tag_1, kind_0, kind_1, count @ .., _, _, _, _] =
                read_array::<ENTRY_LENGTH, _, _, _>(reader, payer)?;
            let kind = half([kind_0, kind_1]);
            let known = matches!(kind, 1..=13 | 16..=18);
            if let (true, Some(slot)) = (
                known,
                TAGS_THE_DECODER_READS
                    .iter()
                    .position(|tag| *tag == half([tag_0, tag_1]))
                    .and_then(|position| read.get_mut(position)),
            ) {
                *slot = Some(DeclaredEntry {
                    kind,
                    count: whole(count),
                });
            }
        }
        read_array::<4, _, _, _>(reader, payer)?;
        Ok(Self { entries, read })
    }

    fn held_bytes(&self, object_length: u64) -> u64 {
        let values = self
            .read
            .iter()
            .flatten()
            .map(|entry| entry.held_bytes(object_length))
            .fold(0, u64::saturating_add);
        self.entries
            .saturating_mul(DIRECTORY_BYTES_PER_ENTRY)
            .saturating_add(values)
            .saturating_add(DECODER_FIXED_BYTES)
    }
}

fn read_array<const N: usize, R: Read, P: FnMut(PictureWork) -> Result<(), E>, E>(
    reader: &mut R,
    payer: &RefCell<Payer<P, E>>,
) -> Result<[u8; N], NoFingerprint<E>> {
    let mut bytes = [0; N];
    if reader.read_exact(&mut bytes).is_ok() {
        return Ok(bytes);
    }
    payer.borrow_mut().refused_meanwhile()?;
    Err(NoFingerprint::Damaged)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Samples {
    Grey1,
    Grey8,
    Grey16,
    Rgb8,
    Rgba8,
    Rgb16,
    Rgba16,
    Cmyk8,
    Cmyk16,
    RgbFloat,
    RgbaFloat,
}

impl Samples {
    const fn of(colour: ColorType) -> Option<Self> {
        match colour {
            ColorType::Gray(1) => Some(Self::Grey1),
            ColorType::Gray(8) => Some(Self::Grey8),
            ColorType::Gray(16) => Some(Self::Grey16),
            ColorType::RGB(8) => Some(Self::Rgb8),
            ColorType::RGBA(8) => Some(Self::Rgba8),
            ColorType::RGB(16) => Some(Self::Rgb16),
            ColorType::RGBA(16) => Some(Self::Rgba16),
            ColorType::CMYK(8) => Some(Self::Cmyk8),
            ColorType::CMYK(16) => Some(Self::Cmyk16),
            ColorType::RGB(32) => Some(Self::RgbFloat),
            ColorType::RGBA(32) => Some(Self::RgbaFloat),
            _ => None,
        }
    }

    const fn samples(self) -> u64 {
        match self {
            Self::Grey1 | Self::Grey8 | Self::Grey16 => 1,
            Self::Rgb8 | Self::Rgb16 | Self::RgbFloat => 3,
            Self::Rgba8 | Self::Rgba16 | Self::RgbaFloat | Self::Cmyk8 | Self::Cmyk16 => 4,
        }
    }

    const fn bits(self) -> u64 {
        match self {
            Self::Grey1 => 1,
            Self::Grey8 | Self::Rgb8 | Self::Rgba8 | Self::Cmyk8 => 8,
            Self::Grey16 | Self::Rgb16 | Self::Rgba16 | Self::Cmyk16 => 16,
            Self::RgbFloat | Self::RgbaFloat => 32,
        }
    }

    const fn element_bytes(self) -> u64 {
        match self.bits() {
            1 | 8 => 1,
            16 => 2,
            _ => 4,
        }
    }

    const fn reference_pixel_bytes(self) -> u64 {
        match self {
            Self::Grey1 | Self::Grey8 => 1,
            Self::Grey16 => 2,
            Self::Rgb8 | Self::Cmyk8 => 3,
            Self::Rgba8 => 4,
            Self::Rgb16 | Self::Cmyk16 => 6,
            Self::Rgba16 => 8,
            Self::RgbFloat => 12,
            Self::RgbaFloat => 16,
        }
    }

    const fn reference_held_pixel_bytes(self) -> u64 {
        match self {
            Self::Cmyk8 => 4,
            Self::Cmyk16 => 8,
            _ => self.reference_pixel_bytes(),
        }
    }

    fn row_bytes(self, columns: u64) -> u64 {
        columns
            .saturating_mul(self.samples())
            .saturating_mul(self.bits())
            .div_ceil(8)
    }

    fn grey_row(self, row: &[u8], grey: &mut [u8]) {
        if self == Self::Grey1 {
            for (column, slot) in grey.iter_mut().enumerate() {
                let byte = row.get(column / 8).copied().unwrap_or(0);
                let shift = 7_usize.saturating_sub(column % 8);
                let level = if (byte >> shift) & 1 == 1 { u8::MAX } else { 0 };
                *slot = level;
            }
            return;
        }
        let pixel_bytes = usize_of(self.samples().saturating_mul(self.element_bytes()));
        for (slot, pixel) in grey.iter_mut().zip(row.chunks_exact(pixel_bytes)) {
            *slot = self.grey_of(pixel);
        }
    }

    fn grey_of(self, pixel: &[u8]) -> u8 {
        let wide = |at: usize| {
            pixel
                .get(at.saturating_mul(2)..at.saturating_mul(2).saturating_add(2))
                .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
                .map_or(0, u16::from_ne_bytes)
        };
        let float = |at: usize| {
            pixel
                .get(at.saturating_mul(4)..at.saturating_mul(4).saturating_add(4))
                .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                .map_or(0.0, f32::from_ne_bytes)
        };
        match (self, pixel) {
            (Self::Grey8, [level, ..]) => *level,
            (Self::Rgb8 | Self::Rgba8, [red, green, blue, ..]) => grey_of_rgb(*red, *green, *blue),
            (Self::Cmyk8, [cyan, magenta, yellow, black, ..]) => {
                let kept = 1.0 - f32::from(*black) / 255.0;
                let level = |ink: u8| saturated_byte((255.0 - f32::from(ink)) * kept);
                grey_of_rgb(level(*cyan), level(*magenta), level(*yellow))
            }
            (Self::Grey16, _) => narrowed(wide(0)),
            (Self::Rgb16 | Self::Rgba16, _) => {
                grey_of_rgb(narrowed(wide(0)), narrowed(wide(1)), narrowed(wide(2)))
            }
            (Self::Cmyk16, _) => {
                let kept = 1.0 - f32::from(wide(3)) / 65535.0;
                let level = |ink: u16| narrowed(saturated_wide((65535.0 - f32::from(ink)) * kept));
                grey_of_rgb(level(wide(0)), level(wide(1)), level(wide(2)))
            }
            (Self::RgbFloat | Self::RgbaFloat, _) => grey_of_rgb(
                level_of_unit_float(float(0)),
                level_of_unit_float(float(1)),
                level_of_unit_float(float(2)),
            ),
            _ => 0,
        }
    }
}

struct Picture {
    size: PictureSize,
    samples: Samples,
    compression: u16,
    predictor: u16,
    float_samples: bool,
}

impl Picture {
    fn described_by<R: Read + Seek, P: FnMut(PictureWork) -> Result<(), E>, E>(
        decoder: &mut Decoder<R>,
        payer: &RefCell<Payer<P, E>>,
    ) -> Result<Self, NoFingerprint<E>> {
        let (width, height) = decoded(payer, || decoder.dimensions())?;
        let colour = decoded(payer, || decoder.colortype())?;
        let formats = decoded(payer, || {
            decoder.find_tag_unsigned_vec::<u16>(Tag::SampleFormat)
        })?;
        for format in formats.iter().flatten() {
            refuse_a_sample_format_not_read(*format, colour)?;
        }
        let planes = match caught(|| decoder.find_tag(Tag::PlanarConfiguration)) {
            Ok(Ok(Some(value))) => value.into_u16().unwrap_or(0),
            Ok(_) => 0,
            Err(_) => return Err(NoFingerprint::DecoderPanicked),
        };
        payer.borrow_mut().refused_meanwhile()?;
        if planes > PLANES_INTERLEAVED {
            return Err(NoFingerprint::Refused(Refusal::VariantNotRead));
        }
        let samples = Samples::of(colour).ok_or(NoFingerprint::Refused(Refusal::VariantNotRead))?;
        let compression = small_tag(decoder, payer, Tag::Compression)?.unwrap_or(COMPRESSION_NONE);
        let predictor = small_tag(decoder, payer, Tag::Predictor)?.unwrap_or(NO_PREDICTOR);
        Ok(Self {
            size: PictureSize { width, height },
            samples,
            compression,
            predictor,
            float_samples: formats.is_some_and(|formats| formats.contains(&SAMPLE_FORMAT_FLOAT)),
        })
    }

    fn refused_before_a_chunk_is_read(&self, byte_count: u64, bounds: &ReferenceBounds) -> bool {
        let predicted_one_bit = self.samples == Samples::Grey1 && self.predictor != NO_PREDICTOR;
        let float_predictor_on_integers = self.predictor == FLOAT_PREDICTOR && !self.float_samples;
        predicted_one_bit || float_predictor_on_integers || byte_count > bounds.intermediate
    }
}

fn small_tag<R: Read + Seek, P: FnMut(PictureWork) -> Result<(), E>, E>(
    decoder: &mut Decoder<R>,
    payer: &RefCell<Payer<P, E>>,
    tag: Tag,
) -> Result<Option<u16>, NoFingerprint<E>> {
    decoded(payer, || {
        decoder.find_tag(tag)?.map(Value::into_u16).transpose()
    })
}

fn refuse_a_sample_format_not_read<E>(
    format: u16,
    colour: ColorType,
) -> Result<(), NoFingerprint<E>> {
    let (ColorType::CMYK(bits)
    | ColorType::Gray(bits)
    | ColorType::RGB(bits)
    | ColorType::RGBA(bits)
    | ColorType::GrayA(bits)) = colour
    else {
        return Err(NoFingerprint::Refused(Refusal::VariantNotRead));
    };
    match format {
        SAMPLE_FORMAT_UNSIGNED if bits <= LARGEST_UNSIGNED_BITS => Ok(()),
        SAMPLE_FORMAT_FLOAT if bits == FLOAT_BITS => Ok(()),
        _ => Err(NoFingerprint::Refused(Refusal::VariantNotRead)),
    }
}

struct ReferenceBounds {
    decoding: u64,
    intermediate: u64,
}

impl ReferenceBounds {
    fn of<E>(picture: &Picture) -> Result<Self, NoFingerprint<E>> {
        let beyond = NoFingerprint::Refused(Refusal::BeyondTheReferenceBound);
        let pixels = picture.size.pixels();
        let reserved = pixels.saturating_mul(picture.samples.reference_pixel_bytes());
        let left = REFERENCE_PICTURE_BOUND
            .checked_sub(reserved)
            .ok_or(beyond)?;
        let intermediate = left
            .saturating_sub(pixels.saturating_mul(picture.samples.reference_held_pixel_bytes()));
        let decoding = left.saturating_sub(intermediate);
        let row_elements = if picture.samples == Samples::Grey1 {
            u64::from(picture.size.width).div_ceil(8)
        } else {
            u64::from(picture.size.width)
        };
        let elements = row_elements
            .checked_mul(u64::from(picture.size.height))
            .and_then(|elements| elements.checked_mul(picture.samples.samples()))
            .ok_or(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound))?;
        let elements_held = decoding
            .checked_div(picture.samples.element_bytes())
            .unwrap_or(0);
        if elements > elements_held {
            return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
        }
        Ok(Self {
            decoding,
            intermediate,
        })
    }

    fn decoder_limits(&self) -> Limits {
        let mut limits = Limits::default();
        limits.decoding_buffer_size = usize_of(self.decoding);
        limits.intermediate_buffer_size = usize_of(self.intermediate);
        limits.ifd_value_size = usize_of(self.intermediate);
        limits
    }
}

struct ChunkPlaces {
    offsets: Vec<u64>,
    byte_counts: Vec<u64>,
    jpeg_tables: Option<Vec<u8>>,
}

impl ChunkPlaces {
    fn declared_by<R: Read + Seek, P: FnMut(PictureWork) -> Result<(), E>, E>(
        decoder: &mut Decoder<R>,
        payer: &RefCell<Payer<P, E>>,
        picture: &Picture,
    ) -> Result<Self, NoFingerprint<E>> {
        let tiled = decoded(payer, || decoder.find_tag(Tag::TileOffsets))?.is_some();
        let (offsets_tag, byte_counts_tag) = if tiled {
            (Tag::TileOffsets, Tag::TileByteCounts)
        } else {
            (Tag::StripOffsets, Tag::StripByteCounts)
        };
        let offsets = decoded(payer, || decoder.get_tag_u64_vec(offsets_tag))?;
        let byte_counts = decoded(payer, || decoder.get_tag_u64_vec(byte_counts_tag))?;
        let jpeg_tables = if picture.compression == COMPRESSION_JPEG {
            decoded(payer, || {
                decoder
                    .find_tag(Tag::JPEGTables)?
                    .map(Value::into_u8_vec)
                    .transpose()
            })?
        } else {
            None
        };
        Ok(Self {
            offsets,
            byte_counts,
            jpeg_tables,
        })
    }

    fn of_chunk(&self, index: u32) -> Option<(u64, u64)> {
        let position = usize_of(u64::from(index));
        Some((
            self.offsets.get(position).copied()?,
            self.byte_counts.get(position).copied()?,
        ))
    }
}

struct Chunking {
    columns: u32,
    rows: u32,
    across: u32,
    down: u32,
    tiled: bool,
}

impl Chunking {
    fn of<R: Read + Seek, P: FnMut(PictureWork) -> Result<(), E>, E>(
        decoder: &mut Decoder<R>,
        payer: &RefCell<Payer<P, E>>,
        picture: &Picture,
    ) -> Result<Self, NoFingerprint<E>> {
        let tiled =
            decoded(payer, || Ok(decoder.get_chunk_type()))? == tiff::decoder::ChunkType::Tile;
        let (columns, rows) = decoded(payer, || Ok(decoder.chunk_dimensions()))?;
        let width = picture.size.width;
        let height = picture.size.height;
        let cropped_columns = columns.min(width).max(1);
        let across = width
            .saturating_sub(1)
            .checked_div(cropped_columns)
            .unwrap_or(0)
            .saturating_add(1);
        let row_bits = u64::from(cropped_columns)
            .saturating_mul(picture.samples.bits())
            .saturating_mul(picture.samples.samples());
        if across > 1 && row_bits % 8 != 0 {
            return Err(NoFingerprint::Refused(Refusal::VariantNotRead));
        }
        let down = height
            .saturating_sub(1)
            .checked_div(rows.max(1))
            .unwrap_or(0)
            .saturating_add(1);
        Ok(Self {
            columns,
            rows,
            across,
            down,
            tiled,
        })
    }

    fn cropped_columns(&self, picture: &Picture) -> u64 {
        u64::from(self.columns.min(picture.size.width))
    }

    fn cropped_rows(&self, picture: &Picture) -> u64 {
        u64::from(self.rows.min(picture.size.height))
    }

    fn held_bytes(&self, picture: &Picture, plan: &ShrinkingPlan, memory: Option<u64>) -> u64 {
        let samples = picture.samples;
        let chunk = samples
            .row_bytes(self.cropped_columns(picture))
            .saturating_mul(self.cropped_rows(picture));
        let band = if self.tiled {
            samples
                .row_bytes(u64::from(picture.size.width))
                .saturating_mul(self.cropped_rows(picture))
        } else {
            0
        };
        let padded_row = if self.tiled && picture.predictor == FLOAT_PREDICTOR {
            samples.row_bytes(u64::from(self.columns))
        } else {
            0
        };
        let group_4_lines = if picture.compression == COMPRESSION_GROUP_4 {
            u64::from(self.columns).saturating_mul(GROUP_4_BYTES_PER_COLUMN)
        } else {
            0
        };
        plan.working_bytes(memory)
            .saturating_add(chunk)
            .saturating_add(band)
            .saturating_add(padded_row)
            .saturating_add(group_4_lines)
            .saturating_add(u64::from(picture.size.width))
            .saturating_add(DECODER_FIXED_BYTES)
    }
}

struct Streaming<'s, R: Read + Seek, P, E> {
    decoder: Decoder<R>,
    payer: &'s RefCell<Payer<P, E>>,
    picture: &'s Picture,
    bounds: &'s ReferenceBounds,
    chunking: &'s Chunking,
    chunk_places: Option<ChunkPlaces>,
    memory: Option<u64>,
    held_bytes: u64,
    object_length: u64,
    terms: TermShares,
    shrinking: crate::shrinking::Shrinking,
    chunk: Vec<u8>,
    band: Vec<u8>,
    grey: Vec<u8>,
}

impl<R: Read + Seek, P: FnMut(PictureWork) -> Result<(), E>, E> Streaming<'_, R, P, E> {
    fn every_row(&mut self) -> Result<(), NoFingerprint<E>> {
        for chunk_row in 0..self.chunking.down {
            if self.chunking.tiled {
                self.tile_row(chunk_row)?;
            } else {
                let (_, rows) = self.read_chunk(chunk_row)?;
                let row_bytes = self
                    .picture
                    .samples
                    .row_bytes(u64::from(self.picture.size.width));
                let chunk = std::mem::take(&mut self.chunk);
                let outcome = self.take_rows(&chunk, row_bytes, rows);
                self.chunk = chunk;
                outcome?;
            }
        }
        let rest = self.terms.rest();
        self.payer.borrow_mut().pay(PictureWork {
            shrinking_terms: rest,
            ..PictureWork::NONE
        })
    }

    fn tile_row(&mut self, chunk_row: u32) -> Result<(), NoFingerprint<E>> {
        let samples = self.picture.samples;
        let band_row_bytes = samples.row_bytes(u64::from(self.picture.size.width));
        let tile_row_bytes = samples.row_bytes(self.chunking.cropped_columns(self.picture));
        let mut band_rows = 0;
        for across in 0..self.chunking.across {
            let index = chunk_row
                .saturating_mul(self.chunking.across)
                .saturating_add(across);
            let (columns, rows) = self.read_chunk(index)?;
            band_rows = rows;
            let data_row_bytes = samples.row_bytes(u64::from(columns));
            let wanted = usize_of(band_row_bytes.saturating_mul(u64::from(rows)));
            sized_exactly(&mut self.band, wanted);
            let left = u64::from(across).saturating_mul(tile_row_bytes);
            for row in 0..u64::from(rows) {
                let from = row.saturating_mul(data_row_bytes);
                let to = row.saturating_mul(band_row_bytes).saturating_add(left);
                if let (Some(source), Some(target)) = (
                    self.chunk
                        .get(usize_of(from)..usize_of(from.saturating_add(data_row_bytes))),
                    self.band
                        .get_mut(usize_of(to)..usize_of(to.saturating_add(data_row_bytes))),
                ) {
                    target.copy_from_slice(source);
                }
            }
        }
        let band = std::mem::take(&mut self.band);
        let outcome = self.take_rows(&band, band_row_bytes, band_rows);
        self.band = band;
        outcome
    }

    fn take_rows(
        &mut self,
        bytes: &[u8],
        row_bytes: u64,
        rows: u32,
    ) -> Result<(), NoFingerprint<E>> {
        for row in 0..u64::from(rows) {
            let share = self.terms.next_row();
            self.payer.borrow_mut().pay(PictureWork {
                picture_pixels: u64::from(self.picture.size.width),
                rows: 1,
                shrinking_terms: share,
                ..PictureWork::NONE
            })?;
            let from = row.saturating_mul(row_bytes);
            let pixels = bytes
                .get(usize_of(from)..usize_of(from.saturating_add(row_bytes)))
                .unwrap_or_default();
            self.picture.samples.grey_row(pixels, &mut self.grey);
            self.shrinking.take_row(&self.grey);
        }
        Ok(())
    }

    fn read_chunk(&mut self, index: u32) -> Result<(u32, u32), NoFingerprint<E>> {
        let decoder = &mut self.decoder;
        let (columns, rows) = decoded(self.payer, || Ok(decoder.chunk_data_dimensions(index)))?;
        let full_columns = if self.chunking.tiled {
            u64::from(self.chunking.columns)
        } else {
            u64::from(self.picture.size.width)
        };
        self.payer.borrow_mut().pay(PictureWork {
            decoded_pixels: full_columns.saturating_mul(u64::from(rows)),
            chunks_read: 1,
            decoders_started: u64::from(
                COMPRESSIONS_STARTING_A_DECODER_EACH_CHUNK.contains(&self.picture.compression),
            ),
            ..PictureWork::NONE
        })?;
        self.bound_the_decoder_for(index)?;
        let bytes = self
            .picture
            .samples
            .row_bytes(u64::from(columns))
            .saturating_mul(u64::from(rows));
        sized_exactly(&mut self.chunk, usize_of(bytes));
        let decoder = &mut self.decoder;
        let chunk = &mut self.chunk;
        decoded(self.payer, || decoder.read_chunk_bytes(index, chunk))?;
        Ok((columns, rows))
    }

    fn bound_the_decoder_for(&mut self, index: u32) -> Result<(), NoFingerprint<E>> {
        match self.picture.compression {
            COMPRESSION_GROUP_4
                if self.chunking.columns > LARGEST_GROUP_4_SIDE
                    || self.chunking.rows > LARGEST_GROUP_4_SIDE =>
            {
                Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound))
            }
            COMPRESSION_JPEG => self.bound_a_jpeg_chunk(index),
            COMPRESSION_LZW => self.charge_the_lzw_table_restarts(index),
            _ => Ok(()),
        }
    }

    fn charge_the_lzw_table_restarts(&mut self, index: u32) -> Result<(), NoFingerprint<E>> {
        let Some((offset, byte_count)) = self
            .chunk_places
            .as_ref()
            .and_then(|places| places.of_chunk(index))
        else {
            return Ok(());
        };
        if self
            .picture
            .refused_before_a_chunk_is_read(byte_count, self.bounds)
        {
            return Ok(());
        }
        let reader = self.decoder.inner();
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|_| NoFingerprint::Damaged)?;
        let walked = clear_codes_in(reader.by_ref().take(byte_count));
        self.payer.borrow_mut().refused_meanwhile()?;
        let clear_codes = walked.map_err(|_| NoFingerprint::Damaged)?;
        self.payer.borrow_mut().pay(PictureWork {
            clear_codes,
            ..PictureWork::NONE
        })
    }

    fn bound_a_jpeg_chunk(&mut self, index: u32) -> Result<(), NoFingerprint<E>> {
        let Some(jpeg_chunks) = &self.chunk_places else {
            return Ok(());
        };
        let Some((offset, byte_count)) = jpeg_chunks.of_chunk(index) else {
            return Ok(());
        };
        if self
            .picture
            .refused_before_a_chunk_is_read(byte_count, self.bounds)
        {
            return Ok(());
        }
        let tables = jpeg_chunks.jpeg_tables.as_deref();
        let present = byte_count.min(self.object_length.saturating_sub(offset));
        if tables.is_some() && present < JPEG_START_LENGTH {
            return Ok(());
        }
        let tables_kept = tables.map_or(&[][..], |tables| {
            tables
                .get(..tables.len().saturating_sub(JPEG_END_LENGTH))
                .unwrap_or_default()
        });
        let (skipped, from_the_chunk) = if tables.is_some() {
            (JPEG_START_LENGTH, present.saturating_sub(JPEG_START_LENGTH))
        } else {
            (0, present)
        };
        let merged_length = u64::try_from(tables_kept.len())
            .unwrap_or(u64::MAX)
            .saturating_add(from_the_chunk);
        let the_decoders_copy = merged_length.saturating_mul(GROWTH_OF_THE_DECODERS_COPY);
        let held_with_the_copy = self.held_bytes.saturating_add(the_decoders_copy);
        allowance_after(self.memory, held_with_the_copy)?;
        let mut merged = Vec::new();
        merged
            .try_reserve_exact(usize_of(merged_length))
            .map_err(|_| NoFingerprint::Refused(Refusal::MemoryLimit))?;
        merged.extend_from_slice(tables_kept);
        let reader = self.decoder.inner();
        reader
            .seek(SeekFrom::Start(offset.saturating_add(skipped)))
            .map_err(|_| NoFingerprint::Damaged)?;
        let read = reader
            .by_ref()
            .take(from_the_chunk)
            .read_to_end(&mut merged);
        self.payer.borrow_mut().refused_meanwhile()?;
        read.map_err(|_| NoFingerprint::Damaged)?;
        let marks = MarksCounted::of(&merged);
        let largest = largest_frame_declared(&merged, &marks, LARGEST_JPEG_SIDE);
        drop(merged);
        self.payer
            .borrow_mut()
            .pay(marks.read_times(READINGS_OF_A_JPEG_CHUNK))?;
        let held_with_the_copy = held_with_the_copy.saturating_add(held_beyond_what_a_size_counts(
            self.memory,
            merged_length.saturating_add(marks.records_kept_bytes()),
        ));
        allowance_after(self.memory, held_with_the_copy)?;
        let Some(largest) = largest else {
            return Ok(());
        };
        let need = largest.held_bytes.saturating_add(JPEG_DECODER_FIXED_BYTES);
        allowance_after(self.memory, held_with_the_copy.saturating_add(need))?;
        self.payer.borrow_mut().pay(PictureWork {
            decoded_pixels: largest.decoded_pixels,
            blocks_scanned: largest.blocks_scanned,
            ..PictureWork::NONE
        })
    }
}

fn sized_exactly(buffer: &mut Vec<u8>, length: usize) {
    if length > buffer.capacity() {
        *buffer = vec![0; length];
    } else {
        buffer.resize(length, 0);
    }
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}
