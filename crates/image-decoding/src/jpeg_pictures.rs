use crate::caught_panics::caught;
use std::io::Read;

use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;
use zune_jpeg::errors::DecodeErrors;

use crate::fingerprint_bits::fingerprint_of;
use crate::jpeg_frames::{JpegFrame, Stopped};
use crate::picture_planes::PicturePlanes;
use crate::pixel_colours::{PixelLayout, grey_in_place, grey_row};
use crate::shrinking::{PictureSize, ShrinkingPlan};
use crate::{NoFingerprint, PictureWork, REFERENCE_PICTURE_BOUND, Refusal, allowance_after, paid};

const MOST_COMPONENTS: u64 = 4;
const BLOCK_SIDE: u64 = 8;
const LARGEST_PADDING: u64 = 31;
const COEFFICIENT_BYTES: u64 = 2;
const ROW_BUFFER_BYTES_PER_PADDED_COLUMN: u64 = 256;
const HELD_COPIES_OF_THE_OBJECT: u64 = 3;
const DECODER_FIXED_BYTES: u64 = 256 * 1024;
const SCAN_MARK: [u8; 2] = [0xff, 0xda];
const SCAN_MARKER: u8 = 0xda;
const PROGRESSIVE_FRAME_MARK: [u8; 2] = [0xff, 0xc2];
const SCAN_HEADER_FIXED_LENGTH: usize = 6;
const MOST_COMPONENTS_IN_A_SCAN: u8 = 4;
const RESTART_INTERVAL_MARK: [u8; 4] = [0xff, 0xdd, 0x00, 0x04];
const MARK_BYTE: u8 = 0xff;
const RESTART_MARKS: std::ops::RangeInclusive<u8> = 0xd0..=0xd7;
const FINISHING_PASSES: u64 = 1;
const MOST_PROGRESSIVE_SCANS_DECODED: u64 = 101;
const MOST_BLOCK_ROWS_IN_A_UNIT: u64 = 4;
const MOST_BLOCKS_OF_A_COMPONENT_IN_A_UNIT: u64 = 16;
const MOST_BLOCKS_DECODED_FROM_A_BYTE: u64 = 4;
const PRECISION_READ: u8 = 8;
const SEGMENT_HEAD_LENGTH: usize = 4;
const FRAME_FIELDS_LENGTH: usize = 10;
const ARITHMETIC_CONDITIONING_MARKER: u8 = 0xcc;
const SIDE_PAST_THE_DECODERS_LIMIT: [&str; 2] =
    ["greater than width limit", "greater than height limit"];

pub(crate) fn jpeg_fingerprint<R: Read, E>(
    reader: R,
    object_length: u64,
    memory: Option<u64>,
    mut pay: impl FnMut(PictureWork) -> Result<(), E>,
    planes: &mut impl PicturePlanes<E>,
) -> Result<u64, NoFingerprint<E>> {
    let held_object = object_length.saturating_mul(HELD_COPIES_OF_THE_OBJECT);
    allowance_after(memory, held_object.saturating_add(DECODER_FIXED_BYTES))?;
    let mut object = Vec::new();
    object
        .try_reserve_exact(usize_of(object_length))
        .map_err(|_| NoFingerprint::Refused(Refusal::MemoryLimit))?;
    reader
        .take(object_length)
        .read_to_end(&mut object)
        .map_err(|_| NoFingerprint::Damaged)?;

    let header = Header::read(&object)?;
    let picture_bytes = header
        .frame
        .size
        .pixels()
        .checked_mul(header.layout_bytes())
        .ok_or(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound))?;
    if picture_bytes > REFERENCE_PICTURE_BOUND {
        return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
    }

    if let Some(frame) = JpegFrame::of(&object).filter(|frame| header.is_read_alike_by(frame)) {
        return fingerprint_by_mcu_rows(&object, &header, frame, memory, held_object, pay, planes);
    }

    let plan = ShrinkingPlan::new(header.frame.size, false);
    let need = header
        .frame
        .decoder_bytes()
        .saturating_add(picture_bytes)
        .saturating_add(held_object)
        .saturating_add(shrinking_beyond_the_grey_plane(&plan, header.frame.size))
        .saturating_add(DECODER_FIXED_BYTES);
    allowance_after(memory, need)?;
    paid(&mut pay, header.work(&object, &plan))?;

    let mut picture = vec![0_u8; usize_of(picture_bytes)];
    let options = decoder_options().jpeg_set_out_colorspace(header.output);
    within_the_decoder(|| {
        JpegDecoder::new_with_options(ZCursor::new(object.as_slice()), options)
            .decode_into(&mut picture)
    })?
    .map_err(|error| refusal_of(&error, &object))?;
    drop(object);
    let plane = grey_in_place(header.layout, picture);
    Ok(fingerprint_of(&plan.shrink_held_picture(plane)))
}

fn fingerprint_by_mcu_rows<E>(
    object: &[u8],
    header: &Header,
    frame: JpegFrame,
    memory: Option<u64>,
    held_object: u64,
    mut pay: impl FnMut(PictureWork) -> Result<(), E>,
    planes: &mut impl PicturePlanes<E>,
) -> Result<u64, NoFingerprint<E>> {
    let size = header.frame.size;
    let plan = ShrinkingPlan::new(size, true);
    let grey_row_bytes = u64::from(size.width);
    let need = frame
        .held_bytes()
        .saturating_add(planes.memory_held_for(frame.plane_bytes()))
        .saturating_add(grey_row_bytes)
        .saturating_add(held_object)
        .saturating_add(plan.working_bytes())
        .saturating_add(DECODER_FIXED_BYTES);
    allowance_after(memory, need)?;
    paid(&mut pay, header.work(object, &plan))?;

    let layout = frame.output();
    let mut grey = vec![0_u8; usize_of(grey_row_bytes)];
    let mut shrinking = plan.start();
    frame
        .decode(object, planes, |row| {
            grey_row(layout, row, &mut grey);
            shrinking.take_row(&grey);
        })
        .map_err(|stopped| match stopped {
            Stopped::Damaged => refusal_of_a_damaged_picture(object),
            Stopped::PlanesNotKept(error) => NoFingerprint::PlanesNotKept(error),
        })?;
    Ok(fingerprint_of(&shrinking.finish()))
}

pub(crate) struct FrameBound {
    pub(crate) decoded_pixels: u64,
    pub(crate) held_bytes: u64,
    pub(crate) blocks_scanned: u64,
}

pub(crate) fn largest_frame_declared(object: &[u8], largest_side: u32) -> Option<FrameBound> {
    let scans = ScansDeclared::of(object);
    let frames = object
        .windows(FRAME_FIELDS_LENGTH)
        .filter_map(Frame::declared_in)
        .filter(|frame| frame.size.width <= largest_side && frame.size.height <= largest_side);
    let bounds = frames.map(|frame| FrameBound {
        decoded_pixels: frame.size.pixels(),
        held_bytes: frame
            .decoder_bytes()
            .saturating_add(frame.size.pixels().saturating_mul(frame.components)),
        blocks_scanned: frame.blocks_scanned(&scans),
    });
    bounds.reduce(|largest, bound| FrameBound {
        decoded_pixels: largest.decoded_pixels.max(bound.decoded_pixels),
        held_bytes: largest.held_bytes.max(bound.held_bytes),
        blocks_scanned: largest.blocks_scanned.max(bound.blocks_scanned),
    })
}

struct Frame {
    size: PictureSize,
    components: u64,
    coefficients: CoefficientsHeld,
}

#[derive(Clone, Copy)]
enum CoefficientsHeld {
    ForEveryBlock,
    ForOneUnitRow,
}

impl Frame {
    fn declared_in(fields: &[u8]) -> Option<Self> {
        let [
            MARK_BYTE,
            marker,
            _,
            _,
            precision,
            height_high,
            height_low,
            width_high,
            width_low,
            components,
        ] = *fields
        else {
            return None;
        };
        let size = PictureSize {
            width: u32::from(u16::from_be_bytes([width_high, width_low])),
            height: u32::from(u16::from_be_bytes([height_high, height_low])),
        };
        let decodable = FrameMarker::of(marker).declares_a_frame()
            && marker != ARITHMETIC_CONDITIONING_MARKER
            && precision == PRECISION_READ
            && size.width > 0
            && size.height > 0
            && components > 0;
        decodable.then_some(Self {
            size,
            components: u64::from(components),
            coefficients: CoefficientsHeld::ForEveryBlock,
        })
    }
}

struct Header {
    frame: Frame,
    output: ColorSpace,
    layout: PixelLayout,
}

impl Header {
    fn read<E>(object: &[u8]) -> Result<Self, NoFingerprint<E>> {
        let declared = within_the_decoder(|| {
            let mut decoder =
                JpegDecoder::new_with_options(ZCursor::new(object), decoder_options());
            decoder.decode_headers().map(|()| {
                (
                    decoder.dimensions(),
                    decoder.input_colorspace(),
                    decoder.info().map(|info| info.components),
                )
            })
        })?
        .map_err(|error| refusal_of(&error, object))?;
        let (Some((width, height)), Some(input), Some(components)) = declared else {
            return Err(NoFingerprint::Damaged);
        };
        let (output, layout) = output_for(input);
        let coefficients = if every_component_is_in_the_first_scan(object, components) {
            CoefficientsHeld::ForOneUnitRow
        } else {
            CoefficientsHeld::ForEveryBlock
        };
        Ok(Self {
            frame: Frame {
                size: PictureSize {
                    width: u32::try_from(width).unwrap_or(u32::MAX),
                    height: u32::try_from(height).unwrap_or(u32::MAX),
                },
                components: u64::from(components).min(MOST_COMPONENTS),
                coefficients,
            },
            output,
            layout,
        })
    }

    fn is_read_alike_by(&self, frame: &JpegFrame) -> bool {
        frame.output() == self.layout && frame.size() == self.frame.size
    }

    fn layout_bytes(&self) -> u64 {
        u64::try_from(self.layout.bytes_per_pixel()).unwrap_or(u64::MAX)
    }

    fn work(&self, object: &[u8], plan: &ShrinkingPlan) -> PictureWork {
        let size = self.frame.size;
        PictureWork {
            decoded_pixels: size.pixels(),
            picture_pixels: size.pixels(),
            rows: u64::from(size.height),
            shrinking_terms: plan.weighted_terms(),
            kernel_evaluations: plan.kernel_evaluations(),
            blocks_scanned: self.frame.blocks_scanned(&ScansDeclared::of(object)),
            ..PictureWork::NONE
        }
    }
}

impl Frame {
    fn padded_columns(&self) -> u64 {
        u64::from(self.size.width).saturating_add(LARGEST_PADDING)
    }

    fn padded_rows(&self) -> u64 {
        u64::from(self.size.height).saturating_add(LARGEST_PADDING)
    }

    fn decoder_bytes(&self) -> u64 {
        let coefficients = match self.coefficients {
            CoefficientsHeld::ForEveryBlock => self
                .padded_columns()
                .saturating_mul(self.padded_rows())
                .saturating_mul(COEFFICIENT_BYTES),
            CoefficientsHeld::ForOneUnitRow => 0,
        };
        let rows = self
            .padded_columns()
            .saturating_mul(ROW_BUFFER_BYTES_PER_PADDED_COLUMN);
        self.components
            .saturating_mul(coefficients.saturating_add(rows))
    }

    fn blocks_across(&self) -> u64 {
        self.components
            .saturating_mul(self.padded_columns().div_ceil(BLOCK_SIDE))
    }

    fn blocks(&self) -> u64 {
        self.blocks_across()
            .saturating_mul(self.padded_rows().div_ceil(BLOCK_SIDE))
    }

    fn blocks_in_a_unit_row(&self) -> u64 {
        self.blocks_across()
            .saturating_mul(MOST_BLOCK_ROWS_IN_A_UNIT)
    }

    fn blocks_scanned(&self, scans: &ScansDeclared) -> u64 {
        let finishing = self.blocks().saturating_mul(FINISHING_PASSES);
        let scanned = self
            .blocks_scanned_as_progressive(scans)
            .max(self.blocks_scanned_as_sequential(scans));
        finishing.saturating_add(scanned)
    }

    fn blocks_scanned_as_progressive(&self, scans: &ScansDeclared) -> u64 {
        self.blocks()
            .saturating_mul(scans.scan_marks.min(MOST_PROGRESSIVE_SCANS_DECODED))
            .saturating_add(self.blocks_in_a_unit_row().saturating_mul(scans.scan_marks))
    }

    fn blocks_scanned_as_sequential(&self, scans: &ScansDeclared) -> u64 {
        let whole_passes = self.blocks().saturating_mul(scans.scan_marks);
        let blocks_in_a_unit = self
            .components
            .saturating_mul(MOST_BLOCKS_OF_A_COMPONENT_IN_A_UNIT);
        let restarted = scans
            .restart_marks
            .saturating_add(scans.scan_marks)
            .saturating_mul(scans.longest_restart_interval)
            .saturating_mul(blocks_in_a_unit);
        let unit_rows = self.blocks_in_a_unit_row().saturating_mul(scans.scan_marks);
        let decoded_from_bytes = scans
            .object_length
            .saturating_mul(MOST_BLOCKS_DECODED_FROM_A_BYTE);
        whole_passes.min(
            restarted
                .saturating_add(unit_rows)
                .saturating_add(decoded_from_bytes),
        )
    }
}

fn every_component_is_in_the_first_scan(object: &[u8], frame_components: u8) -> bool {
    let Some(headers) = end_of_the_first_scan_header(object).and_then(|end| object.get(..end))
    else {
        return false;
    };
    let shortened = headers
        .get(..headers.len().saturating_sub(1))
        .unwrap_or_default();
    let the_decoder_reads_exactly_these_headers =
        the_decoder_reads_headers_from(headers) && !the_decoder_reads_headers_from(shortened);
    let a_progressive_frame_is_marked = headers
        .windows(PROGRESSIVE_FRAME_MARK.len())
        .any(|pair| pair == PROGRESSIVE_FRAME_MARK);
    the_decoder_reads_exactly_these_headers
        && !a_progressive_frame_is_marked
        && components_of_the_scan_header_ending(headers) == Some(frame_components)
}

fn the_decoder_reads_headers_from(bytes: &[u8]) -> bool {
    caught(|| {
        JpegDecoder::new_with_options(ZCursor::new(bytes), decoder_options())
            .decode_headers()
            .is_ok()
    })
    .unwrap_or(false)
}

fn end_of_the_first_scan_header(object: &[u8]) -> Option<usize> {
    let mut position = 2_usize;
    loop {
        let [MARK_BYTE, marker, high, low] =
            *object.get(position..position.saturating_add(SEGMENT_HEAD_LENGTH))?
        else {
            return None;
        };
        let segment_end = position
            .saturating_add(2)
            .saturating_add(usize::from(u16::from_be_bytes([high, low])));
        match FrameMarker::of(marker) {
            FrameMarker::EndOfHeaders if marker == SCAN_MARKER => return Some(segment_end),
            FrameMarker::EndOfHeaders | FrameMarker::WithoutLength => return None,
            FrameMarker::Read | FrameMarker::NotRead | FrameMarker::Segment => {}
        }
        position = segment_end;
    }
}

fn components_of_the_scan_header_ending(headers: &[u8]) -> Option<u8> {
    let mut consistent = (1..=MOST_COMPONENTS_IN_A_SCAN).filter(|components| {
        let length =
            SCAN_HEADER_FIXED_LENGTH.saturating_add(usize::from(*components).saturating_mul(2));
        let declared = u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes();
        headers
            .len()
            .checked_sub(length)
            .and_then(|start| headers.get(start..start.saturating_add(3)))
            == Some(&[declared[0], declared[1], *components][..])
    });
    match (consistent.next(), consistent.next()) {
        (Some(components), None) => Some(components),
        _ => None,
    }
}

fn shrinking_beyond_the_grey_plane(plan: &ShrinkingPlan, size: PictureSize) -> u64 {
    plan.working_bytes().saturating_sub(size.pixels())
}

fn within_the_decoder<T, E>(decoding: impl FnOnce() -> T) -> Result<T, NoFingerprint<E>> {
    caught(decoding).map_err(|_| NoFingerprint::DecoderPanicked)
}

fn decoder_options() -> DecoderOptions {
    DecoderOptions::default()
        .set_strict_mode(false)
        .set_max_width(usize::MAX)
        .set_max_height(usize::MAX)
}

fn output_for(input: ColorSpace) -> (ColorSpace, PixelLayout) {
    match input {
        ColorSpace::Luma => (ColorSpace::Luma, PixelLayout::Grey8),
        ColorSpace::LumaA => (ColorSpace::LumaA, PixelLayout::GreyAlpha8),
        ColorSpace::RGBA => (ColorSpace::RGBA, PixelLayout::Rgba8),
        _ => (ColorSpace::RGB, PixelLayout::Rgb8),
    }
}

struct ScansDeclared {
    scan_marks: u64,
    restart_marks: u64,
    longest_restart_interval: u64,
    object_length: u64,
}

impl ScansDeclared {
    fn of(object: &[u8]) -> Self {
        let mut scan_marks = 0_u64;
        let mut restart_marks = 0_u64;
        for pair in object.windows(SCAN_MARK.len()) {
            if pair == SCAN_MARK {
                scan_marks = scan_marks.saturating_add(1);
            } else if let [MARK_BYTE, marker] = pair
                && RESTART_MARKS.contains(marker)
            {
                restart_marks = restart_marks.saturating_add(1);
            }
        }
        let longest_restart_interval = object
            .windows(RESTART_INTERVAL_MARK.len().saturating_add(2))
            .filter_map(
                |segment| match segment.strip_prefix(&RESTART_INTERVAL_MARK) {
                    Some([high, low]) => Some(u16::from_be_bytes([*high, *low])),
                    _ => None,
                },
            )
            .max()
            .map_or(0, u64::from);
        Self {
            scan_marks,
            restart_marks,
            longest_restart_interval,
            object_length: u64::try_from(object.len()).unwrap_or(u64::MAX),
        }
    }
}

pub(crate) fn names_a_side_past_the_decoders_limit(message: &str) -> bool {
    SIDE_PAST_THE_DECODERS_LIMIT
        .iter()
        .any(|limit| message.contains(limit))
}

fn refusal_of<E>(error: &DecodeErrors, object: &[u8]) -> NoFingerprint<E> {
    match error {
        DecodeErrors::Unsupported(_) => NoFingerprint::Refused(Refusal::VariantNotRead),
        _ => refusal_of_a_damaged_picture(object),
    }
}

fn refusal_of_a_damaged_picture<E>(object: &[u8]) -> NoFingerprint<E> {
    match first_frame_declared(object) {
        Some(frame) if frame.is_a_variant_not_read() => {
            NoFingerprint::Refused(Refusal::VariantNotRead)
        }
        _ => NoFingerprint::Damaged,
    }
}

struct DeclaredFrame {
    marker: u8,
    precision: u8,
}

impl DeclaredFrame {
    fn is_a_variant_not_read(&self) -> bool {
        match FrameMarker::of(self.marker) {
            FrameMarker::Read => self.precision != PRECISION_READ,
            FrameMarker::NotRead => true,
            FrameMarker::EndOfHeaders | FrameMarker::WithoutLength | FrameMarker::Segment => false,
        }
    }
}

fn first_frame_declared(object: &[u8]) -> Option<DeclaredFrame> {
    let mut position = 2_usize;
    while let Some([MARK_BYTE, marker, high, low, precision, ..]) = object
        .get(position..)
        .and_then(|rest| rest.get(..SEGMENT_HEAD_LENGTH.saturating_add(1)))
    {
        match FrameMarker::of(*marker) {
            FrameMarker::Read | FrameMarker::NotRead => {
                return Some(DeclaredFrame {
                    marker: *marker,
                    precision: *precision,
                });
            }
            FrameMarker::EndOfHeaders | FrameMarker::WithoutLength => return None,
            FrameMarker::Segment => {}
        }
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        position = position.saturating_add(2).saturating_add(length);
    }
    None
}

#[derive(Clone, Copy)]
enum FrameMarker {
    Read,
    NotRead,
    EndOfHeaders,
    WithoutLength,
    Segment,
}

impl FrameMarker {
    const fn declares_a_frame(self) -> bool {
        matches!(self, Self::Read | Self::NotRead)
    }

    const fn of(marker: u8) -> Self {
        match marker {
            0xc0..=0xc2 => Self::Read,
            0xc3 | 0xc5..=0xc7 | 0xc9..=0xcc | 0xcd..=0xcf => Self::NotRead,
            0xd9 | 0xda => Self::EndOfHeaders,
            0x00 | 0x01 | 0xd0..=0xd8 | 0xff => Self::WithoutLength,
            _ => Self::Segment,
        }
    }
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}
