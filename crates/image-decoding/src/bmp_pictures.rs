use std::io::{BufRead, Read, Seek, SeekFrom};

use crate::fingerprint_bits::fingerprint_of;
use crate::pixel_colours::grey_of_rgb;
use crate::shrinking::{PictureSize, ShrinkingPlan};
use crate::{
    NoFingerprint, PictureWork, REFERENCE_PICTURE_BOUND, Refusal, TermShares, allowance_after, paid,
};

const FILE_HEADER_LENGTH: u64 = 14;
const CORE_HEADER: u32 = 12;
const SMALLEST_HEADER: u32 = 12;
const INFO_HEADERS: [u32; 5] = [40, 52, 56, 108, 124];
const HEADERS_WITH_AN_ALPHA_MASK: [u32; 3] = [56, 108, 124];
const LARGEST_SIDE: u32 = 65_535;
const UNCOMPRESSED: u32 = 0;
const RUN_LENGTH_8: u32 = 1;
const RUN_LENGTH_4: u32 = 2;
const BIT_FIELDS: u32 = 3;
const COMPRESSIONS_NOT_READ: [u32; 5] = [4, 5, 11, 12, 13];
const PALETTE_ENTRIES: usize = 256;
const FIVE_BIT_FIELDS: [u32; 3] = [0x7c00, 0x03e0, 0x001f];
const RGB_BYTES: u64 = 3;
const RGBA_BYTES: u64 = 4;
const ROW_BLOCK_BYTES: u64 = 64 * 1024;
const LITERAL_AND_OPEN_ROWS_BYTES: u64 = 2 * 1024;
const LARGEST_CHANNEL_BITS: u32 = 8;

pub(crate) fn bmp_fingerprint<R: BufRead + Seek, E>(
    mut reader: R,
    object_length: u64,
    memory: Option<u64>,
    mut pay: impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let header = Header::read(&mut reader)?;
    let picture_bytes = header.size.pixels().saturating_mul(if header.has_alpha {
        RGBA_BYTES
    } else {
        RGB_BYTES
    });
    if picture_bytes > REFERENCE_PICTURE_BOUND {
        return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
    }
    match header.pixels {
        Pixels::Rows(rows) => {
            streamed_fingerprint(&mut reader, &header, rows, object_length, memory, &mut pay)
        }
        Pixels::RunLength(nibbles) => {
            held_fingerprint(&mut reader, &header, nibbles, memory, &mut pay)
        }
    }
}

#[derive(Clone, Copy)]
struct Field {
    shift: u32,
    bits: u32,
}

impl Field {
    fn of_mask<E>(mask: u32, value_bits: u32) -> Result<Option<Self>, NoFingerprint<E>> {
        if mask == 0 {
            return Ok(None);
        }
        let shift = mask.trailing_zeros();
        let bits = (mask >> shift).trailing_ones();
        let contiguous = (mask >> shift).checked_shr(bits).unwrap_or(0) == 0;
        if !contiguous || shift.saturating_add(bits) > value_bits {
            return Err(NoFingerprint::Damaged);
        }
        let kept = bits.min(LARGEST_CHANNEL_BITS);
        Ok(Some(Self {
            shift: shift.saturating_add(bits.saturating_sub(kept)),
            bits: kept,
        }))
    }

    fn level(self, value: u32) -> u8 {
        let largest = (1_u32 << self.bits).saturating_sub(1);
        let sample = (value >> self.shift) & largest;
        let level = sample
            .saturating_mul(510)
            .saturating_add(largest)
            .checked_div(largest.saturating_mul(2))
            .unwrap_or(0);
        u8::try_from(level).unwrap_or(u8::MAX)
    }
}

#[derive(Clone, Copy)]
struct Fields {
    red: Field,
    green: Field,
    blue: Field,
}

impl Fields {
    fn grey_of(self, value: u32) -> u8 {
        grey_of_rgb(
            self.red.level(value),
            self.green.level(value),
            self.blue.level(value),
        )
    }
}

#[derive(Clone, Copy)]
enum RowPixels {
    Indexed { bits: u32 },
    Packed16(Fields),
    Packed32(Fields),
    BlueGreenRed,
    BlueGreenRedAndUnused,
}

impl RowPixels {
    const fn bits(self) -> u32 {
        match self {
            Self::Indexed { bits } => bits,
            Self::Packed16(_) => 16,
            Self::BlueGreenRed => 24,
            Self::Packed32(_) | Self::BlueGreenRedAndUnused => 32,
        }
    }

    fn grey_row(self, row: &[u8], greys: &[u8; PALETTE_ENTRIES], grey: &mut [u8]) {
        match self {
            Self::Indexed { bits } => {
                let per_byte = 8_u32.checked_div(bits).unwrap_or(1);
                let index_mask = (1_u32 << bits).saturating_sub(1);
                for (column, slot) in (0_u32..).zip(grey.iter_mut()) {
                    let byte = row
                        .get(usize_of(u64::from(
                            column.checked_div(per_byte).unwrap_or(0),
                        )))
                        .copied()
                        .unwrap_or(0);
                    let shift = 8_u32.saturating_sub(bits.saturating_mul(
                        column.checked_rem(per_byte).unwrap_or(0).saturating_add(1),
                    ));
                    let index = (u32::from(byte) >> shift) & index_mask;
                    *slot = greys.get(usize_of(u64::from(index))).copied().unwrap_or(0);
                }
            }
            Self::Packed16(fields) => {
                for (slot, pixel) in grey.iter_mut().zip(row.as_chunks::<2>().0) {
                    *slot = fields.grey_of(u32::from(u16::from_le_bytes(*pixel)));
                }
            }
            Self::Packed32(fields) => {
                for (slot, pixel) in grey.iter_mut().zip(row.as_chunks::<4>().0) {
                    *slot = fields.grey_of(u32::from_le_bytes(*pixel));
                }
            }
            Self::BlueGreenRed => {
                for (slot, [blue, green, red]) in grey.iter_mut().zip(row.as_chunks::<3>().0) {
                    *slot = grey_of_rgb(*red, *green, *blue);
                }
            }
            Self::BlueGreenRedAndUnused => {
                for (slot, [blue, green, red, _]) in grey.iter_mut().zip(row.as_chunks::<4>().0) {
                    *slot = grey_of_rgb(*red, *green, *blue);
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunNibbles {
    Eight,
    Four,
}

#[derive(Clone, Copy)]
enum Pixels {
    Rows(RowPixels),
    RunLength(RunNibbles),
}

struct Header {
    size: PictureSize,
    top_down: bool,
    pixel_offset: u64,
    pixels: Pixels,
    has_alpha: bool,
    greys: [u8; PALETTE_ENTRIES],
}

struct Declared {
    header_length: u32,
    size: PictureSize,
    top_down: bool,
    bits: u16,
    compression: u32,
    colours_used: Option<u32>,
}

enum Layout {
    Indexed { bits: u32 },
    Rows(RowPixels),
    Fields { bits: u32 },
    RunLength(RunNibbles),
}

impl Header {
    fn read<R: Read + Seek, E>(reader: &mut R) -> Result<Self, NoFingerprint<E>> {
        let file_header: [u8; 14] = read_array(reader)?;
        let pixel_offset = u64::from(le_u32(&file_header, 10));
        let declared = Declared::read(reader)?;
        let layout = declared.layout()?;
        let (pixels, has_alpha, greys) = match layout {
            Layout::Rows(rows) => (Pixels::Rows(rows), false, [0; PALETTE_ENTRIES]),
            Layout::Fields { bits } => {
                let (fields, has_alpha) = read_fields(reader, &declared, bits)?;
                let rows = if bits == 16 {
                    RowPixels::Packed16(fields)
                } else {
                    RowPixels::Packed32(fields)
                };
                (Pixels::Rows(rows), has_alpha, [0; PALETTE_ENTRIES])
            }
            Layout::Indexed { bits } => (
                Pixels::Rows(RowPixels::Indexed { bits }),
                false,
                read_palette(reader, &declared, bits)?,
            ),
            Layout::RunLength(nibbles) => {
                let bits = if nibbles == RunNibbles::Eight { 8 } else { 4 };
                (
                    Pixels::RunLength(nibbles),
                    false,
                    read_palette(reader, &declared, bits)?,
                )
            }
        };
        Ok(Self {
            size: declared.size,
            top_down: declared.top_down,
            pixel_offset,
            pixels,
            has_alpha,
            greys,
        })
    }
}

impl Declared {
    fn read<R: Read, E>(reader: &mut R) -> Result<Self, NoFingerprint<E>> {
        let header_length = u32::from_le_bytes(read_array(reader)?);
        if header_length < SMALLEST_HEADER {
            return Err(NoFingerprint::Damaged);
        }
        if header_length == CORE_HEADER {
            return Self::read_core(reader);
        }
        if !INFO_HEADERS.contains(&header_length) {
            return Err(NoFingerprint::Refused(Refusal::VariantNotRead));
        }
        Self::read_info(reader, header_length)
    }

    fn read_core<R: Read, E>(reader: &mut R) -> Result<Self, NoFingerprint<E>> {
        let fields: [u8; 8] = read_array(reader)?;
        let size = PictureSize {
            width: u32::from(le_u16(&fields, 0)),
            height: u32::from(le_u16(&fields, 2)),
        };
        if size.width == 0 || size.height == 0 || le_u16(&fields, 4) != 1 {
            return Err(NoFingerprint::Damaged);
        }
        Ok(Self {
            header_length: CORE_HEADER,
            size,
            top_down: false,
            bits: le_u16(&fields, 6),
            compression: UNCOMPRESSED,
            colours_used: None,
        })
    }

    fn read_info<R: Read, E>(reader: &mut R, header_length: u32) -> Result<Self, NoFingerprint<E>> {
        let sides: [u8; 8] = read_array(reader)?;
        let width = le_i32(&sides, 0);
        let height = le_i32(&sides, 4);
        let width = u32::try_from(width).map_err(|_| NoFingerprint::Damaged)?;
        if width > LARGEST_SIDE || height > i32::try_from(LARGEST_SIDE).unwrap_or(i32::MAX) {
            return Err(NoFingerprint::Refused(Refusal::BeyondTheReferenceBound));
        }
        let top_down = height < 0;
        let height = height.checked_abs().ok_or(NoFingerprint::Damaged)?;
        let size = PictureSize {
            width,
            height: height.unsigned_abs(),
        };
        if size.width == 0 || size.height == 0 {
            return Err(NoFingerprint::Damaged);
        }
        let planes: [u8; 2] = read_array(reader)?;
        if u16::from_le_bytes(planes) != 1 {
            return Err(NoFingerprint::Damaged);
        }
        let format: [u8; 6] = read_array(reader)?;
        let bits = le_u16(&format, 0);
        let compression = le_u32(&format, 2);
        if top_down && compression != UNCOMPRESSED && compression != BIT_FIELDS {
            return Err(NoFingerprint::Damaged);
        }
        let declared = Self {
            header_length,
            size,
            top_down,
            bits,
            compression,
            colours_used: None,
        };
        declared.layout::<E>()?;
        let rest: [u8; 20] = read_array(reader)?;
        Ok(Self {
            colours_used: Some(le_u32(&rest, 12)),
            ..declared
        })
    }

    fn layout<E>(&self) -> Result<Layout, NoFingerprint<E>> {
        let bits = u32::from(self.bits);
        if self.header_length == CORE_HEADER {
            return match bits {
                1 | 4 | 8 => Ok(Layout::Indexed { bits }),
                24 => Ok(Layout::Rows(RowPixels::BlueGreenRed)),
                _ => Err(NoFingerprint::Damaged),
            };
        }
        match (self.compression, bits) {
            (UNCOMPRESSED, 1 | 2 | 4 | 8) => Ok(Layout::Indexed { bits }),
            (UNCOMPRESSED, 16) => Ok(Layout::Rows(RowPixels::Packed16(five_bit_fields()))),
            (UNCOMPRESSED, 24) => Ok(Layout::Rows(RowPixels::BlueGreenRed)),
            (UNCOMPRESSED, 32) => Ok(Layout::Rows(RowPixels::BlueGreenRedAndUnused)),
            (RUN_LENGTH_8, 8) => Ok(Layout::RunLength(RunNibbles::Eight)),
            (RUN_LENGTH_4, 4) => Ok(Layout::RunLength(RunNibbles::Four)),
            (BIT_FIELDS, 16 | 32) => Ok(Layout::Fields { bits }),
            (compression, _) if COMPRESSIONS_NOT_READ.contains(&compression) => {
                Err(NoFingerprint::Refused(Refusal::VariantNotRead))
            }
            _ => Err(NoFingerprint::Damaged),
        }
    }
}

fn five_bit_fields() -> Fields {
    let [red, green, blue] = FIVE_BIT_FIELDS.map(|mask| Field {
        shift: mask.trailing_zeros(),
        bits: mask.count_ones(),
    });
    Fields { red, green, blue }
}

fn read_fields<R: Read, E>(
    reader: &mut R,
    declared: &Declared,
    value_bits: u32,
) -> Result<(Fields, bool), NoFingerprint<E>> {
    let masks: [u8; 12] = read_array(reader)?;
    let alpha_mask = if HEADERS_WITH_AN_ALPHA_MASK.contains(&declared.header_length) {
        u32::from_le_bytes(read_array(reader)?)
    } else {
        0
    };
    let red = Field::of_mask(le_u32(&masks, 0), value_bits)?;
    let green = Field::of_mask(le_u32(&masks, 4), value_bits)?;
    let blue = Field::of_mask(le_u32(&masks, 8), value_bits)?;
    Field::of_mask(alpha_mask, value_bits)?;
    match (red, green, blue) {
        (Some(red), Some(green), Some(blue)) => Ok((Fields { red, green, blue }, alpha_mask != 0)),
        _ => Err(NoFingerprint::Damaged),
    }
}

fn read_palette<R: Read + Seek, E>(
    reader: &mut R,
    declared: &Declared,
    bits: u32,
) -> Result<[u8; PALETTE_ENTRIES], NoFingerprint<E>> {
    let most = 1_u32 << bits;
    let entries = match declared.colours_used {
        None | Some(0) => most,
        Some(used) if used <= most => used,
        Some(_) => return Err(NoFingerprint::Damaged),
    };
    let entry_bytes: usize = if declared.header_length == CORE_HEADER {
        3
    } else {
        4
    };
    reader
        .seek(SeekFrom::Start(
            FILE_HEADER_LENGTH.saturating_add(u64::from(declared.header_length)),
        ))
        .map_err(|_| NoFingerprint::Damaged)?;
    let mut every_entry = [0_u8; PALETTE_ENTRIES * 4];
    let palette = every_entry
        .get_mut(..usize_of(u64::from(entries)).saturating_mul(entry_bytes))
        .unwrap_or_default();
    reader
        .read_exact(palette)
        .map_err(|_| NoFingerprint::Damaged)?;
    let mut greys = [0_u8; PALETTE_ENTRIES];
    for (slot, entry) in greys.iter_mut().zip(palette.chunks_exact(entry_bytes)) {
        if let [blue, green, red, ..] = entry {
            *slot = grey_of_rgb(*red, *green, *blue);
        }
    }
    Ok(greys)
}

fn streamed_fingerprint<R: BufRead + Seek, E>(
    reader: &mut R,
    header: &Header,
    rows: RowPixels,
    object_length: u64,
    memory: Option<u64>,
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let size = header.size;
    let stride = u64::from(size.width)
        .saturating_mul(u64::from(rows.bits()))
        .div_ceil(32)
        .saturating_mul(4);
    let data_end = stride
        .saturating_mul(u64::from(size.height))
        .saturating_add(header.pixel_offset);
    if data_end > object_length {
        return Err(NoFingerprint::Damaged);
    }
    let rows_in_a_block = ROW_BLOCK_BYTES
        .checked_div(stride)
        .unwrap_or(1)
        .max(1)
        .min(u64::from(size.height));
    let block_bytes = rows_in_a_block.saturating_mul(stride);
    let plan = ShrinkingPlan::new(size, true);
    allowance_after(
        memory,
        plan.working_bytes()
            .saturating_add(block_bytes)
            .saturating_add(u64::from(size.width))
            .saturating_add(LITERAL_AND_OPEN_ROWS_BYTES),
    )?;
    paid(
        pay,
        PictureWork {
            kernel_evaluations: plan.kernel_evaluations(),
            ..PictureWork::NONE
        },
    )?;
    let mut terms = TermShares::over_rows(plan.weighted_terms(), size.height);
    let mut blocks = RowBlocks {
        pixel_offset: header.pixel_offset,
        stride,
        rows_in_a_block,
        height: u64::from(size.height),
        top_down: header.top_down,
        first_row: None,
        bytes: Vec::new(),
    };
    let mut grey = vec![0_u8; usize_of(u64::from(size.width))];
    let mut shrinking = plan.start();
    for picture_row in 0..u64::from(size.height) {
        paid(
            pay,
            PictureWork {
                picture_pixels: u64::from(size.width),
                rows: 2,
                shrinking_terms: terms.next_row(),
                ..PictureWork::NONE
            },
        )?;
        let row = blocks.row(reader, picture_row)?;
        rows.grey_row(row, &header.greys, &mut grey);
        shrinking.take_row(&grey);
    }
    paid(
        pay,
        PictureWork {
            shrinking_terms: terms.rest(),
            ..PictureWork::NONE
        },
    )?;
    Ok(fingerprint_of(&shrinking.finish()))
}

struct RowBlocks {
    pixel_offset: u64,
    stride: u64,
    rows_in_a_block: u64,
    height: u64,
    top_down: bool,
    first_row: Option<u64>,
    bytes: Vec<u8>,
}

impl RowBlocks {
    fn row<R: Read + Seek, E>(
        &mut self,
        reader: &mut R,
        picture_row: u64,
    ) -> Result<&[u8], NoFingerprint<E>> {
        let stored_row = if self.top_down {
            picture_row
        } else {
            self.height.saturating_sub(1).saturating_sub(picture_row)
        };
        let held = self.first_row.is_some_and(|first| {
            stored_row >= first && stored_row < first.saturating_add(self.rows_in_a_block)
        });
        if !held {
            let first = if self.top_down {
                stored_row
            } else {
                stored_row
                    .saturating_add(1)
                    .saturating_sub(self.rows_in_a_block)
            };
            let rows = self.rows_in_a_block.min(self.height.saturating_sub(first));
            reader
                .seek(SeekFrom::Start(
                    self.pixel_offset
                        .saturating_add(first.saturating_mul(self.stride)),
                ))
                .map_err(|_| NoFingerprint::Damaged)?;
            self.bytes
                .resize(usize_of(rows.saturating_mul(self.stride)), 0);
            reader
                .read_exact(&mut self.bytes)
                .map_err(|_| NoFingerprint::Damaged)?;
            self.first_row = Some(first);
        }
        let start = stored_row
            .saturating_sub(self.first_row.unwrap_or(0))
            .saturating_mul(self.stride);
        self.bytes
            .get(usize_of(start)..usize_of(start.saturating_add(self.stride)))
            .ok_or(NoFingerprint::Damaged)
    }
}

fn held_fingerprint<R: Read + Seek, E>(
    reader: &mut R,
    header: &Header,
    nibbles: RunNibbles,
    memory: Option<u64>,
    pay: &mut impl FnMut(PictureWork) -> Result<(), E>,
) -> Result<u64, NoFingerprint<E>> {
    let size = header.size;
    let plan = ShrinkingPlan::new(size, false);
    allowance_after(
        memory,
        plan.working_bytes()
            .saturating_add(LITERAL_AND_OPEN_ROWS_BYTES),
    )?;
    paid(
        pay,
        PictureWork {
            picture_pixels: size.pixels(),
            rows: u64::from(size.height),
            shrinking_terms: plan.weighted_terms(),
            kernel_evaluations: plan.kernel_evaluations(),
            ..PictureWork::NONE
        },
    )?;
    reader
        .seek(SeekFrom::Start(header.pixel_offset))
        .map_err(|_| NoFingerprint::Damaged)?;
    let mut picture = RunLengthPicture {
        plane: vec![0_u8; usize_of(size.pixels())],
        size,
        stored_row: 0,
        column: 0,
        columns_since_the_row_start: 0,
    };
    picture.decode(reader, nibbles, &header.greys)?;
    Ok(fingerprint_of(&plan.shrink_held_picture(picture.plane)))
}

struct RunLengthPicture {
    plane: Vec<u8>,
    size: PictureSize,
    stored_row: u32,
    column: u32,
    columns_since_the_row_start: u64,
}

enum Instruction {
    Run { count: u8, value: u8 },
    EndOfLine,
    EndOfBitmap,
    Delta { right: u8, up: u8 },
    Literal { count: u8 },
}

impl RunLengthPicture {
    fn decode<R: Read, E>(
        &mut self,
        reader: &mut R,
        nibbles: RunNibbles,
        greys: &[u8; PALETTE_ENTRIES],
    ) -> Result<(), NoFingerprint<E>> {
        loop {
            let [first, second] = read_array(reader)?;
            let instruction = match (first, second) {
                (0, 0) => Instruction::EndOfLine,
                (0, 1) => Instruction::EndOfBitmap,
                (0, 2) => {
                    let [right, up] = read_array(reader)?;
                    Instruction::Delta { right, up }
                }
                (0, count) => Instruction::Literal { count },
                (count, value) => Instruction::Run { count, value },
            };
            match instruction {
                Instruction::EndOfBitmap => return Ok(()),
                Instruction::EndOfLine => {
                    if self.stored_row.saturating_add(1) >= self.size.height {
                        return Ok(());
                    }
                    self.stored_row = self.stored_row.saturating_add(1);
                    self.column = 0;
                    self.columns_since_the_row_start = 0;
                }
                Instruction::Delta { right, up } => self.move_by(right, up)?,
                Instruction::Run { count, value } => self.run(nibbles, count, value, greys)?,
                Instruction::Literal { count } => {
                    self.literal(reader, nibbles, count, greys)?;
                }
            }
        }
    }

    fn move_by<E>(&mut self, right: u8, up: u8) -> Result<(), NoFingerprint<E>> {
        if up > 0 {
            let row = self.stored_row.saturating_add(u32::from(up));
            if row >= self.size.height
                || self.columns_since_the_row_start > u64::from(self.size.width)
            {
                return Err(NoFingerprint::Damaged);
            }
            self.stored_row = row;
            self.column = u32::try_from(self.columns_since_the_row_start)
                .map_err(|_| NoFingerprint::Damaged)?;
        }
        let column = self.column.saturating_add(u32::from(right));
        if column > self.size.width {
            return Err(NoFingerprint::Damaged);
        }
        self.column = column;
        self.columns_since_the_row_start = self
            .columns_since_the_row_start
            .saturating_add(u64::from(right));
        Ok(())
    }

    fn run<E>(
        &mut self,
        nibbles: RunNibbles,
        count: u8,
        value: u8,
        greys: &[u8; PALETTE_ENTRIES],
    ) -> Result<(), NoFingerprint<E>> {
        let left = self.size.width.saturating_sub(self.column);
        let written = match nibbles {
            RunNibbles::Eight => u32::from(count).min(left),
            RunNibbles::Four if u32::from(count) > left => return Err(NoFingerprint::Damaged),
            RunNibbles::Four => u32::from(count),
        };
        let indices = match nibbles {
            RunNibbles::Eight => [value, value],
            RunNibbles::Four => [value >> 4, value & 0x0f],
        };
        for step in 0..written {
            let index = indices
                .get(usize_of(u64::from(step % 2)))
                .copied()
                .unwrap_or(0);
            self.put(greys.get(usize::from(index)).copied().unwrap_or(0));
        }
        self.columns_since_the_row_start = self
            .columns_since_the_row_start
            .saturating_add(u64::from(count));
        Ok(())
    }

    fn literal<R: Read, E>(
        &mut self,
        reader: &mut R,
        nibbles: RunNibbles,
        count: u8,
        greys: &[u8; PALETTE_ENTRIES],
    ) -> Result<(), NoFingerprint<E>> {
        let count = u32::from(count);
        let bytes = match nibbles {
            RunNibbles::Eight => count,
            RunNibbles::Four => count.div_ceil(2),
        };
        let mut literal = vec![0_u8; usize_of(u64::from(bytes.div_ceil(2).saturating_mul(2)))];
        reader
            .read_exact(&mut literal)
            .map_err(|_| NoFingerprint::Damaged)?;
        if self.column.saturating_add(count) > self.size.width {
            return Err(NoFingerprint::Damaged);
        }
        for step in 0..count {
            let index = match nibbles {
                RunNibbles::Eight => literal.get(usize_of(u64::from(step))).copied(),
                RunNibbles::Four => literal.get(usize_of(u64::from(step / 2))).map(|byte| {
                    if step % 2 == 0 {
                        byte >> 4
                    } else {
                        byte & 0x0f
                    }
                }),
            }
            .unwrap_or(0);
            self.put(greys.get(usize::from(index)).copied().unwrap_or(0));
        }
        self.columns_since_the_row_start = self
            .columns_since_the_row_start
            .saturating_add(u64::from(count));
        Ok(())
    }

    fn put(&mut self, grey: u8) {
        let picture_row = self
            .size
            .height
            .saturating_sub(1)
            .saturating_sub(self.stored_row);
        let at = u64::from(picture_row)
            .saturating_mul(u64::from(self.size.width))
            .saturating_add(u64::from(self.column));
        if let Some(slot) = self.plane.get_mut(usize_of(at)) {
            *slot = grey;
        }
        self.column = self.column.saturating_add(1);
    }
}

fn read_array<const N: usize, R: Read, E>(reader: &mut R) -> Result<[u8; N], NoFingerprint<E>> {
    let mut bytes = [0_u8; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| NoFingerprint::Damaged)?;
    Ok(bytes)
}

fn le_u16(bytes: &[u8], at: usize) -> u16 {
    let mut value = [0_u8; 2];
    if let Some(source) = bytes.get(at..at.saturating_add(2)) {
        value.copy_from_slice(source);
    }
    u16::from_le_bytes(value)
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    let mut value = [0_u8; 4];
    if let Some(source) = bytes.get(at..at.saturating_add(4)) {
        value.copy_from_slice(source);
    }
    u32::from_le_bytes(value)
}

fn le_i32(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes(le_u32(bytes, at).to_le_bytes())
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}
