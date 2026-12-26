use crate::PictureWork;
use crate::jpeg_huffman_tables::{
    HuffmanTable, LONGEST_CODE, MOST_SYMBOLS, PAST_THE_LONGEST_CODE, TableClass,
};

pub(crate) const MOST_COMPONENTS: usize = 4;
const MARK_LENGTH: usize = 2;
const RECORD_OF_A_COLOUR_PROFILE_BYTES: u64 = 128;
const BYTES_LOOKED_AT_ONCE: usize = 16;
const HUFFMAN_TABLE_HEAD_LENGTH: usize = LONGEST_CODE + 1;
pub(crate) const ZIGZAG_TO_NATURAL: [usize; 80] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63,
    63, 63, 63, 63, 63, 63,
];

const START_OF_IMAGE: u16 = 0xffd8;
const MARK: u8 = 0xff;
const STUFFING: u8 = 0x00;
const PRECISION_READ: u8 = 8;
const MOST_SAMPLING_FACTOR: u8 = 4;
const LARGEST_SPECTRAL_INDEX: u8 = 63;
const LARGEST_APPROXIMATION: u8 = 13;
const LONGEST_PEEK: usize = 20 * 1024 * 1024;
const MOTION_JPEG_MARK: &[u8] = b"AVI1\0";
const EXIF_MARK: &[u8] = b"Exif\x00\x00";
const XMP_MARK: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const ICC_MARK: &[u8] = b"ICC_PROFILE\0";
const GAIN_MAP_MARK: &[u8] = b"urn:iso:std:iso:ts:21496:-1\0";
const MULTI_PICTURE_MARK: &[u8] = b"MPF\0";
const PHOTOSHOP_MARK: &[u8] = b"Photoshop 3.0\0";
const ADOBE_MARK: &[u8] = b"Adobe";
const ADOBE_FIELDS_BEFORE_THE_TRANSFORM: usize = 6;
const ADOBE_SEGMENT_LENGTH: usize = 14;
const RGB_COMPONENT_IDS: [u8; 3] = *b"RGB";
const RESTART_INTERVAL_LENGTH: u16 = 4;
const UNITS_LEFT_WITHOUT_RESTARTS: usize = 0x7fff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Corrupt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Marker {
    Frame(FrameKind),
    HuffmanTables,
    ArithmeticConditioning,
    Restart,
    StartOfImage,
    EndOfImage,
    StartOfScan,
    QuantisationTables,
    NumberOfLines,
    RestartInterval,
    PictureInformation,
    Exif,
    ColourProfile,
    Photoshop,
    Adobe,
    Comment,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameKind {
    Baseline,
    Progressive,
}

impl Marker {
    pub(crate) const fn of(byte: u8) -> Self {
        match byte {
            0xfe => Self::Comment,
            0xc0 | 0xc1 => Self::Frame(FrameKind::Baseline),
            0xc2 => Self::Frame(FrameKind::Progressive),
            0xc4 => Self::HuffmanTables,
            0xcc => Self::ArithmeticConditioning,
            0xd0..=0xd7 => Self::Restart,
            0xd8 => Self::StartOfImage,
            0xd9 => Self::EndOfImage,
            0xda => Self::StartOfScan,
            0xdb => Self::QuantisationTables,
            0xdc => Self::NumberOfLines,
            0xdd => Self::RestartInterval,
            0xe0 => Self::PictureInformation,
            0xe1 => Self::Exif,
            0xe2 => Self::ColourProfile,
            0xed => Self::Photoshop,
            0xee => Self::Adobe,
            _ => Self::Unknown,
        }
    }
}

pub(crate) fn bytes_before_a_mark(bytes: &[u8]) -> usize {
    let (chunks, _) = bytes.as_chunks::<BYTES_LOOKED_AT_ONCE>();
    let clean = chunks
        .iter()
        .take_while(|chunk| {
            chunk
                .iter()
                .fold(0_u8, |any, byte| any | u8::from(*byte == MARK))
                == 0
        })
        .count()
        .saturating_mul(BYTES_LOOKED_AT_ONCE);
    clean.saturating_add(
        bytes
            .get(clean..)
            .unwrap_or_default()
            .iter()
            .take_while(|byte| **byte != MARK)
            .count(),
    )
}

pub(crate) fn only_scans_and_their_tables_follow(object: &[u8], first_scan: usize) -> bool {
    let mut cursor = ByteCursor::at(object, first_scan);
    while let Some(marker) = cursor.next_marker() {
        match marker {
            Marker::EndOfImage => return true,
            Marker::Restart => {}
            Marker::StartOfScan
            | Marker::HuffmanTables
            | Marker::RestartInterval
            | Marker::Comment => {
                if skip_segment(&mut cursor).is_err() {
                    return false;
                }
            }
            Marker::Frame(_)
            | Marker::ArithmeticConditioning
            | Marker::StartOfImage
            | Marker::QuantisationTables
            | Marker::NumberOfLines
            | Marker::PictureInformation
            | Marker::Exif
            | Marker::ColourProfile
            | Marker::Photoshop
            | Marker::Adobe
            | Marker::Unknown => return false,
        }
    }
    true
}

pub(crate) struct ByteCursor<'object> {
    bytes: &'object [u8],
    position: usize,
}

impl<'object> ByteCursor<'object> {
    pub(crate) const fn at(bytes: &'object [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    pub(crate) const fn position(&self) -> usize {
        self.position
    }

    pub(crate) const fn object(&self) -> &'object [u8] {
        self.bytes
    }

    pub(crate) fn next_marker(&mut self) -> Option<Marker> {
        while !self.at_the_end() {
            self.skip(bytes_before_a_mark(
                self.bytes.get(self.position..).unwrap_or_default(),
            ));
            if self.byte().ok()? == MARK {
                let mut next = self.byte().ok()?;
                while next == MARK {
                    next = self.byte().ok()?;
                }
                if next != STUFFING {
                    return Some(Marker::of(next));
                }
            }
        }
        None
    }

    pub(crate) const fn move_to(&mut self, position: usize) {
        self.position = position;
    }

    pub(crate) fn at_the_end(&self) -> bool {
        self.position >= self.bytes.len()
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Corrupt> {
        let byte = *self.bytes.get(self.position).ok_or(Corrupt)?;
        self.position = self.position.saturating_add(1);
        Ok(byte)
    }

    pub(crate) fn byte_or_zero(&mut self) -> u8 {
        let byte = self.bytes.get(self.position).copied().unwrap_or(0);
        self.position = self.position.saturating_add(1);
        byte
    }

    pub(crate) fn four_bytes(&mut self) -> Option<[u8; 4]> {
        let end = self.position.checked_add(4)?;
        let bytes = <[u8; 4]>::try_from(self.bytes.get(self.position..end)?).ok()?;
        self.position = end;
        Some(bytes)
    }

    pub(crate) fn step_back(&mut self, count: usize) {
        self.position = self.position.saturating_sub(count);
    }

    fn word(&mut self) -> Result<u16, Corrupt> {
        let end = self.position.checked_add(2).ok_or(Corrupt)?;
        let bytes = self.bytes.get(self.position..end).ok_or(Corrupt)?;
        let word = u16::from_be_bytes(<[u8; 2]>::try_from(bytes).map_err(|_| Corrupt)?);
        self.position = end;
        Ok(word)
    }

    fn word_or_zero(&mut self) -> u16 {
        self.word().unwrap_or(0)
    }

    fn exact(&mut self, count: usize) -> Result<&'object [u8], Corrupt> {
        let bytes = self.peek(count)?;
        self.position = self.position.saturating_add(count);
        Ok(bytes)
    }

    fn peek(&self, count: usize) -> Result<&'object [u8], Corrupt> {
        if count > LONGEST_PEEK {
            return Err(Corrupt);
        }
        let end = self.position.checked_add(count).ok_or(Corrupt)?;
        self.bytes.get(self.position..end).ok_or(Corrupt)
    }

    fn peek_is(&self, mark: &[u8]) -> Result<bool, Corrupt> {
        Ok(self.peek(mark.len())? == mark)
    }

    fn skip(&mut self, count: usize) {
        self.position = self.position.saturating_add(count);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputColours {
    Grey,
    YCbCr,
    Rgb,
    Cmyk,
    Ycck,
}

impl InputColours {
    pub(crate) const fn components(self) -> usize {
        match self {
            Self::Grey => 1,
            Self::YCbCr | Self::Rgb => 3,
            Self::Cmyk | Self::Ycck => 4,
        }
    }
}

#[derive(Clone)]
pub(crate) struct FrameComponent {
    pub(crate) id: u8,
    pub(crate) horizontal: u8,
    pub(crate) vertical: u8,
    pub(crate) quantisation_table: u8,
    pub(crate) dc_table: usize,
    pub(crate) ac_table: usize,
}

#[derive(Clone)]
pub(crate) struct Scan {
    pub(crate) components: u8,
    pub(crate) order: [usize; MOST_COMPONENTS],
    pub(crate) subsampled: bool,
    pub(crate) spectral_start: u8,
    pub(crate) spectral_end: u8,
    pub(crate) approximation_high: u8,
    pub(crate) approximation_low: u8,
}

#[derive(Clone)]
pub(crate) struct DecoderState {
    pub(crate) quantisation_tables: [Option<[i32; 64]>; MOST_COMPONENTS],
    pub(crate) dc_tables: [Option<HuffmanTable>; MOST_COMPONENTS],
    pub(crate) ac_tables: [Option<HuffmanTable>; MOST_COMPONENTS],
    pub(crate) components: Vec<FrameComponent>,
    pub(crate) declared_components: u8,
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) colours: InputColours,
    pub(crate) progressive: bool,
    pub(crate) seen_a_frame: bool,
    pub(crate) motion_jpeg: bool,
    pub(crate) restart_interval: usize,
    pub(crate) units_left: usize,
    pub(crate) scan: Scan,
}

impl DecoderState {
    fn empty() -> Self {
        Self {
            quantisation_tables: [None; MOST_COMPONENTS],
            dc_tables: [None, None, None, None],
            ac_tables: [None, None, None, None],
            components: Vec::new(),
            declared_components: 0,
            width: 0,
            height: 0,
            colours: InputColours::YCbCr,
            progressive: false,
            seen_a_frame: false,
            motion_jpeg: false,
            restart_interval: 0,
            units_left: UNITS_LEFT_WITHOUT_RESTARTS,
            scan: Scan {
                components: 0,
                order: [0; MOST_COMPONENTS],
                subsampled: false,
                spectral_start: 0,
                spectral_end: 0,
                approximation_high: 0,
                approximation_low: 0,
            },
        }
    }

    pub(crate) fn through_the_first_scan_header(object: &[u8]) -> Result<(Self, usize), Corrupt> {
        let mut state = Self::empty();
        let mut cursor = ByteCursor::at(object, 0);
        if cursor.word()? != START_OF_IMAGE {
            return Err(Corrupt);
        }
        let mut previous = 0_u8;
        loop {
            let mut byte = cursor.byte()?;
            if (byte == MARK || byte == STUFFING) && previous == MARK {
                while byte == MARK || byte == STUFFING {
                    previous = byte;
                    byte = cursor.byte()?;
                }
            }
            if previous == MARK {
                let marker = Marker::of(byte);
                state.read_segment(marker, &mut cursor)?;
                if marker == Marker::StartOfScan {
                    state.name_rgb_by_its_component_ids();
                    return Ok((state, cursor.position()));
                }
            }
            previous = byte;
        }
    }

    pub(crate) fn every_component_is_in_the_first_scan(&self) -> bool {
        !self.progressive && self.scan.components == self.declared_components
    }

    fn name_rgb_by_its_component_ids(&mut self) {
        let named_rgb = self.components.len() == RGB_COMPONENT_IDS.len()
            && self
                .components
                .iter()
                .zip(RGB_COMPONENT_IDS)
                .all(|(component, id)| component.id == id);
        if named_rgb {
            self.colours = InputColours::Rgb;
        }
    }

    pub(crate) fn read_segment(
        &mut self,
        marker: Marker,
        cursor: &mut ByteCursor<'_>,
    ) -> Result<(), Corrupt> {
        match marker {
            Marker::Frame(kind) => {
                if kind == FrameKind::Progressive {
                    self.progressive = true;
                }
                self.read_frame(cursor)
            }
            Marker::PictureInformation => self.read_picture_information(cursor),
            Marker::Exif => read_exif(cursor),
            Marker::ColourProfile => read_colour_profile(cursor),
            Marker::QuantisationTables => self.read_quantisation_tables(cursor),
            Marker::HuffmanTables => self.read_huffman_tables(cursor),
            Marker::StartOfScan => self.read_scan(cursor),
            Marker::EndOfImage | Marker::ArithmeticConditioning | Marker::NumberOfLines => {
                Err(Corrupt)
            }
            Marker::RestartInterval => self.read_restart_interval(cursor),
            Marker::Adobe => self.read_adobe(cursor),
            Marker::Photoshop => read_photoshop(cursor),
            Marker::Restart | Marker::StartOfImage | Marker::Comment | Marker::Unknown => {
                skip_segment(cursor)
            }
        }
    }

    fn read_frame(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        if self.seen_a_frame {
            return Err(Corrupt);
        }
        let length = cursor.word()?;
        if cursor.byte()? != PRECISION_READ {
            return Err(Corrupt);
        }
        self.height = cursor.word()?;
        self.width = cursor.word()?;
        if self.width == 0 || self.height == 0 {
            return Err(Corrupt);
        }
        let count = cursor.byte()?;
        if count == 0 {
            return Err(Corrupt);
        }
        if length != 8_u16.wrapping_add(3_u16.wrapping_mul(u16::from(count))) {
            return Err(Corrupt);
        }
        if count == 1 {
            self.colours = InputColours::Grey;
        }
        if count == 4 && self.colours == InputColours::YCbCr {
            self.colours = InputColours::Cmyk;
        }
        self.declared_components = count;
        let mut components = Vec::new();
        for position in 0..count {
            let [id, sampling, quantisation_table] =
                <[u8; 3]>::try_from(cursor.exact(3)?).map_err(|_| Corrupt)?;
            let horizontal = sampling >> 4;
            let vertical = sampling & 0x0f;
            let valid = usize::from(position) < MOST_COMPONENTS
                && horizontal <= MOST_SAMPLING_FACTOR
                && vertical <= MOST_SAMPLING_FACTOR
                && usize::from(quantisation_table) < MOST_COMPONENTS
                && horizontal.is_power_of_two()
                && vertical != 0;
            if !valid {
                return Err(Corrupt);
            }
            components.push(FrameComponent {
                id,
                horizontal,
                vertical,
                quantisation_table,
                dc_table: 0,
                ac_table: 0,
            });
        }
        self.seen_a_frame = true;
        self.components = components;
        Ok(())
    }

    fn read_picture_information(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        let mut length = cursor.word()?;
        if length < 2 {
            return Err(Corrupt);
        }
        if length > 5 {
            if cursor.exact(MOTION_JPEG_MARK.len())? == MOTION_JPEG_MARK {
                self.motion_jpeg = true;
            }
            length = length.wrapping_sub(5);
        }
        cursor.skip(usize::from(length.saturating_sub(2)));
        Ok(())
    }

    fn read_quantisation_tables(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        let mut left = cursor.word()?.checked_sub(2).ok_or(Corrupt)?;
        while left > 0 {
            let information = cursor.byte()?;
            let precision = information >> 4;
            let position = usize::from(information & 0x0f);
            let entry_bytes = 64_u16.wrapping_mul(u16::from(precision).wrapping_add(1));
            if entry_bytes.wrapping_add(1) > left {
                return Err(Corrupt);
            }
            let mut zigzag = [0_i32; 64];
            match precision {
                0 => {
                    for (slot, byte) in zigzag.iter_mut().zip(cursor.exact(64)?) {
                        *slot = i32::from(*byte);
                    }
                }
                1 => {
                    for slot in &mut zigzag {
                        *slot = i32::from(cursor.word()?);
                    }
                }
                _ => return Err(Corrupt),
            }
            left = left.wrapping_sub(entry_bytes.wrapping_add(1));
            let mut natural = [0_i32; 64];
            for (value, index) in zigzag.iter().zip(ZIGZAG_TO_NATURAL) {
                if let Some(slot) = natural.get_mut(index) {
                    *slot = *value;
                }
            }
            *self.quantisation_tables.get_mut(position).ok_or(Corrupt)? = Some(natural);
        }
        Ok(())
    }

    fn read_huffman_tables(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        let mut left = i32::from(cursor.word()?.checked_sub(2).ok_or(Corrupt)?);
        while left > 16 {
            let information = cursor.byte()?;
            let class = (information >> 4) & 0x0f;
            let index = usize::from(information & 0x0f);
            if index >= MOST_COMPONENTS || class > 1 {
                return Err(Corrupt);
            }
            let mut counts = [0_u8; PAST_THE_LONGEST_CODE];
            for (slot, byte) in counts.iter_mut().skip(1).zip(cursor.exact(16)?) {
                *slot = *byte;
            }
            left = left.wrapping_sub(17);
            let total: i32 = counts.iter().map(|count| i32::from(*count)).sum();
            if total > 256 || total > left {
                return Err(Corrupt);
            }
            left = left.wrapping_sub(total);
            let mut symbols = [0_u8; MOST_SYMBOLS];
            let read = cursor.exact(usize::try_from(total).map_err(|_| Corrupt)?)?;
            for (slot, byte) in symbols.iter_mut().zip(read) {
                *slot = *byte;
            }
            let (class, tables) = if class == 0 {
                (TableClass::Dc, &mut self.dc_tables)
            } else {
                (TableClass::Ac, &mut self.ac_tables)
            };
            let table = HuffmanTable::derived(&counts, symbols, class).ok_or(Corrupt)?;
            *tables.get_mut(index).ok_or(Corrupt)? = Some(table);
        }
        if left > 0 {
            return Err(Corrupt);
        }
        Ok(())
    }

    fn read_scan(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        let length = usize::from(cursor.word()?);
        let count = cursor.byte()?;
        self.scan.components = count;
        if length != 6_usize.wrapping_add(2_usize.wrapping_mul(usize::from(count)))
            || !(1..=4).contains(&count)
            || self.declared_components == 0
        {
            return Err(Corrupt);
        }
        self.scan.subsampled = false;
        let mut seen = [None; MOST_COMPONENTS];
        for scanned in 0..usize::from(count) {
            let id = cursor.byte()?;
            if seen.contains(&Some(id)) {
                return Err(Corrupt);
            }
            if let Some(slot) = seen.get_mut(scanned) {
                *slot = Some(id);
            }
            let tables = cursor.byte()?;
            let position = self
                .components
                .iter()
                .take(usize::from(self.declared_components))
                .position(|component| component.id == id)
                .ok_or(Corrupt)?;
            let component = self.components.get_mut(position).ok_or(Corrupt)?;
            component.dc_table = usize::from(tables >> 4);
            component.ac_table = usize::from(tables & 0x0f);
            if let Some(slot) = self.scan.order.get_mut(scanned) {
                *slot = position;
            }
            if component.vertical != 1 || component.horizontal != 1 {
                self.scan.subsampled = true;
            }
        }
        let spectral_start = cursor.byte()?;
        let spectral_end = cursor.byte()?;
        let approximation = cursor.byte()?;
        let valid = spectral_end <= LARGEST_SPECTRAL_INDEX
            && spectral_start <= LARGEST_SPECTRAL_INDEX
            && approximation >> 4 <= LARGEST_APPROXIMATION
            && approximation & 0x0f <= LARGEST_APPROXIMATION;
        self.scan.spectral_start = spectral_start;
        self.scan.spectral_end = spectral_end;
        self.scan.approximation_high = approximation >> 4;
        self.scan.approximation_low = approximation & 0x0f;
        if valid { Ok(()) } else { Err(Corrupt) }
    }

    fn read_restart_interval(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        if cursor.word()? != RESTART_INTERVAL_LENGTH {
            return Err(Corrupt);
        }
        self.restart_interval = usize::from(cursor.word()?);
        self.units_left = self.restart_interval;
        Ok(())
    }

    fn read_adobe(&mut self, cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
        let mut length = usize::from(cursor.word_or_zero());
        if length < 2 {
            return Err(Corrupt);
        }
        if cursor.peek_is(ADOBE_MARK)? {
            if length < ADOBE_SEGMENT_LENGTH {
                return Err(Corrupt);
            }
            cursor.skip(ADOBE_FIELDS_BEFORE_THE_TRANSFORM);
            cursor.skip(ADOBE_MARK.len());
            self.colours = match cursor.byte_or_zero() {
                0 => InputColours::Cmyk,
                1 => InputColours::YCbCr,
                2 => InputColours::Ycck,
                _ => return Err(Corrupt),
            };
            length = length.saturating_sub(ADOBE_SEGMENT_LENGTH);
        }
        cursor.skip(length);
        Ok(())
    }
}

pub(crate) struct MarksCounted {
    pub(crate) scans: u64,
    pub(crate) restarts: u64,
    pub(crate) longest_restart_interval: u64,
    segments: u64,
    huffman_tables: u64,
    colour_profiles: u64,
}

impl MarksCounted {
    pub(crate) fn of(object: &[u8]) -> Self {
        let mut counted = Self {
            scans: 0,
            restarts: 0,
            longest_restart_interval: 0,
            segments: 0,
            huffman_tables: 0,
            colour_profiles: 0,
        };
        let mut tables_counted_to = 0_usize;
        for (position, pair) in object.windows(MARK_LENGTH).enumerate() {
            let [MARK, byte] = *pair else {
                continue;
            };
            if byte == MARK || byte == STUFFING {
                continue;
            }
            counted.segments = counted.segments.saturating_add(1);
            let after = position.saturating_add(MARK_LENGTH);
            match Marker::of(byte) {
                Marker::StartOfScan => counted.scans = counted.scans.saturating_add(1),
                Marker::Restart => counted.restarts = counted.restarts.saturating_add(1),
                Marker::ColourProfile => {
                    counted.colour_profiles = counted.colour_profiles.saturating_add(1);
                }
                Marker::RestartInterval => {
                    counted.longest_restart_interval = counted
                        .longest_restart_interval
                        .max(restart_interval_in(segment_after(object, after)));
                }
                Marker::HuffmanTables => {
                    let segment = segment_after(object, after);
                    let tables = if position < tables_counted_to {
                        length_of_a_huffman_table(segment)
                            .map_or(0, |_| segment.len().div_ceil(HUFFMAN_TABLE_HEAD_LENGTH))
                    } else {
                        let (tables, length) = huffman_tables_in(segment);
                        tables_counted_to = position.saturating_add(length);
                        tables
                    };
                    counted.huffman_tables = counted
                        .huffman_tables
                        .saturating_add(u64::try_from(tables).unwrap_or(u64::MAX));
                }
                _ => {}
            }
        }
        counted
    }

    pub(crate) const fn records_kept_bytes(&self) -> u64 {
        self.colour_profiles
            .saturating_mul(RECORD_OF_A_COLOUR_PROFILE_BYTES)
    }

    pub(crate) const fn read_times(&self, readings: u64) -> PictureWork {
        PictureWork {
            segments_read: self.segments.saturating_mul(readings),
            huffman_tables_derived: self.huffman_tables.saturating_mul(readings),
            ..PictureWork::NONE
        }
    }
}

fn restart_interval_in(segment: &[u8]) -> u64 {
    match segment {
        [high, low] => u64::from(u16::from_be_bytes([*high, *low])),
        _ => 0,
    }
}

fn segment_after(object: &[u8], position: usize) -> &[u8] {
    let segment = object.get(position..).unwrap_or_default();
    let declared = match segment {
        [high, low, ..] => usize::from(u16::from_be_bytes([*high, *low])),
        _ => 0,
    };
    segment
        .get(2..declared.min(segment.len()))
        .unwrap_or_default()
}

fn huffman_tables_in(segment: &[u8]) -> (usize, usize) {
    let mut tables = 0_usize;
    let mut position = 0_usize;
    while let Some(length) = segment.get(position..).and_then(length_of_a_huffman_table) {
        tables = tables.saturating_add(1);
        position = position.saturating_add(length);
    }
    (tables, position)
}

fn length_of_a_huffman_table(rest: &[u8]) -> Option<usize> {
    let [information, counts @ ..] = rest.first_chunk::<HUFFMAN_TABLE_HEAD_LENGTH>()?;
    let symbols: usize = counts.iter().map(|count| usize::from(*count)).sum();
    let read_by_the_decoder = information >> 4 <= 1
        && usize::from(information & 0x0f) < MOST_COMPONENTS
        && symbols <= MOST_SYMBOLS;
    read_by_the_decoder.then(|| HUFFMAN_TABLE_HEAD_LENGTH.saturating_add(symbols))
}

fn read_exif(cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
    let mut length = usize::from(cursor.word_or_zero());
    length = length.checked_sub(2).ok_or(Corrupt)?;
    if length > EXIF_MARK.len() && cursor.peek_is(EXIF_MARK)? {
        cursor.skip(EXIF_MARK.len());
        length = length.wrapping_sub(EXIF_MARK.len());
        cursor.peek(length)?;
    } else if length > XMP_MARK.len() && cursor.peek_is(XMP_MARK)? {
        cursor.skip(XMP_MARK.len());
        length = length.wrapping_sub(XMP_MARK.len());
        cursor.peek(length)?;
    }
    cursor.skip(length);
    Ok(())
}

fn read_colour_profile(cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
    const ICC_FIELDS_AFTER_THE_MARK: usize = 2;
    const GAIN_MAP_VERSION_LENGTH: usize = 4;
    let mut length = usize::from(cursor.word_or_zero());
    length = length.checked_sub(2).ok_or(Corrupt)?;
    if length > ICC_MARK.len().wrapping_add(ICC_FIELDS_AFTER_THE_MARK)
        && cursor.peek_is(ICC_MARK)?
    {
        length = length.wrapping_sub(ICC_MARK.len());
        cursor.skip(ICC_MARK.len());
        cursor.byte_or_zero();
        cursor.byte_or_zero();
        length = length.wrapping_sub(ICC_FIELDS_AFTER_THE_MARK);
        cursor.peek(length)?;
    } else if length > GAIN_MAP_MARK.len() && cursor.peek_is(GAIN_MAP_MARK)? {
        length = length.saturating_sub(GAIN_MAP_MARK.len());
        cursor.skip(GAIN_MAP_MARK.len());
        if length == GAIN_MAP_VERSION_LENGTH {
            cursor.word_or_zero();
            cursor.word_or_zero();
            length = 0;
        } else if length > GAIN_MAP_VERSION_LENGTH {
            cursor.skip(cursor.peek(length)?.len());
            length = 0;
        }
    } else if length > MULTI_PICTURE_MARK.len() && cursor.peek_is(MULTI_PICTURE_MARK)? {
        length = length.saturating_sub(MULTI_PICTURE_MARK.len());
        cursor.skip(MULTI_PICTURE_MARK.len());
        cursor.skip(cursor.peek(length)?.len());
        length = 0;
    }
    cursor.skip(length);
    Ok(())
}

fn read_photoshop(cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
    let mut length = usize::from(cursor.word_or_zero());
    length = length.checked_sub(2).ok_or(Corrupt)?;
    if length > PHOTOSHOP_MARK.len() && cursor.peek_is(PHOTOSHOP_MARK)? {
        cursor.skip(PHOTOSHOP_MARK.len());
        length = length.wrapping_sub(PHOTOSHOP_MARK.len());
        cursor.peek(length)?;
    }
    cursor.skip(length);
    Ok(())
}

fn skip_segment(cursor: &mut ByteCursor<'_>) -> Result<(), Corrupt> {
    let length = cursor.word()?;
    if length < 2 {
        return Err(Corrupt);
    }
    cursor.skip(usize::from(length.wrapping_sub(2)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::MarksCounted;

    fn tables_marked(object: &[u8]) -> u64 {
        MarksCounted::of(object).huffman_tables
    }

    fn segment(tables: &[u8]) -> Vec<u8> {
        let length = u16::try_from(tables.len().saturating_add(2)).unwrap_or(0);
        [&[0xff, 0xc4][..], &length.to_be_bytes(), tables].concat()
    }

    fn table(information: u8, symbols: &[u8]) -> Vec<u8> {
        let mut table = vec![information];
        table.extend([0; 15]);
        table.push(u8::try_from(symbols.len()).unwrap_or(0));
        table.extend_from_slice(symbols);
        table
    }

    #[test]
    fn every_table_of_a_segment_is_counted() {
        let tables = [table(0, &[1, 2, 3]), table(0x13, &[]), table(0x10, &[7])].concat();
        assert_eq!(tables_marked(&segment(&tables)), 3);
        assert_eq!(tables_marked(&segment(&tables).repeat(2)), 6);
    }

    #[test]
    fn a_table_the_decoder_refuses_ends_the_count_of_its_segment() {
        for refused in [table(0x20, &[]), table(0x04, &[]), vec![0xff; 17]] {
            let tables = [table(0, &[1]), refused, table(0, &[1])].concat();
            assert_eq!(tables_marked(&segment(&tables)), 1);
        }
    }

    #[test]
    fn a_table_of_as_many_symbols_as_there_are_is_counted_and_one_of_more_is_not() {
        let table_of = |at_eight_bits: u8, at_nine_bits: u8| {
            let mut table = vec![0x10_u8];
            table.extend([0; 7]);
            table.extend([at_eight_bits, at_nine_bits]);
            table.extend([0; 7]);
            let symbols = usize::from(at_eight_bits).saturating_add(usize::from(at_nine_bits));
            table.extend(vec![0x11; symbols]);
            table
        };
        assert_eq!(tables_marked(&segment(&table_of(200, 56))), 1);
        assert_eq!(tables_marked(&segment(&table_of(200, 57))), 0);
    }

    #[test]
    fn tables_marked_inside_the_symbols_of_another_are_counted_too() {
        let hidden = segment(&table(0, &[]).repeat(4));
        let around = segment(&table(0x10, &hidden));
        assert!(tables_marked(&around) >= 5);
    }
}
