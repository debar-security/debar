use std::ops::Range;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::zip::headers::{CENTRAL_HEADER_LENGTH, DeclaredSizes, LOCAL_HEADER_LENGTH};

const TOLD_IN_A_ZIP64_FIELD: u32 = 0xffff_ffff;
const ZIP64_FIELD: u16 = 0x0001;
const FIELD_HEADER_LENGTH: usize = 4;
const FULL_ZIP64_FIELD_LENGTH: u64 = 24;
const LONGEST_ZIP64_FIELD_LENGTH: u64 = 28;
const FIELD_HEADER_LENGTH_IN_AN_EXTRA: u16 = 4;
const SHORTEST_THAT_TELLS_ALL: u16 = 28;
const LATEST_COMPARED: usize = 8;
const FIELDS_WALKED_FOR_A_UNIT: u16 = 4;
const UNITS_FOR_A_ZIP64_FIELD: u64 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToldByACentralRecord {
    pub sizes: Option<DeclaredSizes>,
    pub local_header_at: Option<u64>,
}

pub fn told_by_a_central_record(
    object: &dyn ObjectBytes,
    record_at: u64,
    record: &Fields<'_>,
) -> Result<ToldByACentralRecord, InputError> {
    let in_four_bytes = [24, 20, 42].map(|field| record.u32_at(field));
    let extra = if in_four_bytes.contains(&TOLD_IN_A_ZIP64_FIELD) {
        let extra_at = record_at
            .saturating_add(CENTRAL_HEADER_LENGTH)
            .saturating_add(u64::from(record.u16_at(28)));
        read_within(object, extra_at, u64::from(record.u16_at(30)))?.unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut in_eight_bytes = zip64_field_in(&extra)
        .unwrap_or_default()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|value| u64::from_le_bytes(*value));
    let [real, compressed, local_header_at] = in_four_bytes.map(|value| {
        if value == TOLD_IN_A_ZIP64_FIELD {
            in_eight_bytes.next()
        } else {
            Some(u64::from(value))
        }
    });
    Ok(ToldByACentralRecord {
        sizes: compressed
            .zip(real)
            .map(|(compressed, real)| DeclaredSizes { compressed, real }),
        local_header_at,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadByOneWay {
    pub real: u64,
    pub compressed: u64,
    pub local_header_at: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SizesLeftUntold {
    pub real: bool,
    pub compressed: bool,
}

impl SizesLeftUntold {
    pub const fn either(self) -> bool {
        self.real || self.compressed
    }

    pub const fn and(self, other: Self) -> Self {
        Self {
            real: self.real || other.real,
            compressed: self.compressed || other.compressed,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HowFieldsAreRead {
    pub places_count_from: u64,
    pub left_untold_before: SizesLeftUntold,
    pub archive_has_a_zip64_record: bool,
}

#[derive(Debug, Default)]
pub struct EachWayTold {
    pub ways: Vec<ReadByOneWay>,
    pub fields_looked_at: u64,
    pub farthest_place_taken_in_turn: u64,
    pub left_untold: SizesLeftUntold,
}

pub fn each_way_a_central_record_tells(
    object: &dyn ObjectBytes,
    record_at: u64,
    record: &Fields<'_>,
    how: HowFieldsAreRead,
) -> Result<EachWayTold, InputError> {
    let [real, compressed, place] = [24, 20, 42].map(|field| record.u32_at(field));
    let moved = u64::from(place).wrapping_add(how.places_count_from);
    let raw = [u64::from(real), u64::from(compressed), moved];
    let sizes_wanted = [real, compressed].map(is_told_in_eight_bytes);
    let place_wanted = [
        is_told_in_eight_bytes(place),
        moved == u64::from(TOLD_IN_A_ZIP64_FIELD),
    ];
    let extra_length = record.u16_at(30);
    let may_take_all = how.archive_has_a_zip64_record && extra_length >= SHORTEST_THAT_TELLS_ALL;
    let asks = sizes_wanted.contains(&true)
        || place_wanted.contains(&true)
        || how.left_untold_before.either()
        || may_take_all;
    if !asks || extra_length < FIELD_HEADER_LENGTH_IN_AN_EXTRA {
        return Ok(EachWayTold::in_four_bytes(raw, sizes_wanted));
    }
    let extra_at = record_at
        .saturating_add(CENTRAL_HEADER_LENGTH)
        .saturating_add(u64::from(record.u16_at(28)));
    let extra = ExtraRead::of(object, extra_at, extra_length)?;
    let [real, compressed] = sizes_wanted;
    let mut told = EachWayTold::default();
    for [real, compressed] in with_those_left_untold([real, compressed], how.left_untold_before) {
        for (index, place) in place_wanted.into_iter().enumerate() {
            let are_moved = index == 0;
            if !are_moved && (how.places_count_from == 0 || place == place_wanted[0]) {
                continue;
            }
            told.by_each_program(
                &extra,
                Asked {
                    in_four_bytes: raw,
                    are_wanted: [real, compressed, place],
                    places_are_moved_by: if are_moved { how.places_count_from } else { 0 },
                    place_is_looked_at_once_moved: !are_moved,
                },
            );
        }
    }
    if may_take_all {
        told.by_a_field_that_tells_all(&extra, raw, how.places_count_from);
    }
    Ok(told)
}

pub fn each_way_a_local_header_tells(
    object: &dyn ObjectBytes,
    header_at: u64,
    header: &Fields<'_>,
    left_untold_before: SizesLeftUntold,
) -> Result<EachWayTold, InputError> {
    let [real, compressed] = [22, 18].map(|field| header.u32_at(field));
    let raw = [u64::from(real), u64::from(compressed), 0];
    let own = [real, compressed].map(is_told_in_eight_bytes);
    if !a_local_header_asks(header, left_untold_before) {
        return Ok(EachWayTold::in_four_bytes(raw, own));
    }
    let extra_at = header_at
        .saturating_add(LOCAL_HEADER_LENGTH)
        .saturating_add(u64::from(header.u16_at(26)));
    let extra = ExtraRead::of(object, extra_at, header.u16_at(28))?;
    let mut told = EachWayTold::default();
    let mut wanted = with_those_left_untold(own, left_untold_before);
    if own.contains(&true) && !wanted.contains(&[true, true]) {
        wanted.push([true, true]);
    }
    for [real, compressed] in wanted {
        told.by_each_program(
            &extra,
            Asked {
                in_four_bytes: raw,
                are_wanted: [real, compressed, false],
                places_are_moved_by: 0,
                place_is_looked_at_once_moved: false,
            },
        );
    }
    Ok(told)
}

pub fn sizes_however_its_zip64_field_is_read(
    archive: &Object<'_>,
    header_at: u64,
    header: &Fields<'_>,
) -> Result<Option<DeclaredSizes>, InputError> {
    charge_fields_walked(archive, header.u16_at(28))?;
    let told =
        each_way_a_local_header_tells(archive, header_at, header, SizesLeftUntold::default())?;
    told.charge_for_its_fields(&archive.work())?;
    Ok(match told.ways.as_slice() {
        [one] if !told.left_untold.either() => Some(DeclaredSizes {
            compressed: one.compressed,
            real: one.real,
        }),
        _ => None,
    })
}

pub fn charge_fields_walked(archive: &Object<'_>, extra_length: u16) -> Result<(), InputError> {
    let most_fields = extra_length.div_ceil(FIELD_HEADER_LENGTH_IN_AN_EXTRA);
    archive
        .work()
        .charge_within_the_budget(u64::from(most_fields.div_ceil(FIELDS_WALKED_FOR_A_UNIT)))
}

pub fn a_local_header_asks(header: &Fields<'_>, left_untold_before: SizesLeftUntold) -> bool {
    let own = [header.u32_at(18), header.u32_at(22)].map(is_told_in_eight_bytes);
    (own.contains(&true) || left_untold_before.either())
        && header.u16_at(28) >= FIELD_HEADER_LENGTH_IN_AN_EXTRA
}

pub fn place_after_a_field_taken_for_a_full_one(extra: &[u8], next_at: u64) -> Option<u64> {
    let field = zip64_fields_in(extra).next()?;
    let told = u64::try_from(field.len()).unwrap_or(u64::MAX);
    (told != LONGEST_ZIP64_FIELD_LENGTH).then(|| {
        next_at
            .saturating_add(LONGEST_ZIP64_FIELD_LENGTH)
            .saturating_sub(told)
    })
}

pub const fn is_negative(place: u64) -> bool {
    place > i64::MAX.cast_unsigned()
}

const fn is_told_in_eight_bytes(value: u32) -> bool {
    value == TOLD_IN_A_ZIP64_FIELD
}

fn with_those_left_untold(own: [bool; 2], left: SizesLeftUntold) -> Vec<[bool; 2]> {
    let [real, compressed] = own;
    let mut wanted = vec![own];
    for (with_real, with_compressed) in [(true, false), (false, true), (true, true)] {
        let one = [
            real || (with_real && left.real),
            compressed || (with_compressed && left.compressed),
        ];
        if !wanted.contains(&one) {
            wanted.push(one);
        }
    }
    wanted
}

struct ExtraRead {
    bytes_and_beyond: Vec<u8>,
    fields: Vec<Range<usize>>,
}

impl ExtraRead {
    fn of(object: &dyn ObjectBytes, at: u64, length: u16) -> Result<Self, InputError> {
        let most = u64::from(length).saturating_add(FULL_ZIP64_FIELD_LENGTH);
        let held = most.min(object.length().saturating_sub(at));
        let bytes_and_beyond = read_within(object, at, held)?.unwrap_or_default();
        let extra = bytes_and_beyond
            .get(..usize::from(length).min(bytes_and_beyond.len()))
            .unwrap_or_default();
        let fields = zip64_fields_in(extra).collect();
        Ok(Self {
            bytes_and_beyond,
            fields,
        })
    }
}

#[derive(Clone, Copy)]
struct Asked {
    in_four_bytes: [u64; 3],
    are_wanted: [bool; 3],
    places_are_moved_by: u64,
    place_is_looked_at_once_moved: bool,
}

impl EachWayTold {
    pub fn charge_for_its_fields(&self, work: &WorkMeter) -> Result<(), InputError> {
        work.charge_within_the_budget(
            self.fields_looked_at
                .saturating_mul(UNITS_FOR_A_ZIP64_FIELD),
        )
    }

    fn in_four_bytes(raw: [u64; 3], [real, compressed]: [bool; 2]) -> Self {
        let mut told = Self::default();
        told.note(raw);
        told.taken_in_turn(raw);
        told.left_untold = SizesLeftUntold { real, compressed };
        told
    }

    fn note(&mut self, [real, compressed, local_header_at]: [u64; 3]) {
        let way = ReadByOneWay {
            real,
            compressed,
            local_header_at,
        };
        if !self
            .ways
            .iter()
            .rev()
            .take(LATEST_COMPARED)
            .any(|known| *known == way)
        {
            self.ways.push(way);
        }
    }

    fn taken_in_turn(&mut self, [_, _, place]: [u64; 3]) {
        if !is_negative(place) {
            self.farthest_place_taken_in_turn = self.farthest_place_taken_in_turn.max(place);
        }
    }

    fn by_each_program(&mut self, extra: &ExtraRead, asked: Asked) {
        let untold = ToldSoFar {
            values: asked.in_four_bytes,
            are_wanted: asked.are_wanted,
        };
        let bytes = &extra.bytes_and_beyond;
        let moved_by = asked.places_are_moved_by;
        let mut within_each_field = untold;
        let mut past_each_field = untold;
        let mut with_sizes_told_again = untold;
        for field in &extra.fields {
            self.fields_looked_at = self.fields_looked_at.saturating_add(1);
            let past = field.start..bytes.len();
            let mut alone = untold;
            alone.take_in_turn(bytes, field.clone(), moved_by);
            self.note(alone.values);
            self.note(untold.each_at_its_place(bytes, field.start, moved_by));
            within_each_field.take_in_turn(bytes, field.clone(), moved_by);
            self.note(within_each_field.values);
            past_each_field.take_in_turn(bytes, past, moved_by);
            self.note(past_each_field.values);
            with_sizes_told_again.want_the_sizes_of(&untold);
            with_sizes_told_again.take_in_turn(bytes, field.clone(), moved_by);
            self.note(with_sizes_told_again.values);
        }
        if extra.fields.is_empty() {
            self.note(untold.values);
        }
        if !asked.place_is_looked_at_once_moved {
            self.taken_in_turn(past_each_field.values);
        }
        for left in [within_each_field, past_each_field] {
            let [real, compressed, _] = left.are_wanted;
            self.left_untold = self.left_untold.and(SizesLeftUntold { real, compressed });
        }
    }

    fn by_a_field_that_tells_all(&mut self, extra: &ExtraRead, raw: [u64; 3], moved_by: u64) {
        let all = ToldSoFar {
            values: raw,
            are_wanted: [true; 3],
        };
        let shortest = usize::try_from(FULL_ZIP64_FIELD_LENGTH).unwrap_or(usize::MAX);
        for field in &extra.fields {
            self.fields_looked_at = self.fields_looked_at.saturating_add(1);
            if field.len() >= shortest {
                self.note(all.each_at_its_place(&extra.bytes_and_beyond, field.start, moved_by));
            }
        }
    }
}

const PLACE_AMONG_THE_VALUES: usize = 2;

#[derive(Clone, Copy)]
struct ToldSoFar {
    values: [u64; 3],
    are_wanted: [bool; 3],
}

impl ToldSoFar {
    fn want_the_sizes_of(&mut self, untold: &Self) {
        for (is_wanted, was_wanted) in self
            .are_wanted
            .iter_mut()
            .zip(untold.are_wanted)
            .take(PLACE_AMONG_THE_VALUES)
        {
            *is_wanted = was_wanted;
        }
    }

    fn take_in_turn(&mut self, bytes: &[u8], within: Range<usize>, places_are_moved_by: u64) {
        let mut at = within.start;
        for (index, (value, is_wanted)) in
            self.values.iter_mut().zip(&mut self.are_wanted).enumerate()
        {
            let ends_at = at.saturating_add(8);
            if *is_wanted && ends_at <= within.end {
                let told = Fields::of(bytes).u64_at(at);
                *is_wanted = [u64::from(TOLD_IN_A_ZIP64_FIELD), u64::MAX].contains(&told);
                *value = moved_if_a_place(index, told, places_are_moved_by);
                at = ends_at;
            }
        }
    }

    fn each_at_its_place(&self, bytes: &[u8], starts_at: usize, moved_by: u64) -> [u64; 3] {
        let mut at = starts_at;
        let mut values = self.values;
        for (index, (value, is_wanted)) in values.iter_mut().zip(self.are_wanted).enumerate() {
            let ends_at = at.saturating_add(8);
            if is_wanted && ends_at <= bytes.len() {
                *value = moved_if_a_place(index, Fields::of(bytes).u64_at(at), moved_by);
            }
            at = ends_at;
        }
        values
    }
}

const fn moved_if_a_place(index: usize, told: u64, moved_by: u64) -> u64 {
    if index == PLACE_AMONG_THE_VALUES {
        told.wrapping_add(moved_by)
    } else {
        told
    }
}

fn zip64_fields_in(extra: &[u8]) -> impl Iterator<Item = Range<usize>> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        while let Some(head) = extra.get(at..at.saturating_add(FIELD_HEADER_LENGTH)) {
            let fields = Fields::of(head);
            let starts_at = at.saturating_add(FIELD_HEADER_LENGTH);
            at = starts_at.saturating_add(usize::from(fields.u16_at(2)));
            if fields.u16_at(0) == ZIP64_FIELD {
                return Some(starts_at..at.min(extra.len()));
            }
        }
        None
    })
}

pub fn compressed_size_in_a_local_header(extra: &[u8]) -> Option<u64> {
    zip64_field_in(extra)
        .filter(|field| field.len() >= 16)
        .map(|field| Fields::of(field).u64_at(8))
}

fn zip64_field_in(extra: &[u8]) -> Option<&[u8]> {
    let mut rest = extra;
    while let Some((head, body)) = rest.split_at_checked(FIELD_HEADER_LENGTH) {
        let fields = Fields::of(head);
        let (field, after) = body.split_at_checked(usize::from(fields.u16_at(2)))?;
        if fields.u16_at(0) == ZIP64_FIELD {
            return Some(field);
        }
        rest = after;
    }
    None
}
