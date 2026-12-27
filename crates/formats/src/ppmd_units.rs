pub const UNIT_BYTES: u32 = 12;
pub const STATE_BYTES: u32 = 6;
const INDEXES: usize = 38;
const LARGEST_INDEX: usize = INDEXES - 1;
const LARGEST_BLOCK_UNITS: u32 = 128;
const BLOCK_SIZES: usize = 128;
const UNITS_OF_INDEX: [u8; INDEXES] = [
    1, 2, 3, 4, 6, 8, 10, 12, 15, 18, 21, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76,
    80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124, 128,
];
const FREE_STAMP: u16 = 0;
const GUARD_STAMP: u16 = 1;
const GLUED_UNITS_BELOW: u32 = 0x1_0000;
const STEPS_FOR_A_BLOCK_JOINED: u32 = 12;
const STEPS_FOR_A_BLOCK_NOT_LISTED_AS_FREE: u32 = 20;
const STEPS_FOR_A_BLOCK_SPLIT: u32 = 20;
const GLUES_BEFORE_THE_NEXT: u32 = 255;
const UNITS_FIELD: u32 = 2;
const NEXT_FIELD: u32 = 4;
const TEXT_EIGHTHS_KEPT_FOR_UNITS: u32 = 7;
const EIGHTHS: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Broken,
    Refused,
}

pub trait Steps {
    fn take(&mut self, steps: u32) -> Result<(), Stop>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SizesOfBlocks(u64);

impl SizesOfBlocks {
    const NONE: Self = Self(0);

    fn of(index: usize) -> Self {
        Self(
            u32::try_from(index)
                .ok()
                .and_then(|index| 1u64.checked_shl(index))
                .unwrap_or(0),
        )
    }

    const fn and_smaller(self) -> Self {
        Self(self.0 | self.0.wrapping_sub(1))
    }

    const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    fn smallest(self) -> Option<usize> {
        if self == Self::NONE {
            return None;
        }
        usize::try_from(self.0.trailing_zeros()).ok()
    }
}

pub struct UnitArea {
    size: u32,
    text: u32,
    units_start: u32,
    low_unit: u32,
    high_unit: u32,
    glues_left: u32,
    free: [u32; INDEXES],
    sizes_that_were_freed: SizesOfBlocks,
    index_of_units: [u8; BLOCK_SIZES],
}

impl UnitArea {
    pub fn new(size: u32) -> Self {
        let mut index_of_units = [0u8; BLOCK_SIZES];
        let mut index = 0u8;
        for (units, slot) in (1u8..).zip(index_of_units.iter_mut()) {
            if UNITS_OF_INDEX
                .get(usize::from(index))
                .copied()
                .unwrap_or(u8::MAX)
                < units
            {
                index = index.saturating_add(1);
            }
            *slot = index;
        }
        Self {
            size,
            text: 0,
            units_start: 0,
            low_unit: 0,
            high_unit: 0,
            glues_left: 0,
            free: [0; INDEXES],
            sizes_that_were_freed: SizesOfBlocks::NONE,
            index_of_units,
        }
    }

    pub fn restart(&mut self) {
        self.free = [0; INDEXES];
        self.sizes_that_were_freed = SizesOfBlocks::NONE;
        self.text = 0;
        self.high_unit = self.size;
        let units_bytes = (self.size / EIGHTHS / UNIT_BYTES)
            .wrapping_mul(TEXT_EIGHTHS_KEPT_FOR_UNITS)
            .wrapping_mul(UNIT_BYTES);
        self.units_start = self.high_unit.wrapping_sub(units_bytes);
        self.low_unit = self.units_start;
        self.glues_left = 0;
    }

    pub const fn units_start(&self) -> u32 {
        self.units_start
    }

    pub const fn text(&self) -> u32 {
        self.text
    }

    pub fn top_unit(&mut self) -> u32 {
        self.high_unit = self.high_unit.wrapping_sub(UNIT_BYTES);
        self.high_unit
    }

    pub fn low_units(&mut self, count: u32) -> u32 {
        let taken = self.low_unit;
        self.low_unit = taken.wrapping_add(count.wrapping_mul(UNIT_BYTES));
        taken
    }

    pub fn text_written(&mut self, heap: &mut [u8], symbol: u8) -> Result<bool, Stop> {
        set_u8(heap, self.text, symbol)?;
        self.text = self.text.wrapping_add(1);
        Ok(self.text >= self.units_start)
    }

    pub fn text_stepped_back(&mut self) {
        self.text = self.text.wrapping_sub(1);
    }

    pub fn index_for(&self, units: u32) -> Result<usize, Stop> {
        let at =
            usize::try_from(units.checked_sub(1).ok_or(Stop::Broken)?).map_err(|_| Stop::Broken)?;
        self.index_of_units
            .get(at)
            .map(|index| usize::from(*index))
            .ok_or(Stop::Broken)
    }

    fn next_larger_with_a_free_block(&mut self, index: usize) -> Option<usize> {
        let not_larger = SizesOfBlocks::of(index).and_smaller();
        loop {
            let larger = self.sizes_that_were_freed.without(not_larger).smallest()?;
            if self.free.get(larger).is_some_and(|head| *head != 0) {
                return Some(larger);
            }
            self.sizes_that_were_freed = self
                .sizes_that_were_freed
                .without(SizesOfBlocks::of(larger));
        }
    }

    pub fn inserted(&mut self, heap: &mut [u8], node: u32, index: usize) -> Result<(), Stop> {
        let first_free = self.free.get_mut(index).ok_or(Stop::Broken)?;
        set_u32(heap, node, *first_free)?;
        *first_free = node;
        self.sizes_that_were_freed = self.sizes_that_were_freed.and(SizesOfBlocks::of(index));
        Ok(())
    }

    pub fn removed(&mut self, heap: &[u8], index: usize) -> Result<Option<u32>, Stop> {
        let first_free = self.free.get_mut(index).ok_or(Stop::Broken)?;
        let node = *first_free;
        if node == 0 {
            return Ok(None);
        }
        *first_free = u32_at(heap, node)?;
        Ok(Some(node))
    }

    pub fn allocated<S: Steps>(
        &mut self,
        heap: &mut [u8],
        index: usize,
        steps: &mut S,
    ) -> Result<Option<u32>, Stop> {
        if let Some(node) = self.removed(heap, index)? {
            return Ok(Some(node));
        }
        let bytes = units_of(index)?.wrapping_mul(UNIT_BYTES);
        if self.high_unit.wrapping_sub(self.low_unit) >= bytes {
            let taken = self.low_unit;
            self.low_unit = taken.wrapping_add(bytes);
            return Ok(Some(taken));
        }
        self.allocated_rarely(heap, index, steps)
    }

    pub fn context_unit<S: Steps>(
        &mut self,
        heap: &mut [u8],
        steps: &mut S,
    ) -> Result<Option<u32>, Stop> {
        if self.high_unit != self.low_unit {
            return Ok(Some(self.top_unit()));
        }
        if let Some(node) = self.removed(heap, 0)? {
            return Ok(Some(node));
        }
        self.allocated_rarely(heap, 0, steps)
    }

    pub fn split<S: Steps>(
        &mut self,
        heap: &mut [u8],
        block: u32,
        old_index: usize,
        new_index: usize,
        steps: &mut S,
    ) -> Result<(), Stop> {
        steps.take(STEPS_FOR_A_BLOCK_SPLIT)?;
        let kept = units_of(new_index)?;
        let left = units_of(old_index)?.wrapping_sub(kept);
        let rest = block.wrapping_add(kept.wrapping_mul(UNIT_BYTES));
        self.inserted_as_blocks(heap, rest, left)
    }

    fn allocated_rarely<S: Steps>(
        &mut self,
        heap: &mut [u8],
        index: usize,
        steps: &mut S,
    ) -> Result<Option<u32>, Stop> {
        if self.glues_left == 0 {
            self.glued(heap, steps)?;
            if let Some(node) = self.removed(heap, index)? {
                return Ok(Some(node));
            }
        }
        steps.take(STEPS_FOR_A_BLOCK_NOT_LISTED_AS_FREE)?;
        let Some(larger) = self.next_larger_with_a_free_block(index) else {
            let bytes = units_of(index)?.wrapping_mul(UNIT_BYTES);
            self.glues_left = self.glues_left.wrapping_sub(1);
            if self.units_start.wrapping_sub(self.text) > bytes {
                self.units_start = self.units_start.wrapping_sub(bytes);
                return Ok(Some(self.units_start));
            }
            return Ok(None);
        };
        let block = self.removed(heap, larger)?.ok_or(Stop::Broken)?;
        self.split(heap, block, larger, index, steps)?;
        Ok(Some(block))
    }

    fn glued<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), Stop> {
        self.glues_left = GLUES_BEFORE_THE_NEXT;
        if self.low_unit != self.high_unit {
            set_u16(heap, self.low_unit, GUARD_STAMP)?;
        }
        let mut listed = 0u32;
        for index in 0..INDEXES {
            let units = units_of(index)?;
            let mut next = std::mem::take(self.free.get_mut(index).ok_or(Stop::Broken)?);
            while next != 0 {
                steps.take(STEPS_FOR_A_BLOCK_JOINED)?;
                let node = next;
                next = u32_at(heap, node)?;
                set_u16(heap, node, FREE_STAMP)?;
                set_units(heap, node, units)?;
                set_u32(heap, node.wrapping_add(NEXT_FIELD), listed)?;
                listed = node;
            }
        }
        let listed = joined(heap, listed, steps)?;
        self.listed_as_free(heap, listed, steps)
    }

    fn listed_as_free<S: Steps>(
        &mut self,
        heap: &mut [u8],
        listed: u32,
        steps: &mut S,
    ) -> Result<(), Stop> {
        let mut next = listed;
        while next != 0 {
            steps.take(STEPS_FOR_A_BLOCK_JOINED)?;
            let node = next;
            let units = units_at(heap, node)?;
            next = u32_at(heap, node.wrapping_add(NEXT_FIELD))?;
            if units != 0 {
                self.inserted_as_blocks(heap, node, units)?;
            }
        }
        Ok(())
    }

    fn inserted_as_blocks(&mut self, heap: &mut [u8], at: u32, units: u32) -> Result<(), Stop> {
        let mut node = at;
        let mut left = units;
        while left > LARGEST_BLOCK_UNITS {
            self.inserted(heap, node, LARGEST_INDEX)?;
            left = left.wrapping_sub(LARGEST_BLOCK_UNITS);
            node = node.wrapping_add(LARGEST_BLOCK_UNITS.wrapping_mul(UNIT_BYTES));
        }
        let mut index = self.index_for(left)?;
        if units_of(index)? != left {
            index = index.checked_sub(1).ok_or(Stop::Broken)?;
            let kept = units_of(index)?;
            let rest_index = usize::try_from(left.wrapping_sub(kept).wrapping_sub(1))
                .map_err(|_| Stop::Broken)?;
            self.inserted(
                heap,
                node.wrapping_add(kept.wrapping_mul(UNIT_BYTES)),
                rest_index,
            )?;
        }
        self.inserted(heap, node, index)
    }
}

fn joined<S: Steps>(heap: &mut [u8], listed: u32, steps: &mut S) -> Result<u32, Stop> {
    let mut start = listed;
    let mut before: Option<u32> = None;
    let mut next = listed;
    while next != 0 {
        steps.take(STEPS_FOR_A_BLOCK_JOINED)?;
        let node = next;
        let mut units = units_at(heap, node)?;
        next = u32_at(heap, node.wrapping_add(NEXT_FIELD))?;
        if units == 0 {
            match before {
                None => start = next,
                Some(earlier) => set_u32(heap, earlier.wrapping_add(NEXT_FIELD), next)?,
            }
            continue;
        }
        before = Some(node);
        loop {
            let following = node.wrapping_add(units.wrapping_mul(UNIT_BYTES));
            units = units.wrapping_add(units_at(heap, following)?);
            if u16_at(heap, following)? != FREE_STAMP || units >= GLUED_UNITS_BELOW {
                break;
            }
            steps.take(STEPS_FOR_A_BLOCK_JOINED)?;
            set_units(heap, node, units)?;
            set_units(heap, following, 0)?;
        }
    }
    Ok(start)
}

pub fn units_of(index: usize) -> Result<u32, Stop> {
    UNITS_OF_INDEX
        .get(index)
        .map(|units| u32::from(*units))
        .ok_or(Stop::Broken)
}

fn units_at(heap: &[u8], node: u32) -> Result<u32, Stop> {
    u16_at(heap, node.wrapping_add(UNITS_FIELD)).map(u32::from)
}

fn set_units(heap: &mut [u8], node: u32, units: u32) -> Result<(), Stop> {
    set_u16(heap, node.wrapping_add(UNITS_FIELD), low_16(units))
}

pub fn low_16(value: u32) -> u16 {
    u16::try_from(value & u32::from(u16::MAX)).unwrap_or(0)
}

pub fn low_8(value: u32) -> u8 {
    u8::try_from(value & u32::from(u8::MAX)).unwrap_or(0)
}

#[inline]
pub fn record<const N: usize>(heap: &[u8], at: u32) -> Result<&[u8; N], Stop> {
    let start = usize::try_from(at).map_err(|_| Stop::Broken)?;
    let end = start.checked_add(N).ok_or(Stop::Broken)?;
    heap.get(start..end)
        .and_then(|bytes| bytes.first_chunk())
        .ok_or(Stop::Broken)
}

#[inline]
pub fn record_mut<const N: usize>(heap: &mut [u8], at: u32) -> Result<&mut [u8; N], Stop> {
    let start = usize::try_from(at).map_err(|_| Stop::Broken)?;
    let end = start.checked_add(N).ok_or(Stop::Broken)?;
    heap.get_mut(start..end)
        .and_then(|bytes| bytes.first_chunk_mut())
        .ok_or(Stop::Broken)
}

pub fn u8_at(heap: &[u8], at: u32) -> Result<u8, Stop> {
    record(heap, at).copied().map(u8::from_le_bytes)
}

pub fn u16_at(heap: &[u8], at: u32) -> Result<u16, Stop> {
    record(heap, at).copied().map(u16::from_le_bytes)
}

pub fn u32_at(heap: &[u8], at: u32) -> Result<u32, Stop> {
    record(heap, at).copied().map(u32::from_le_bytes)
}

pub fn set_u8(heap: &mut [u8], at: u32, value: u8) -> Result<(), Stop> {
    *record_mut(heap, at)? = value.to_le_bytes();
    Ok(())
}

pub fn set_u16(heap: &mut [u8], at: u32, value: u16) -> Result<(), Stop> {
    *record_mut(heap, at)? = value.to_le_bytes();
    Ok(())
}

pub fn set_u32(heap: &mut [u8], at: u32, value: u32) -> Result<(), Stop> {
    *record_mut(heap, at)? = value.to_le_bytes();
    Ok(())
}

pub fn moved(heap: &mut [u8], from: u32, to: u32, bytes: u32) -> Result<(), Stop> {
    let start = usize::try_from(from).map_err(|_| Stop::Broken)?;
    let length = usize::try_from(bytes).map_err(|_| Stop::Broken)?;
    let end = start.checked_add(length).ok_or(Stop::Broken)?;
    let destination = usize::try_from(to).map_err(|_| Stop::Broken)?;
    if end > heap.len()
        || destination
            .checked_add(length)
            .is_none_or(|last| last > heap.len())
    {
        return Err(Stop::Broken);
    }
    heap.copy_within(start..end, destination);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn every_block_size_up_to_the_largest_has_the_smallest_index_that_holds_it() {
        let units = UnitArea::new(1 << 20);
        assert_eq!(units.index_for(1), Ok(0));
        assert_eq!(units.index_for(5), Ok(4));
        assert_eq!(units.index_for(6), Ok(4));
        assert_eq!(units.index_for(7), Ok(5));
        assert_eq!(units.index_for(128), Ok(LARGEST_INDEX));
        assert_eq!(units.index_for(129), Err(Stop::Broken));
    }

    #[test]
    fn a_field_outside_the_heap_is_broken_and_not_read() {
        let heap = [0u8; 12];
        assert_eq!(u32_at(&heap, 8), Ok(0));
        assert_eq!(u32_at(&heap, 9), Err(Stop::Broken));
        assert_eq!(u32_at(&heap, u32::MAX), Err(Stop::Broken));
    }
    struct Counted(u32);

    impl Steps for Counted {
        fn take(&mut self, steps: u32) -> Result<(), Stop> {
            self.0 = self.0.wrapping_add(steps);
            Ok(())
        }
    }

    #[test]
    fn free_blocks_are_joined_for_a_charge_for_each_block_on_each_walk_over_them() {
        const FREE_BLOCKS: u32 = 1_000;
        let mut units = UnitArea::new(1 << 20);
        units.restart();
        let mut heap = vec![0u8; 1 << 20];
        let blocks: Vec<u32> = (0..FREE_BLOCKS)
            .map(|_| {
                let block = units.low_units(1);
                units.low_units(1);
                block
            })
            .collect();
        for block in &blocks {
            assert_eq!(set_u16(&mut heap, block + UNIT_BYTES, GUARD_STAMP), Ok(()));
            assert_eq!(units.inserted(&mut heap, *block, 0), Ok(()));
        }
        let mut steps = Counted(0);
        assert_eq!(units.glued(&mut heap, &mut steps), Ok(()));
        assert_eq!(steps.0, FREE_BLOCKS * 36);
        assert_ne!(units.free[0], 0);
    }

    #[test]
    fn a_unit_no_list_holds_is_charged_each_time_it_is_sought_and_split_off() {
        let mut units = UnitArea::new(1 << 20);
        units.restart();
        let mut heap = vec![0u8; 1 << 20];
        units.low_unit = units.high_unit;
        units.glues_left = GLUES_BEFORE_THE_NEXT;
        let mut steps = Counted(0);
        for sought in 1..=10 {
            assert!(units.context_unit(&mut heap, &mut steps).unwrap().is_some());
            assert_eq!(steps.0, sought * STEPS_FOR_A_BLOCK_NOT_LISTED_AS_FREE);
        }

        let block = units.units_start;
        assert_eq!(units.inserted(&mut heap, block, 5), Ok(()));
        let mut steps = Counted(0);
        assert_eq!(units.context_unit(&mut heap, &mut steps), Ok(Some(block)));
        assert_eq!(
            steps.0,
            STEPS_FOR_A_BLOCK_NOT_LISTED_AS_FREE + STEPS_FOR_A_BLOCK_SPLIT
        );
        assert_eq!(units.next_larger_with_a_free_block(5), None);
        assert!(units.next_larger_with_a_free_block(0).is_some());
    }
}
