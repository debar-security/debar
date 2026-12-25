use crate::iso_9660::structures_used::StructureRead;
use crate::stated_twice::StatedTwice;

pub const SHORTEST_RECORD: usize = 34;
pub const LONGEST_RECORD_READ: usize = NAME_AT + LONGEST_NAME;
pub const NAME_AT: usize = 33;
const LONGEST_NAME: usize = 255;
const EXTENDED_ATTRIBUTE_BLOCKS_AT: usize = 1;
const EXTENT_AT: usize = 2;
const SIZE_AT: usize = 10;
const FLAGS_AT: usize = 25;
const FILE_UNIT_AT: usize = 26;
const GAP_AT: usize = 27;
const NAME_LENGTH_AT: usize = 32;
const DIRECTORY: u8 = 2;
const GOES_ON_IN_THE_NEXT_RECORD: u8 = 0x80;
const ITSELF: u8 = 0;
const ITS_PARENT: u8 = 1;

#[derive(Debug, Clone, Copy)]
pub struct DirectoryRecord<'b> {
    bytes: &'b [u8],
    lies_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredExtent {
    pub block: u32,
    pub length: u32,
}

impl<'b> DirectoryRecord<'b> {
    pub const fn at_the_start_of(bytes: &'b [u8]) -> Self {
        Self {
            bytes,
            lies_at: None,
        }
    }

    pub const fn lying_at(self, address: u64) -> Self {
        Self {
            lies_at: Some(address),
            ..self
        }
    }

    fn byte(&self, at: usize) -> u8 {
        self.bytes.get(at).copied().unwrap_or(0)
    }

    pub fn length(&self) -> usize {
        usize::from(self.byte(0))
    }

    pub fn name_length(&self) -> usize {
        usize::from(self.byte(NAME_LENGTH_AT))
    }

    pub fn length_up_to_its_name(&self) -> usize {
        let whole = NAME_AT.saturating_add(self.name_length());
        whole.saturating_add(whole % 2)
    }

    pub fn name(&self) -> &'b [u8] {
        let named = self.bytes.get(NAME_AT..).unwrap_or_default();
        named.get(..self.name_length()).unwrap_or(named)
    }

    pub fn names_itself_or_its_parent(&self) -> bool {
        self.names_itself() || self.names_its_parent()
    }

    pub fn names_its_parent(&self) -> bool {
        self.name_length() == 1 && self.byte(NAME_AT) == ITS_PARENT
    }

    pub fn names_itself(&self) -> bool {
        self.name_length() == 1 && self.byte(NAME_AT) == ITSELF
    }

    pub fn is_a_directory(&self) -> bool {
        self.byte(FLAGS_AT) & DIRECTORY != 0
    }

    pub fn goes_on_in_the_next_record(&self) -> bool {
        self.byte(FLAGS_AT) & GOES_ON_IN_THE_NEXT_RECORD != 0
    }

    pub fn is_interleaved(&self) -> bool {
        self.byte(FILE_UNIT_AT) != 0 || self.byte(GAP_AT) != 0
    }

    pub fn blocks_read_and_skipped_in_turn(&self) -> Option<(u8, u8)> {
        let (unit, gap) = (self.byte(FILE_UNIT_AT), self.byte(GAP_AT));
        (unit != 0 && gap != 0).then_some((unit, gap))
    }

    pub fn extended_attribute_blocks(&self) -> u8 {
        self.byte(EXTENDED_ATTRIBUTE_BLOCKS_AT)
    }

    pub fn extent(&self) -> StatedTwice {
        StatedTwice::at(self.bytes, EXTENT_AT)
    }

    pub fn size(&self) -> StatedTwice {
        StatedTwice::at(self.bytes, SIZE_AT)
    }

    pub fn each_extent_stated(&self) -> impl Iterator<Item = (u32, u32)> + use<> {
        self.extent()
            .together_with(self.size())
            .each()
            .enumerate()
            .filter(|(nth, (block, length))| *nth == 0 || (*block != 0 && *length != 0))
            .map(|(_, stated)| stated)
    }

    pub fn a_mix_of_what_it_states_may_be_meant(&self) -> bool {
        let other_side = (
            self.extent().as_the_reference_does_not_read_it(),
            self.size().as_the_reference_does_not_read_it(),
        );
        !self.extent().agrees() && !self.size().agrees() && other_side != (0, 0)
    }

    pub fn as_the_reference_reads_it(&self) -> StoredExtent {
        StoredExtent {
            block: self
                .extent()
                .as_the_reference_reads_it()
                .wrapping_add(u32::from(self.extended_attribute_blocks())),
            length: self.size().as_the_reference_reads_it(),
        }
    }

    pub fn system_use(&self) -> &'b [u8] {
        self.bytes
            .get(self.length_up_to_its_name()..self.length())
            .unwrap_or_default()
    }

    pub const fn lies_at(&self) -> Option<u64> {
        self.lies_at
    }

    pub fn structure_read(&self) -> StructureRead<'b> {
        let whole = self.bytes.get(..self.length()).unwrap_or_default();
        StructureRead::of(whole).using(0..self.length_up_to_its_name().min(whole.len()))
    }

    pub fn fields_agree(&self) -> bool {
        let Some(
            [
                _,
                _,
                extent @ ..,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                volume_low,
                volume_high,
                volume_high_again,
                volume_low_again,
                name_length,
            ],
        ) = self.bytes.first_chunk::<NAME_AT>()
        else {
            return false;
        };
        let [
            e0,
            e1,
            e2,
            e3,
            e4,
            e5,
            e6,
            e7,
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
        ] = *extent;
        let block = u32::from_le_bytes([e0, e1, e2, e3]);
        *name_length != 0
            && block != 0
            && block == u32::from_be_bytes([e4, e5, e6, e7])
            && u32::from_le_bytes([s0, s1, s2, s3]) == u32::from_be_bytes([s4, s5, s6, s7])
            && volume_low == volume_low_again
            && volume_high == volume_high_again
            && self.bytes.len() >= NAME_AT.saturating_add(usize::from(*name_length))
    }

    pub fn length_fits(&self) -> bool {
        self.length() >= NAME_AT.saturating_add(self.name_length())
            && self.length() <= self.bytes.len()
            && self.name_length() > 0
    }
}
