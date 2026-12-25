pub const SECTOR: usize = 512;
pub const STATUS_AT: usize = 446;
pub const GUID_ENTRIES: usize = 128;
pub const PROTECTIVE: u8 = 0xee;
const SLOT: usize = 16;
const GUID_HEADER: usize = 92;
const GUID_ENTRY_FIELDS: usize = 128;
const REFLECTED_CRC32: u32 = 0xedb8_8320;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub status: u8,
    pub holds: u8,
    pub first: u32,
    pub sectors: u32,
}

#[must_use]
pub const fn slot(holds: u8, first: u32, sectors: u32) -> Slot {
    Slot {
        status: 0,
        holds,
        first,
        sectors,
    }
}

pub fn write_at(disk: &mut [u8], at: usize, bytes: &[u8]) {
    for (place, byte) in disk.iter_mut().skip(at).zip(bytes) {
        *place = *byte;
    }
}

#[must_use]
pub fn disk_holding(sectors: usize, pieces: &[(usize, &[u8])]) -> Vec<u8> {
    let mut disk = vec![0u8; sectors.saturating_mul(SECTOR)];
    for (sector, bytes) in pieces {
        write_at(&mut disk, sector.saturating_mul(SECTOR), bytes);
    }
    disk
}

#[must_use]
pub fn boot_record(boot_code: &[u8], slots: &[Slot]) -> Vec<u8> {
    let mut record = vec![0u8; SECTOR];
    write_at(&mut record, 0, boot_code);
    for (number, slot) in slots.iter().enumerate() {
        let at = STATUS_AT.saturating_add(number.saturating_mul(SLOT));
        write_at(&mut record, at, &[slot.status]);
        write_at(&mut record, at.saturating_add(4), &[slot.holds]);
        write_at(&mut record, at.saturating_add(8), &slot.first.to_le_bytes());
        write_at(
            &mut record,
            at.saturating_add(12),
            &slot.sectors.to_le_bytes(),
        );
    }
    write_at(&mut record, 510, &[0x55, 0xaa]);
    record
}

#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut checksum = u32::MAX;
    for byte in bytes {
        checksum ^= u32::from(*byte);
        for _ in 0..8 {
            let carried = checksum & 1 == 1;
            checksum >>= 1u32;
            if carried {
                checksum ^= REFLECTED_CRC32;
            }
        }
    }
    !checksum
}

#[derive(Debug, Clone)]
pub struct GuidDisk {
    pub sector_size: usize,
    pub sectors: usize,
    pub ranges: Vec<(u64, u64)>,
    pub entry_size: usize,
    pub boot_record: Vec<u8>,
}

impl GuidDisk {
    #[must_use]
    pub fn of(sector_size: usize, sectors: usize, ranges: &[(u64, u64)]) -> Self {
        let behind_the_first = u32::try_from(sectors.saturating_sub(1)).unwrap_or(u32::MAX);
        Self {
            sector_size,
            sectors,
            ranges: ranges.to_vec(),
            entry_size: GUID_ENTRY_FIELDS,
            boot_record: boot_record(b"", &[slot(PROTECTIVE, 1, behind_the_first)]),
        }
    }

    fn table(&self) -> Vec<u8> {
        let mut table = vec![0u8; self.entry_size.saturating_mul(GUID_ENTRIES)];
        for (entry, (first, last)) in table.chunks_mut(self.entry_size.max(1)).zip(&self.ranges) {
            write_at(entry, 0, &[0xa2; 16]);
            write_at(entry, 16, &[0x77; 16]);
            write_at(entry, 32, &first.to_le_bytes());
            write_at(entry, 40, &last.to_le_bytes());
        }
        table
    }

    fn sectors_of_a_table(&self) -> usize {
        self.entry_size
            .saturating_mul(GUID_ENTRIES)
            .div_ceil(self.sector_size.max(1))
    }

    fn header(&self, own: usize, other: usize, table_at: usize) -> Vec<u8> {
        let wide = |number: usize| u64::try_from(number).unwrap_or(u64::MAX).to_le_bytes();
        let narrow = |number: usize| u32::try_from(number).unwrap_or(u32::MAX).to_le_bytes();
        let last = self.sectors.saturating_sub(1);
        let first_usable = self.sectors_of_a_table().saturating_add(2);
        let last_usable = last
            .saturating_sub(self.sectors_of_a_table())
            .saturating_sub(1);
        let mut header = vec![0u8; GUID_HEADER];
        write_at(&mut header, 0, b"EFI PART\0\0\x01\0");
        write_at(&mut header, 12, &narrow(GUID_HEADER));
        write_at(&mut header, 24, &wide(own));
        write_at(&mut header, 32, &wide(other));
        write_at(&mut header, 40, &wide(first_usable));
        write_at(&mut header, 48, &wide(last_usable));
        write_at(&mut header, 56, &[0x5a; 16]);
        write_at(&mut header, 72, &wide(table_at));
        write_at(&mut header, 80, &narrow(GUID_ENTRIES));
        write_at(&mut header, 84, &narrow(self.entry_size));
        write_at(&mut header, 88, &crc32(&self.table()).to_le_bytes());
        checksum_guid_header(&mut header);
        header
    }

    #[must_use]
    pub fn written(&self, pieces: &[(usize, &[u8])]) -> Vec<u8> {
        let at = |sector: usize| sector.saturating_mul(self.sector_size);
        let mut disk = vec![0u8; at(self.sectors)];
        for (sector, bytes) in pieces {
            write_at(&mut disk, at(*sector), bytes);
        }
        let last = self.sectors.saturating_sub(1);
        let second_table = last.saturating_sub(self.sectors_of_a_table());
        write_at(&mut disk, 0, &self.boot_record);
        write_at(&mut disk, at(1), &self.header(1, last, 2));
        write_at(&mut disk, at(2), &self.table());
        write_at(&mut disk, at(second_table), &self.table());
        write_at(&mut disk, at(last), &self.header(last, 1, second_table));
        disk
    }
}

pub fn checksum_guid_header(header: &mut [u8]) {
    write_at(header, 16, &[0; 4]);
    let checksum = crc32(header.get(..GUID_HEADER).unwrap_or_default());
    write_at(header, 16, &checksum.to_le_bytes());
}

#[derive(Debug, Clone, Copy)]
pub struct AppleRange {
    pub name: &'static [u8],
    pub holds: &'static [u8],
    pub first: u32,
    pub blocks: u32,
}

#[must_use]
pub fn apple_disk(
    block_size: u16,
    sectors: usize,
    ranges: &[AppleRange],
    pieces: &[(usize, &[u8])],
) -> Vec<u8> {
    let entries = ranges.len().saturating_add(1);
    let counted = u32::try_from(entries).unwrap_or(u32::MAX);
    let step = if block_size == 2048 {
        SECTOR
    } else {
        usize::from(block_size)
    };
    let mut disk = disk_holding(sectors, pieces);
    let blocks = disk
        .len()
        .checked_div(usize::from(block_size))
        .and_then(|blocks| u32::try_from(blocks).ok())
        .unwrap_or_default();
    write_at(&mut disk, 0, b"ER");
    write_at(&mut disk, 2, &block_size.to_be_bytes());
    write_at(&mut disk, 4, &blocks.to_be_bytes());
    let map = AppleRange {
        name: b"Apple",
        holds: b"Apple_partition_map",
        first: 1,
        blocks: counted,
    };
    for (number, range) in std::iter::once(&map).chain(ranges).enumerate() {
        let at = number.saturating_add(1).saturating_mul(step);
        write_at(&mut disk, at, b"PM\0\0");
        write_at(&mut disk, at.saturating_add(4), &counted.to_be_bytes());
        write_at(&mut disk, at.saturating_add(8), &range.first.to_be_bytes());
        write_at(
            &mut disk,
            at.saturating_add(12),
            &range.blocks.to_be_bytes(),
        );
        write_at(&mut disk, at.saturating_add(16), range.name);
        write_at(&mut disk, at.saturating_add(48), range.holds);
    }
    disk
}
