use std::ops::Range;

use crate::partition_tables::{SECTOR, checksum_guid_header, write_at};

const HEADER_BYTES: usize = 92;

pub fn numbered(sectors: usize, pieces: &[(usize, &[u8])]) -> Vec<u8> {
    let mut disk: Vec<u8> = (0..sectors)
        .flat_map(|sector| {
            format!("sector {sector} of the disk\n")
                .into_bytes()
                .into_iter()
                .cycle()
                .take(SECTOR)
        })
        .collect();
    for (sector, bytes) in pieces {
        write_at(&mut disk, sector * SECTOR, bytes);
    }
    disk
}

pub fn sectors_of(disk: &[u8], sectors: Range<usize>) -> Vec<u8> {
    disk[sectors.start * SECTOR..sectors.end * SECTOR].to_vec()
}

pub fn guid_header_with(disk: &mut [u8], sector: usize, field: usize, value: &[u8]) {
    let header = &mut disk[sector * SECTOR..sector * SECTOR + HEADER_BYTES];
    write_at(header, field, value);
    let stated = usize::from(header[12]);
    if stated == HEADER_BYTES {
        checksum_guid_header(header);
    } else {
        write_at(header, 16, &[0; 4]);
        let checksum = crate::partition_tables::crc32(&header[..stated]);
        write_at(header, 16, &checksum.to_le_bytes());
    }
}

pub fn with_both_guid_headers(disk: &[u8], field: usize, value: &[u8]) -> Vec<u8> {
    let mut disk = disk.to_vec();
    let last = disk.len() / SECTOR - 1;
    for sector in [1, last] {
        guid_header_with(&mut disk, sector, field, value);
    }
    disk
}
