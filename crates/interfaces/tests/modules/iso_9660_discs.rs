use debar_formats::ISO_9660_IMAGES;

use crate::iso_9660_image::{self, DIRECTORY, Fields};
use crate::optical_image_scans::{Scanned, scanned_by};

pub const SECTOR: usize = 2048;
pub const DESCRIPTORS: usize = 16;
pub const PRIMARY: u8 = 1;
pub const SUPPLEMENTARY: u8 = 2;
pub const TERMINATOR: u8 = 0xff;
pub const JOLIET: &[u8] = b"%/E";
pub const ROOT: usize = 24;
pub const CATALOG: usize = 28;
pub const INNER: usize = 32;
pub const FIRST: usize = 40;
pub const SECOND: usize = 44;
pub const BOOT: usize = 48;
pub const FLOPPY: u8 = 1;
pub const HARD_DISK: u8 = 4;
pub const HOLDS_A_DRIVER: u8 = 0x40;
pub const FLOPPY_BYTES: usize = 1_228_800;
pub const NAMED: &str = "DamagedStructure";
pub const NOT_ACCOUNTED_FOR: &str = "Content(\"bytes-in-use\") NotAccountedFor";

pub struct Disc(pub Vec<u8>);

impl Disc {
    pub fn of(root: &[Vec<u8>]) -> Self {
        Self(vec![0; 64 * SECTOR])
            .with(ROOT, &listing(ROOT, root))
            .with(FIRST, &text("first"))
            .with(SECOND, &text("second"))
            .described_at(DESCRIPTORS, &[descriptor(PRIMARY, b"", ROOT), terminator()])
    }

    pub fn with(mut self, sector: usize, bytes: &[u8]) -> Self {
        let at = sector * SECTOR;
        if self.0.len() < at + bytes.len() {
            self.0
                .resize((at + bytes.len()).next_multiple_of(SECTOR), 0);
        }
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        self
    }

    pub fn described_at(self, sector: usize, descriptors: &[Vec<u8>]) -> Self {
        self.with(sector, &descriptors.concat())
    }

    pub fn booting(self, entries: &[[u8; 32]]) -> Self {
        let mut validation = [0; 32];
        validation[0] = 1;
        validation[30..].copy_from_slice(&[0x55, 0xaa]);
        let catalog = [&[validation], entries].concat().concat();
        let mut record = iso_9660_image::descriptor(0, b"", b"");
        record[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
        record[71..75].copy_from_slice(&low(CATALOG));
        self.with(CATALOG, &catalog).described_at(
            DESCRIPTORS,
            &[descriptor(PRIMARY, b"", ROOT), record, terminator()],
        )
    }

    pub fn changed(mut self, sector: usize, at: usize, byte: u8) -> Self {
        self.0[sector * SECTOR + at] = byte;
        self
    }

    pub fn cut_to(mut self, length: usize) -> Self {
        self.0.truncate(length);
        self
    }

    pub fn scanned(&self) -> Scanned {
        self.scanned_with_the_files(&[])
    }

    fn scanned_with_the_files(&self, names: &[&str]) -> Scanned {
        scanned_by(&ISO_9660_IMAGES, &self.without_files_nothing_states(names))
    }

    fn without_files_nothing_states(&self, but: &[&str]) -> Vec<u8> {
        let mut bytes = self.0.clone();
        for (sector, name) in [(FIRST, "first"), (SECOND, "second")] {
            let at = sector * SECTOR;
            let block = low(sector);
            let is_stated = [block, [block[3], block[2], block[1], block[0]]]
                .iter()
                .any(|stated| self.0.windows(4).any(|bytes| bytes == stated));
            if !but.contains(&name) && !is_stated && self.0.get(at..at + 60) == Some(&text(name)) {
                bytes[at..at + 60].fill(0);
            }
        }
        bytes
    }
}

pub fn low(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

pub fn text(name: &str) -> Vec<u8> {
    text_of(name, 60)
}

pub fn text_of(name: &str, length: usize) -> Vec<u8> {
    format!("the bytes of {name}, ")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(length)
        .collect()
}

pub fn record(name: &[u8], sector: usize, length: usize, fields: Fields) -> Vec<u8> {
    iso_9660_image::record(
        name,
        u32::try_from(sector).unwrap(),
        u32::try_from(length).unwrap(),
        fields,
    )
}

pub fn file(name: &str, sector: usize, length: usize) -> Vec<u8> {
    record(name.as_bytes(), sector, length, Fields::default())
}

pub fn first() -> Vec<u8> {
    file("FIRST.TXT;1", FIRST, 60)
}

pub fn second() -> Vec<u8> {
    file("SECOND.TXT;1", SECOND, 60)
}

pub fn a_directory() -> Fields {
    Fields {
        flags: DIRECTORY,
        ..Fields::default()
    }
}

pub fn only_debar_opens() -> Fields {
    Fields {
        file_unit: 1,
        ..a_directory()
    }
}

pub fn directory(name: &str, sector: usize, sectors: usize) -> Vec<u8> {
    record(name.as_bytes(), sector, sectors * SECTOR, a_directory())
}

pub fn listing(sector: usize, records: &[Vec<u8>]) -> Vec<u8> {
    listing_inside(ROOT, sector, records)
}

pub fn listing_of_a_root(sector: usize, records: &[Vec<u8>]) -> Vec<u8> {
    listing_inside(sector, sector, records)
}

fn listing_inside(parent: usize, sector: usize, records: &[Vec<u8>]) -> Vec<u8> {
    let itself = [
        record(&[0], sector, SECTOR, a_directory()),
        record(&[1], parent, SECTOR, a_directory()),
    ];
    [itself.concat(), records.concat()].concat()
}

pub fn descriptor(kind: u8, escape: &[u8], root: usize) -> Vec<u8> {
    iso_9660_image::descriptor(kind, escape, &record(&[0], root, SECTOR, a_directory()))
}

pub fn terminator() -> Vec<u8> {
    iso_9660_image::descriptor(TERMINATOR, b"", b"")
}

pub fn boot_entry(emulated: u8, sectors_loaded: u16, sector: usize) -> [u8; 32] {
    let mut entry = [0; 32];
    entry[..2].copy_from_slice(&[0x88, emulated]);
    entry[6..8].copy_from_slice(&sectors_loaded.to_le_bytes());
    entry[8..12].copy_from_slice(&low(sector));
    entry
}

pub fn header_of_boot_entries(entries: u8) -> [u8; 32] {
    let mut header = [0; 32];
    header[..3].copy_from_slice(&[0x91, 0xef, entries]);
    header
}

pub fn holds(found: &Scanned, name: &str) -> bool {
    found
        .handed_on
        .iter()
        .any(|part| part.contents.starts_with(&text(name)))
}

pub fn is_wholly_scanned(disc: &Disc, names: &[&str]) {
    let found = disc.scanned_with_the_files(names);
    for name in names {
        assert!(holds(&found, name), "{name} was left out");
    }
    assert_eq!(found.left(), Vec::<String>::new());
}

pub fn is_named_as_damaged(disc: &Disc, names: &[&str]) {
    let found = disc.scanned_with_the_files(names);
    for name in names {
        assert!(holds(&found, name), "{name} was left out");
    }
    assert_eq!(found.left(), [NAMED]);
}
