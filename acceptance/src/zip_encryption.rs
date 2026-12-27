use crate::zip_archive::{Member, crc32, deflate, end_record, zip_archive};

const KEYS_BEFORE_ANY_PASSWORD: [u32; 3] = [0x1234_5678, 0x2345_6789, 0x3456_7890];
const CRC_POLYNOMIAL: u32 = 0xedb8_8320;
const ENCRYPTED: u16 = 0x0001;
const SIZES_FOLLOW: u16 = 0x0008;
pub const MODIFIED_AT: u16 = 0x6b21;
const MODIFIED_ON: u16 = 0x0021;
const DEFLATED: u16 = 8;
const HEADER: usize = 12;
const END_RECORD: usize = 22;
const PASSWORDS_LOOKED_THROUGH: u32 = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckBytes {
    BothLast,
    TheLastAlone,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TellsOtherwise {
    pub in_its_header: Option<[u32; 3]>,
    pub in_the_directory: Option<[u32; 3]>,
    pub behind_its_data: Option<BehindItsData>,
    pub method_in_the_directory: Option<u16>,
    pub modified_in_its_header_at: Option<u16>,
    pub flags_turned_in_its_header: u16,
    pub flags_turned_in_the_directory: u16,
}

#[derive(Debug, Clone, Copy)]
pub enum BehindItsData {
    Nothing,
    WithItsMark([u32; 3]),
    WithoutItsMark([u32; 3]),
    InEightBytes([u32; 3]),
}

impl BehindItsData {
    fn bytes(self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let (told, is_marked, is_wide) = match self {
            Self::Nothing => return bytes,
            Self::WithItsMark(told) => (told, true, false),
            Self::WithoutItsMark(told) => (told, false, false),
            Self::InEightBytes(told) => (told, true, true),
        };
        if is_marked {
            bytes.extend_from_slice(b"PK\x07\x08");
        }
        let [check, sizes @ ..] = told;
        bytes.extend_from_slice(&check.to_le_bytes());
        for size in sizes {
            bytes.extend_from_slice(&size.to_le_bytes());
            if is_wide {
                bytes.extend_from_slice(&[0; 4]);
            }
        }
        bytes
    }
}

#[derive(Debug, Clone)]
pub struct Locked {
    pub name: String,
    pub contents: Vec<u8>,
    pub method: u16,
    pub packed: Vec<u8>,
    pub password: Vec<u8>,
    pub version: u16,
    pub check_bytes: CheckBytes,
    pub sizes_follow: bool,
    pub stated_check: u32,
    pub tells_otherwise: TellsOtherwise,
    pub random: [u8; 10],
}

impl Locked {
    #[must_use]
    pub fn deflated(name: &str, contents: &[u8], password: &[u8]) -> Self {
        Self::packed_by(DEFLATED, deflate(contents), name, contents, password)
    }

    #[must_use]
    pub fn stored(name: &str, contents: &[u8], password: &[u8]) -> Self {
        Self::packed_by(0, contents.to_vec(), name, contents, password)
    }

    #[must_use]
    pub fn packed_by(
        method: u16,
        packed: Vec<u8>,
        name: &str,
        contents: &[u8],
        password: &[u8],
    ) -> Self {
        Self {
            name: name.to_owned(),
            contents: contents.to_vec(),
            method,
            packed,
            password: password.to_vec(),
            version: 20,
            check_bytes: CheckBytes::BothLast,
            sizes_follow: false,
            stated_check: crc32(contents),
            tells_otherwise: TellsOtherwise::default(),
            random: *b"0123456789",
        }
    }

    #[must_use]
    pub fn whose(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    #[must_use]
    pub fn told(&self) -> [u32; 3] {
        let packed = self.packed.len().saturating_add(HEADER);
        [
            self.stated_check,
            u32::try_from(packed).unwrap_or(u32::MAX),
            length(&self.contents),
        ]
    }

    #[must_use]
    pub fn first_password_to_pass_its_check_by_chance(&self, checked: usize) -> Option<String> {
        let header = self.data();
        let header = header.get(..HEADER)?;
        let check_starts_at = HEADER.checked_sub(checked)?;
        let check = self.check();
        (0..PASSWORDS_LOOKED_THROUGH)
            .map(|number| format!("chance{number}"))
            .find(|password| {
                let mut cipher = Cipher::keyed_by(password.as_bytes());
                let plain: Vec<u8> = header.iter().map(|byte| cipher.deciphered(*byte)).collect();
                plain.get(check_starts_at..) == check.get(check.len().saturating_sub(checked)..)
            })
    }

    const fn check(&self) -> [u8; 2] {
        if self.sizes_follow {
            MODIFIED_AT.to_le_bytes()
        } else {
            let [_, _, low, high] = self.stated_check.to_le_bytes();
            [low, high]
        }
    }

    fn data(&self) -> Vec<u8> {
        let mut cipher = Cipher::keyed_by(&self.password);
        let [low, high] = self.check();
        let low = match self.check_bytes {
            CheckBytes::BothLast => low,
            CheckBytes::TheLastAlone => low ^ 0x55,
        };
        let plain = [&self.random[..], &[low, high], &self.packed].concat();
        plain.iter().map(|byte| cipher.enciphered(*byte)).collect()
    }

    fn fields(&self, told: [u32; 3], method: u16, flags_turned: u16, modified_at: u16) -> Vec<u8> {
        let follow = if self.sizes_follow { SIZES_FOLLOW } else { 0 };
        let mut fields = Vec::new();
        for value in [
            self.version,
            (ENCRYPTED | follow) ^ flags_turned,
            method,
            modified_at,
            MODIFIED_ON,
        ] {
            fields.extend_from_slice(&value.to_le_bytes());
        }
        for value in told {
            fields.extend_from_slice(&value.to_le_bytes());
        }
        let name = u16::try_from(self.name.len()).unwrap_or(u16::MAX);
        fields.extend_from_slice(&name.to_le_bytes());
        fields.extend_from_slice(&[0, 0]);
        fields
    }
}

#[must_use]
pub fn locked_archive(members: &[Locked]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central = Vec::new();
    for member in members {
        let data = member.data();
        let told = member.told();
        let otherwise = &member.tells_otherwise;
        central.extend_from_slice(b"PK\x01\x02\x14\x00");
        central.extend_from_slice(&member.fields(
            otherwise.in_the_directory.unwrap_or(told),
            otherwise.method_in_the_directory.unwrap_or(member.method),
            otherwise.flags_turned_in_the_directory,
            MODIFIED_AT,
        ));
        central.extend_from_slice(&[0; 10]);
        central.extend_from_slice(&length(&archive).to_le_bytes());
        central.extend_from_slice(member.name.as_bytes());

        let in_its_header = if member.sizes_follow { [0; 3] } else { told };
        archive.extend_from_slice(b"PK\x03\x04");
        archive.extend_from_slice(&member.fields(
            otherwise.in_its_header.unwrap_or(in_its_header),
            member.method,
            otherwise.flags_turned_in_its_header,
            otherwise.modified_in_its_header_at.unwrap_or(MODIFIED_AT),
        ));
        archive.extend_from_slice(member.name.as_bytes());
        archive.extend_from_slice(&data);
        if member.sizes_follow {
            let behind = otherwise
                .behind_its_data
                .unwrap_or(BehindItsData::WithItsMark(told));
            archive.extend_from_slice(&behind.bytes());
        }
    }
    let at = length(&archive);
    let end = end_record(members.len(), &central, at);
    [archive, central, end].concat()
}

#[must_use]
pub fn listed_within_a_stored_member(member: &Locked) -> Option<Vec<u8>> {
    const AHEAD: &[u8] = b"words ahead of it ";
    let alone = locked_archive(std::slice::from_ref(member));
    let (header_and_data, record) = members_and_directory(&alone)?;
    let held = [AHEAD, header_and_data, b" and words behind"].concat();
    let holding = zip_archive(&[Member::stored("holds.txt", &held)]);
    let (holder, its_record) = members_and_directory(&holding)?;
    let place = holder.len().checked_sub(held.len())?;
    let place = u32::try_from(place.checked_add(AHEAD.len())?).ok()?;
    let mut record = record.to_vec();
    record
        .get_mut(42..46)?
        .copy_from_slice(&place.to_le_bytes());
    let directory = [its_record, &record].concat();
    let end = end_record(2, &directory, length(holder));
    Some([holder, &directory, &end].concat())
}

#[must_use]
pub fn told_of_by_many_records(member: &Locked, records: u32, behind: &Member) -> Option<Vec<u8>> {
    let first = locked_archive(std::slice::from_ref(member));
    let (first, its_record) = members_and_directory(&first)?;
    let last = zip_archive(std::slice::from_ref(behind));
    let (last, last_record) = members_and_directory(&last)?;
    let mut directory = Vec::new();
    for number in 0..records {
        let mut record = its_record.to_vec();
        let check = member.stated_check ^ number.reverse_bits();
        record
            .get_mut(16..20)?
            .copy_from_slice(&check.to_le_bytes());
        directory.extend_from_slice(&record);
    }
    let mut last_record = last_record.to_vec();
    last_record
        .get_mut(42..46)?
        .copy_from_slice(&length(first).to_le_bytes());
    directory.extend_from_slice(&last_record);
    let members = [first, last].concat();
    let listed = usize::try_from(records).ok()?.checked_add(1)?;
    let end = end_record(listed, &directory, length(&members));
    Some([members, directory, end].concat())
}

#[must_use]
pub fn wherever_its_record_stands(member: &Locked) -> Option<Vec<(&'static str, Vec<u8>)>> {
    const OTHER_BYTES: [u8; 600] = [0x90; 600];
    let told_alike = Locked {
        tells_otherwise: TellsOtherwise::default(),
        ..member.clone()
    };
    let sound = locked_archive(&[told_alike]);
    let archive = locked_archive(std::slice::from_ref(member));
    let (header_and_data, record) = members_and_directory(&archive)?;
    let ends_at = archive.len().checked_sub(END_RECORD)?;
    let mut comment_follows = sound.clone();
    comment_follows
        .last_chunk_mut::<2>()?
        .copy_from_slice(&u16::try_from(record.len()).ok()?.to_le_bytes());
    let mut leads_elsewhere = archive.clone();
    leads_elsewhere
        .get_mut(ends_at.checked_add(12)?..ends_at.checked_add(20)?)?
        .copy_from_slice(&[1, 0, 0, 0, 1, 0, 0, 0]);
    let behind = |ahead: &[u8]| [ahead, header_and_data, record].concat();
    Some(vec![
        ("behind the member", behind(b"")),
        ("behind the member and other bytes", behind(&OTHER_BYTES)),
        (
            "in a page",
            [
                behind(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n").as_slice(),
                b"\ntrailer<<>>\n%%EOF\n",
            ]
            .concat(),
        ),
        ("beside another end", leads_elsewhere),
        ("behind the archive", [sound.as_slice(), record].concat()),
        (
            "in the archive's comment",
            [comment_follows.as_slice(), record].concat(),
        ),
    ])
}

fn members_and_directory(archive: &[u8]) -> Option<(&[u8], &[u8])> {
    let (before, end) = archive.split_at_checked(archive.len().checked_sub(END_RECORD)?)?;
    let directory_at = u32::from_le_bytes(*end.get(16..)?.first_chunk()?);
    before.split_at_checked(usize::try_from(directory_at).ok()?)
}

fn length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

struct Cipher([u32; 3]);

impl Cipher {
    fn keyed_by(password: &[u8]) -> Self {
        let mut cipher = Self(KEYS_BEFORE_ANY_PASSWORD);
        for byte in password {
            cipher.goes_on_past(*byte);
        }
        cipher
    }

    fn enciphered(&mut self, plain: u8) -> u8 {
        let mask = self.mask();
        self.goes_on_past(plain);
        plain ^ mask
    }

    fn deciphered(&mut self, enciphered: u8) -> u8 {
        let plain = enciphered ^ self.mask();
        self.goes_on_past(plain);
        plain
    }

    const fn mask(&self) -> u8 {
        let odd = (self.0[2] | 2) & 0xffff;
        odd.wrapping_mul(odd ^ 1).to_le_bytes()[1]
    }

    fn goes_on_past(&mut self, plain: u8) {
        self.0[0] = crc_step(self.0[0], plain);
        self.0[1] = self.0[1]
            .wrapping_add(self.0[0] & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.0[2] = crc_step(self.0[2], self.0[1].to_le_bytes()[3]);
    }
}

fn crc_step(crc: u32, byte: u8) -> u32 {
    (0..8).fold(crc ^ u32::from(byte), |value, _| {
        if value & 1 == 1 {
            (value >> 1) ^ CRC_POLYNOMIAL
        } else {
            value >> 1
        }
    })
}
