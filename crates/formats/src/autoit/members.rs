use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::autoit::keystream::Keystream;
use crate::autoit::script::Narrowing;
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const MARK: &[u8] = b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA0";
pub const VERSION_AT: u64 = 23;
const DIGEST_AT: u64 = 24;
pub const FIRST_MEMBER_AT: u64 = 40;
const DIGEST_BYTES: usize = 16;
const MAGIC_AND_KIND_LENGTH: usize = 8;
const LENGTH_FIELD: usize = 4;
const FLAG_AND_SIZES: usize = 13;
const TIMES: u64 = 16;
const STORED_FLAG: u8 = 0;
const PACKED_FLAG: u8 = 1;
const LONGEST_KIND_READ: u32 = 299;
const UNITS_FOR_A_MEMBER: u64 = 16;

pub const RENDERED_SCRIPT: &[u8] = b">>>AUTOIT SCRIPT<<<";
const SCRIPTS: [&[u8]; 3] = [
    RENDERED_SCRIPT,
    b">AUTOIT SCRIPT<",
    b">AUTOIT UNICODE SCRIPT<",
];
const MEMBER_BEFORE_ANOTHER: &[u8] = b">>>AUTOIT NO CMDEXECUTE<<<";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Ea05,
    Ea06,
}

struct Keys {
    magic: u32,
    kind: TextKeys,
    name_length: u32,
    size: u32,
    checksum: u32,
    data: u32,
    bytes_of_a_character: u32,
}

struct TextKeys {
    length: u32,
    seed: u32,
}

const EA05: Keys = Keys {
    magic: 0xCEB0_6DFF,
    kind: TextKeys {
        length: 0x29BC,
        seed: 0xA25E,
    },
    name_length: 0x29AC,
    size: 0x45AA,
    checksum: 0xC3D2,
    data: 0x22AF,
    bytes_of_a_character: 1,
};
const EA06: Keys = Keys {
    magic: 0x52CA_436B,
    kind: TextKeys {
        length: 0xADBC,
        seed: 0xB33F,
    },
    name_length: 0xF820,
    size: 0x87BC,
    checksum: 0xA685,
    data: 0x2477,
    bytes_of_a_character: 2,
};

impl Version {
    pub const fn stated_by(byte: u8) -> Option<Self> {
        match byte {
            b'5' => Some(Self::Ea05),
            b'6' => Some(Self::Ea06),
            _ => None,
        }
    }

    pub const fn packed_magic(self) -> &'static [u8] {
        match self {
            Self::Ea05 => b"EA05",
            Self::Ea06 => b"EA06",
        }
    }

    pub const fn member_magic(self) -> [u8; 4] {
        self.keys().magic.to_le_bytes()
    }

    pub fn a_member_starts_with(self, bytes: &[u8], nothing_follows: bool) -> bool {
        match bytes.get(..MAGIC_AND_KIND_LENGTH) {
            Some(start) => {
                Fields::of(start).u32_at(LENGTH_FIELD) ^ self.keys().kind.length
                    <= LONGEST_KIND_READ
            }
            None => nothing_follows,
        }
    }

    const fn keys(self) -> &'static Keys {
        match self {
            Self::Ea05 => &EA05,
            Self::Ea06 => &EA06,
        }
    }

    fn keystream(self, seed: u32, work: &WorkMeter) -> Result<Keystream, InputError> {
        match self {
            Self::Ea05 => Keystream::mersenne(seed, work),
            Self::Ea06 => Keystream::lagged(seed, work),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Archive {
    pub starts_at: u64,
    pub version: Version,
    data_seed: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberKind {
    RenderedScript,
    Script,
    BeforeAnother,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    Packed,
    Stored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub kind: MemberKind,
    pub has_a_kind: bool,
    pub storage: Storage,
    pub after_its_magic: ObjectWindow,
    pub data: ObjectWindow,
    pub checksum: u32,
    pub says_how_it_is_stored: bool,
    pub says_it_is_empty: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    Member(Member),
    BrokenMember,
    NoMember,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KindText {
    Named(MemberKind),
    Unprintable,
}

impl Archive {
    pub fn at(object: &Object<'_>, starts_at: u64) -> Result<Option<Self>, InputError> {
        let mut version = [0; 1];
        if !read_whole(object, starts_at.saturating_add(VERSION_AT), &mut version)? {
            return Ok(None);
        }
        let [version] = version;
        let Some(version) = Version::stated_by(version) else {
            return Ok(None);
        };
        let mut digest = [0; DIGEST_BYTES];
        if !read_whole(object, starts_at.saturating_add(DIGEST_AT), &mut digest)? {
            return Ok(None);
        }
        let added = match version {
            Version::Ea05 => digest.iter().map(|byte| u32::from(*byte)).sum(),
            Version::Ea06 => 0,
        };
        Ok(Some(Self {
            starts_at,
            version,
            data_seed: version.keys().data.saturating_add(added),
        }))
    }

    pub const fn first_member_at(&self) -> u64 {
        self.starts_at.saturating_add(FIRST_MEMBER_AT)
    }

    pub fn data_keystream(&self, work: &WorkMeter) -> Result<Keystream, InputError> {
        self.version.keystream(self.data_seed, work)
    }

    pub fn member_at(&self, object: &Object<'_>, at: u64) -> Result<Found, InputError> {
        object.work().charge_within_the_budget(UNITS_FOR_A_MEMBER)?;
        let mut start = [0; MAGIC_AND_KIND_LENGTH];
        if !read_whole(object, at, &mut start)? {
            return Ok(Found::NoMember);
        }
        let kind_at = at.saturating_add(start.length());
        let start = Fields::of(&start);
        let has_its_magic = start.u32_at(0) == self.version.keys().magic;
        let member =
            self.member_after_its_magic(object, kind_at, start.u32_at(4), has_its_magic)?;
        Ok(match member {
            Some(member) if has_its_magic => Found::Member(member),
            Some(member) if member.data.end() <= object.length() => Found::BrokenMember,
            None if has_its_magic => Found::BrokenMember,
            Some(_) | None => Found::NoMember,
        })
    }

    fn member_after_its_magic(
        &self,
        object: &Object<'_>,
        kind_at: u64,
        kind_length: u32,
        has_its_magic: bool,
    ) -> Result<Option<Member>, InputError> {
        let keys = self.version.keys();
        let Some(kind_bytes) = self.length_of_text(kind_length ^ keys.kind.length) else {
            return Ok(None);
        };
        let kind = match self.kind_of(object, kind_at, kind_bytes)? {
            Some(KindText::Named(kind)) => kind,
            Some(KindText::Unprintable) if has_its_magic => MemberKind::File,
            Some(KindText::Unprintable) | None => return Ok(None),
        };
        let name_length_at = kind_at.saturating_add(u64::from(kind_bytes));
        let mut name_length = [0; LENGTH_FIELD];
        if !read_whole(object, name_length_at, &mut name_length)? {
            return Ok(None);
        }
        let Some(name_bytes) =
            self.length_of_text(u32::from_le_bytes(name_length) ^ keys.name_length)
        else {
            return Ok(None);
        };
        let sizes_at = name_length_at
            .saturating_add(name_length.length())
            .saturating_add(u64::from(name_bytes));
        let mut sizes = [0; FLAG_AND_SIZES];
        if !read_whole(object, sizes_at, &mut sizes)? {
            return Ok(None);
        }
        let data_at = sizes_at
            .saturating_add(sizes.length())
            .saturating_add(TIMES);
        let [flag, sizes @ ..] = sizes;
        let sizes = Fields::of(&sizes);
        let length = sizes.u32_at(0) ^ keys.size;
        if i32::try_from(length).is_err() || (!has_its_magic && (flag > PACKED_FLAG || length == 0))
        {
            return Ok(None);
        }
        Ok(Some(Member {
            kind,
            has_a_kind: kind_bytes > 0,
            storage: if flag == PACKED_FLAG {
                Storage::Packed
            } else {
                Storage::Stored
            },
            after_its_magic: ObjectWindow {
                offset: kind_at,
                length: data_at.saturating_sub(kind_at),
            },
            data: ObjectWindow {
                offset: data_at,
                length: u64::from(length),
            },
            checksum: sizes.u32_at(8) ^ keys.checksum,
            says_how_it_is_stored: flag == PACKED_FLAG
                || (flag == STORED_FLAG
                    && (kind == MemberKind::BeforeAnother || sizes.u32_at(0) == sizes.u32_at(4))),
            says_it_is_empty: sizes.u32_at(4) ^ keys.size == 0,
        }))
    }

    fn length_of_text(&self, characters: u32) -> Option<u32> {
        let bytes = characters.wrapping_mul(self.version.keys().bytes_of_a_character);
        i32::try_from(bytes).is_ok().then_some(bytes)
    }

    fn kind_of(
        &self,
        object: &Object<'_>,
        at: u64,
        length: u32,
    ) -> Result<Option<KindText>, InputError> {
        let keys = self.version.keys();
        let characters = length.checked_div(keys.bytes_of_a_character).unwrap_or(0);
        if characters == 0 || characters > LONGEST_KIND_READ {
            return Ok(Some(KindText::Unprintable));
        }
        let mut text = vec![0; usize::try_from(length).unwrap_or(0)];
        if !read_whole(object, at, &mut text)? {
            return Ok(None);
        }
        let work = object.work();
        self.version
            .keystream(characters.wrapping_add(keys.kind.seed), &work)?
            .apply(&mut text, &work)?;
        let text = match self.version {
            Version::Ea05 => text,
            Version::Ea06 => Narrowing::of(&text, u64::from(length)).narrowed(&text),
        };
        Ok(Some(kind_named(&text)))
    }
}

fn kind_named(text: &[u8]) -> KindText {
    if text == RENDERED_SCRIPT {
        KindText::Named(MemberKind::RenderedScript)
    } else if SCRIPTS.contains(&text) {
        KindText::Named(MemberKind::Script)
    } else if text == MEMBER_BEFORE_ANOTHER {
        KindText::Named(MemberKind::BeforeAnother)
    } else if text.iter().all(|byte| matches!(byte, b' '..=b'~')) {
        KindText::Named(MemberKind::File)
    } else {
        KindText::Unprintable
    }
}

fn read_whole(object: &Object<'_>, at: u64, into: &mut [u8]) -> Result<bool, InputError> {
    if at
        .checked_add(into.length())
        .is_none_or(|end| end > object.length())
    {
        return Ok(false);
    }
    object.read_at(at, into)?;
    Ok(true)
}
