use crate::executable_layout::PackingSection;
use crate::packed_executables::working_image::WorkingImage;
use crate::petite_packed_executables::decompressor::decoded;
use crate::petite_packed_executables::entry::Version;
use crate::petite_packed_executables::{ImagePosition, word_at};

const MOST_SECTION_RECORDS: usize = 96;
const MOVE_FLAG: u32 = 0x8000_0000;
const MOVE_BYTES: u32 = 12;
const SECTION_BYTES: u32 = 16;
const HIGHEST_MOVE_END: u32 = 0xffff_fffb;
const WORD_BYTES: u32 = 4;
const CODE_MAGIC_AT: u32 = 0x54;
const CODE_MAGIC_FIRST: u32 = 0x645e_c033;
const CODE_MAGIC_SECOND: u32 = 0x1b8b_188b;
const CODE_TESTS_AT: u32 = 0x07;
const FIRST_TEST_KEY: u32 = 0x9d66_61aa;
const SECOND_TEST_KEY: u32 = 0xe908_c483;
const ENCRYPTED_ENTRY_AT: u32 = 0x0f;
const CODE_FIELDS_LENGTH: u32 = 0x1b5;
const IMPORTS_AT: u32 = 0x121;
const MANGLING_AT: u32 = 0x1c0;
const NOT_MANGLED: u32 = 0x9090_9090;

#[derive(Debug, Clone, Copy)]
pub struct Record {
    pub address: u32,
    pub length: u32,
    pub memory: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PetiteCode {
    pub encrypted_entry: u32,
    pub imports: u32,
    pub mangled: bool,
}

pub struct Walked {
    pub records: Vec<Record>,
    pub code: PetiteCode,
}

struct Walk<'g> {
    given: &'g [PackingSection],
    version: Version,
    lowest: u32,
    records: Vec<Record>,
    code: PetiteCode,
    bottom: u32,
    widened_to_its_section: bool,
}

pub fn walked(
    image: &mut WorkingImage<'_, '_>,
    lowest: u32,
    given: &[PackingSection],
    version: Version,
) -> Option<Walked> {
    let packer = given.last()?;
    let mut at = ImagePosition::of(
        packer.virtual_address.checked_add(version.table_offset())?,
        lowest,
    );
    let mut walk = Walk {
        given,
        version,
        lowest,
        records: Vec::new(),
        code: PetiteCode::default(),
        bottom: 0,
        widened_to_its_section: true,
    };
    loop {
        let first = word_at(image, at)?;
        if first == 0 {
            break;
        }
        if first & MOVE_FLAG != 0 {
            walk.moved(image, at, first & !MOVE_FLAG)?;
            at = at.after(MOVE_BYTES);
        } else {
            walk.section(image, at, first)?;
            at = at.after(SECTION_BYTES);
        }
    }
    if walk.records.is_empty() {
        return None;
    }
    Some(Walked {
        records: walk.records,
        code: walk.code,
    })
}

impl Walk<'_> {
    fn moved(
        &mut self,
        image: &mut WorkingImage<'_, '_>,
        at: ImagePosition,
        count: u32,
    ) -> Option<()> {
        let source_end = word_at(image, at.after(WORD_BYTES))?;
        let destination_end = word_at(image, at.after(WORD_BYTES.checked_mul(2)?))?;
        if destination_end > HIGHEST_MOVE_END {
            return None;
        }
        self.bottom = destination_end.checked_add(WORD_BYTES)?;
        self.widened_to_its_section = true;
        let before_the_end = count.wrapping_sub(1).wrapping_mul(WORD_BYTES);
        let length = count.wrapping_mul(WORD_BYTES);
        let ending_before = |end: u32| {
            ImagePosition::of_signed(end.cast_signed(), self.lowest).before(before_the_end)
        };
        let from = ending_before(source_end).within(image, length)?;
        let to = ending_before(destination_end).within(image, length)?;
        image.moved(from, to, usize::try_from(length).ok()?)
    }

    fn section(
        &mut self,
        image: &mut WorkingImage<'_, '_>,
        at: ImagePosition,
        source: u32,
    ) -> Option<()> {
        let size = word_at(image, at.after(WORD_BYTES))?;
        let address = word_at(image, at.after(WORD_BYTES.checked_mul(2)?))?;
        if self.records.len() >= MOST_SECTION_RECORDS {
            return None;
        }
        let below_the_bottom = self.bottom.wrapping_sub(address);
        let memory = if below_the_bottom.cast_signed() > 0 {
            below_the_bottom
        } else {
            size
        };
        let mut record = Record {
            address,
            length: size,
            memory,
        };
        if size == 0 {
            self.records.push(record);
            return Some(());
        }
        let holder = self
            .given
            .iter()
            .find(|section| holds(section, address, memory))?;
        if self.widened_to_its_section {
            record.address = holder.virtual_address;
            record.length = address
                .wrapping_sub(holder.virtual_address)
                .wrapping_add(size);
        }
        let end = decoded(
            image,
            ImagePosition::of(source, self.lowest).within(image, 1)?,
            ImagePosition::of(address, self.lowest).within(image, 1)?,
            size,
        )?;
        self.code_cut(image, &mut record, end)?;
        self.records.push(record);
        self.widened_to_its_section = false;
        Some(())
    }

    fn code_cut(
        &mut self,
        image: &mut WorkingImage<'_, '_>,
        record: &mut Record,
        end: usize,
    ) -> Option<()> {
        let end = ImagePosition::at(end)?;
        let length = self.version.code_length();
        let skew = self.version.relocations_skew();
        let mut magic_before = |back: u32| {
            let magic = end.before(back).after(CODE_MAGIC_AT);
            word_at(image, magic) == Some(CODE_MAGIC_FIRST)
                && word_at(image, magic.after(WORD_BYTES)) == Some(CODE_MAGIC_SECOND)
        };
        let skewed_by = if record.length > length && magic_before(length) {
            0
        } else if record.length > length.checked_add(skew)?
            && magic_before(length.checked_add(skew)?)
        {
            skew
        } else {
            return Some(());
        };
        let cut = length.checked_add(skewed_by)?;
        let code = end.before(cut);
        let tests = code.after(CODE_TESTS_AT);
        if tests.within(image, WORD_BYTES.checked_mul(2)?).is_none() {
            return Some(());
        }
        let first = word_at(image, tests)? ^ FIRST_TEST_KEY;
        let second = word_at(image, tests.after(WORD_BYTES))? ^ SECOND_TEST_KEY;
        let fields = code.after(ENCRYPTED_ENTRY_AT);
        if first == second && fields.within(image, CODE_FIELDS_LENGTH).is_some() {
            self.code = PetiteCode {
                encrypted_entry: word_at(image, fields)? ^ first,
                imports: word_at(image, code.after(IMPORTS_AT))?,
                mangled: word_at(image, code.after(MANGLING_AT))? != NOT_MANGLED,
            };
        }
        record.length = record.length.wrapping_sub(cut);
        Some(())
    }
}

fn holds(section: &PackingSection, address: u32, memory: u32) -> bool {
    let room = u64::from(section.virtual_size);
    let start = u64::from(section.virtual_address);
    let wanted = u64::from(memory);
    room > 0
        && wanted > 0
        && wanted <= room
        && u64::from(address) >= start
        && u64::from(address).saturating_add(wanted) <= start.saturating_add(room)
}
