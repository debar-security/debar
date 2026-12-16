use crate::packed_executables::working_image::WorkingImage;
use crate::petite_packed_executables::table::PetiteCode;
use crate::petite_packed_executables::{ImagePosition, word_at};

const ENTRY_MOVE_BYTES: u32 = 5;
const WORD_BYTES: u32 = 4;
const BY_ORDINAL: u32 = 0x8000_0000;
const UNREDIRECTED_IMPORT: u32 = 0xbff0_1337;
const REDIRECTION_SPACING: u32 = 7;
const KEY_ROTATION: u32 = 3;

pub struct EntryFacts {
    pub lowest: u32,
    pub image_base: u32,
    pub entry_point_address: u32,
    pub packer_address: u32,
    pub first_record_address: u32,
}

pub enum Walk {
    Ended(u32),
    LeftTheImage,
}

pub fn original_entry_point(
    image: &mut WorkingImage<'_, '_>,
    code: PetiteCode,
    walks_the_imports: bool,
    facts: &EntryFacts,
) -> Option<u32> {
    if code.encrypted_entry == 0 {
        return Some(0);
    }
    let walk = if walks_the_imports {
        imports_walked(image, code, facts)?
    } else {
        Walk::Ended(code.encrypted_entry)
    };
    Some(match walk {
        Walk::Ended(key) => facts
            .entry_point_address
            .wrapping_add(ENTRY_MOVE_BYTES)
            .wrapping_add(key),
        Walk::LeftTheImage => facts.first_record_address,
    })
}

struct Redirections {
    next_entry: u32,
    countdown: i64,
    mangled: bool,
}

impl Redirections {
    fn imported(&mut self, import: u32) -> u32 {
        if import & BY_ORDINAL == 0 && self.mangled {
            self.countdown = self.countdown.saturating_sub(1);
            if self.countdown < 0 {
                let redirected = self.next_entry;
                self.next_entry = self.next_entry.wrapping_add(ENTRY_MOVE_BYTES);
                self.countdown = i64::from(self.next_entry & REDIRECTION_SPACING);
                return redirected;
            }
        }
        UNREDIRECTED_IMPORT
    }
}

fn imports_walked(
    image: &mut WorkingImage<'_, '_>,
    code: PetiteCode,
    facts: &EntryFacts,
) -> Option<Walk> {
    let mut key = code.encrypted_entry;
    let packer_top = facts.packer_address.wrapping_add(facts.image_base);
    let mut redirections = Redirections {
        next_entry: facts
            .entry_point_address
            .wrapping_add(ENTRY_MOVE_BYTES)
            .wrapping_add(facts.image_base),
        countdown: 0,
        mangled: code.mangled,
    };
    let mut thunk = ImagePosition::of(code.imports, facts.lowest);
    loop {
        let Some(list) = word_at(image, thunk) else {
            return Some(Walk::LeftTheImage);
        };
        image.charge(u64::from(WORD_BYTES))?;
        if list == 0 {
            return Some(Walk::Ended(key));
        }
        thunk = thunk.after(WORD_BYTES);
        let mut entry = ImagePosition::of_signed(list.cast_signed(), facts.lowest);
        loop {
            let Some(import) = word_at(image, entry) else {
                return Some(Walk::LeftTheImage);
            };
            image.charge(u64::from(WORD_BYTES))?;
            entry = entry.after(WORD_BYTES);
            if import == 0 {
                break;
            }
            let imported = redirections.imported(import);
            if packer_top < imported {
                key = key.wrapping_sub(1);
            }
            if imported < redirections.next_entry {
                key = key.wrapping_sub(1);
            }
            key = key.rotate_right(KEY_ROTATION);
        }
    }
}
