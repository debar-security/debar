use std::rc::Rc;

use debar_image::{ArchivePasswords, FoundBy};
use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::ObjectBytes;
use flate2::Crc;

use crate::accounts::DecodingEnd;
use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::byte_store::released_unfinished;
use crate::context::{ItsMember, ModuleContext};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, PartBytes};
use crate::object::Object;
use crate::zip::decoded::{DecodedMember, Method, WhereItIsKept, decode};
use crate::zip::encrypted_data::{EncryptedData, Opening};
use crate::zip::headers::{ENCRYPTION_HEADER_LENGTH, Record};
use crate::zip::members::{HowPacked, Members, Packed, how_packed, read_from};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    pub files_by_the_format_s_own_check: Option<u64>,
    pub is_proven: bool,
}

impl Opened {
    pub const BY_NO_PASSWORD: Self = Self {
        files_by_the_format_s_own_check: None,
        is_proven: false,
    };
}

struct Proven {
    kept: Rc<dyn ObjectBytes>,
    read: u64,
    extent: Extent,
}

impl<'o> Members<'o> {
    pub(super) fn opened_by_a_password(
        &mut self,
        record: &Record,
        data: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Opened, ModuleError> {
        let inside = record.behind_its_encryption_header();
        let (Some(passwords), Some(how)) = (context.archive_passwords(), how_packed(&inside))
        else {
            return Ok(Opened::BY_NO_PASSWORD);
        };
        let told = context.told_by_its_listing().map(|told| told.content);
        let Some(encrypted) = EncryptedData::of(record, self.archive(), data, told)? else {
            return Ok(Opened::BY_NO_PASSWORD);
        };
        let encrypted = Rc::new(encrypted);
        let first = encrypted
            .first_opening_it_by_the_format(passwords.ciphers_in_the_order_tried(), &data.work())?;
        let mut opened = Opened::BY_NO_PASSWORD;
        let mut broke_off = None;
        if let Some(opening) = first {
            let packed = Packed::deciphered(data.clone(), &encrypted, opening);
            let unpacked = self.unpacked(&inside, how, &packed, None, context)?;
            opened = Opened {
                files_by_the_format_s_own_check: Some(unpacked.files),
                is_proven: unpacked
                    .sums
                    .iter()
                    .any(|sum| encrypted.is_told_to_hold(*sum)),
            };
            broke_off = unpacked.broke_off.map(|broke_off| (broke_off, packed));
        }
        if !opened.is_proven {
            opened.is_proven = self
                .opened_by_a_password_after(first, &inside, how, &encrypted, passwords, context)?;
        }
        if !opened.is_proven
            && let Some((broke_off, packed)) = broke_off
        {
            self.what_it_held_before_its_damage(&inside, &broke_off, &packed, context)?;
        }
        Ok(opened)
    }

    fn opened_by_a_password_after(
        &mut self,
        first: Option<Opening>,
        inside: &Record,
        how: HowPacked,
        encrypted: &EncryptedData<'o>,
        passwords: ArchivePasswords<'_>,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned()
            || context.its_member() == ItsMember::ScannedInAPart
        {
            return Ok(false);
        }
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(false);
        };
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            return Ok(false);
        }
        let found = proven_by_what_it_holds(first, how, encrypted, passwords, &work, context);
        let Some(Some(proven)) =
            contained_beyond_the_reference(FoundBy::DebarAlone, found, context)?
        else {
            return Ok(false);
        };
        if matches!(proven.extent, Extent::Cut { .. }) {
            context.reached_beyond_the_reference(Limit::LargestFile);
        }
        let bytes = PartBytes::Decoded {
            kept: proven.kept,
            from: read_from(inside, ENCRYPTION_HEADER_LENGTH, proven.read, context),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        };
        self.beyond_the_reference(bytes);
        Ok(true)
    }
}

fn proven_by_what_it_holds(
    first: Option<Opening>,
    how: HowPacked,
    encrypted: &EncryptedData<'_>,
    passwords: ArchivePasswords<'_>,
    work: &WorkMeter,
    context: &ModuleContext,
) -> Result<Option<Proven>, ModuleError> {
    let tried_already = first.map(|opening| opening.keyed);
    for keyed in passwords.ciphers_in_the_order_tried() {
        let Some(opening) = encrypted
            .may_open_it(keyed, work)?
            .filter(|opening| Some(opening.keyed) != tried_already)
        else {
            continue;
        };
        for method in how.methods() {
            if let Some(proven) = proven_by(*method, opening, encrypted, work, context)? {
                return Ok(Some(proven));
            }
        }
    }
    Ok(None)
}

fn proven_by(
    method: Method,
    opening: Opening,
    encrypted: &EncryptedData<'_>,
    work: &WorkMeter,
    context: &ModuleContext,
) -> Result<Option<Proven>, ModuleError> {
    work.charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    let mut production = context.produce_beyond_the_reference()?;
    let mut sum = Crc::new();
    let decoded = decode(
        method,
        &encrypted.deciphered(opening, work.clone()),
        context.largest_file(),
        WhereItIsKept {
            production: production.as_mut(),
            most_written: u64::MAX,
            summed_in: Some(&mut sum),
        },
    );
    match decoded {
        Ok(DecodedMember { extent, read, .. }) if encrypted.is_told_to_hold(sum.sum()) => {
            Ok(Some(Proven {
                kept: production.finished(),
                read,
                extent,
            }))
        }
        Ok(_) => {
            released_unfinished(production);
            Ok(None)
        }
        Err(error) => {
            released_unfinished(production);
            Err(error)
        }
    }
}
