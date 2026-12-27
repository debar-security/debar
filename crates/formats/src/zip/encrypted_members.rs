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
use crate::zip::decoded::{Method, WhereItIsKept, decode};
use crate::zip::encrypted_data::{EncryptedData, Opening};
use crate::zip::every_statement::{BorneOut, Content};
use crate::zip::headers::{ENCRYPTION_HEADER_LENGTH, Record};
use crate::zip::members::{HowPacked, Members, Packed, how_packed, read_from};

pub struct Opened {
    pub files_by_the_format_s_own_check: Option<u64>,
    pub borne_out: Option<BorneOut>,
}

impl Opened {
    pub const BY_NO_PASSWORD: Self = Self {
        files_by_the_format_s_own_check: None,
        borne_out: None,
    };
}

struct Proven {
    borne_out: BorneOut,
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
                borne_out: unpacked
                    .contents
                    .iter()
                    .find_map(|content| encrypted.borne_out_by(*content)),
            };
            broke_off = unpacked.broke_off.map(|broke_off| (broke_off, packed));
        }
        if opened.borne_out.is_none() {
            opened.borne_out = self
                .opened_by_a_password_after(first, &inside, how, &encrypted, passwords, context)?;
        }
        if opened.borne_out.is_none()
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
    ) -> Result<Option<BorneOut>, ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned()
            || context.its_member() == ItsMember::ScannedInAPart
        {
            return Ok(None);
        }
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(None);
        };
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            return Ok(None);
        }
        let found = proven_by_what_it_holds(first, how, encrypted, passwords, &work, context);
        let Some(Some(proven)) =
            contained_beyond_the_reference(FoundBy::DebarAlone, found, context)?
        else {
            return Ok(None);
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
        Ok(Some(proven.borne_out))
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
    let decoded = match decoded {
        Ok(decoded) => decoded,
        Err(error) => {
            released_unfinished(production);
            return Err(error);
        }
    };
    let given = Content {
        check: sum.sum(),
        length: decoded.whole_length(),
    };
    let Some(borne_out) = encrypted.borne_out_by(given) else {
        released_unfinished(production);
        return Ok(None);
    };
    Ok(Some(Proven {
        borne_out,
        kept: production.finished(),
        read: decoded.read,
        extent: decoded.extent,
    }))
}
