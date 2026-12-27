use std::rc::Rc;

use debar_image::{ArchivePasswords, FoundBy, ZipCipher};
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
use crate::zip::every_statement::{Content, EveryStatement};
use crate::zip::headers::{ENCRYPTION_HEADER_LENGTH, Record};
use crate::zip::members::{HowPacked, Members, Packed, how_packed, read_from};
use crate::zip::proof::{BorneOut, Proof};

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

struct Deciphered {
    given: Content,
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
        let Some(encrypted) = EncryptedData::of(record, self.archive(), data)? else {
            return Ok(Opened::BY_NO_PASSWORD);
        };
        let told_by_listings = context.told_by_its_listing().map(|told| &*told.contents);
        let every =
            EveryStatement::a_member_is_judged_by(record, self.archive(), told_by_listings)?;
        let mut proof = Proof::of(&every);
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
                    .find_map(|content| proof.borne_out_with(*content)),
            };
            broke_off = unpacked.broke_off.map(|broke_off| (broke_off, packed));
        }
        if opened.borne_out.is_none() {
            let mut sought = Sought {
                how,
                encrypted: &encrypted,
                proof: &mut proof,
            };
            opened.borne_out =
                self.opened_by_a_password_after(first, &inside, &mut sought, passwords, context)?;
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
        sought: &mut Sought<'_, 'o>,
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
        let mut borne_out = None;
        let tried_already = first.map(|opening| opening.keyed);
        let mut others = passwords
            .ciphers_in_the_order_tried()
            .filter(|keyed| Some(*keyed) != tried_already);
        let mut some_fits = false;
        while borne_out.is_none() {
            let found = sought.next_fitting(&mut others, some_fits, &work, context);
            let Some(Some(deciphered)) =
                contained_beyond_the_reference(FoundBy::DebarAlone, found, context)?
            else {
                break;
            };
            some_fits = true;
            borne_out = sought.proof.borne_out_with(deciphered.given);
            self.deciphered_handed_on(deciphered, inside, context);
        }
        Ok(borne_out)
    }

    fn deciphered_handed_on(
        &mut self,
        deciphered: Deciphered,
        inside: &Record,
        context: &mut ModuleContext,
    ) {
        if matches!(deciphered.extent, Extent::Cut { .. }) {
            context.reached_beyond_the_reference(Limit::LargestFile);
        }
        let bytes = PartBytes::Decoded {
            kept: deciphered.kept,
            from: read_from(inside, ENCRYPTION_HEADER_LENGTH, deciphered.read, context),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        };
        self.beyond_the_reference(bytes);
    }
}

struct Sought<'a, 'o> {
    how: HowPacked,
    encrypted: &'a EncryptedData<'o>,
    proof: &'a mut Proof,
}

impl Sought<'_, '_> {
    fn next_fitting(
        &self,
        others: &mut impl Iterator<Item = ZipCipher>,
        some_fits_already: bool,
        work: &WorkMeter,
        context: &ModuleContext,
    ) -> Result<Option<Deciphered>, ModuleError> {
        for keyed in others {
            let Some(opening) = self.encrypted.may_open_it(keyed, self.proof, work)? else {
                continue;
            };
            for method in self.how.methods() {
                let fitting = self.deciphered_where_it_fits(
                    *method,
                    opening,
                    some_fits_already,
                    work,
                    context,
                )?;
                if fitting.is_some() {
                    return Ok(fitting);
                }
            }
        }
        Ok(None)
    }

    fn deciphered_where_it_fits(
        &self,
        method: Method,
        opening: Opening,
        some_fits_already: bool,
        work: &WorkMeter,
        context: &ModuleContext,
    ) -> Result<Option<Deciphered>, ModuleError> {
        work.charge_setup_within_the_budget(SetupWork::CompressedMember)?;
        let mut production = context.produce_beyond_the_reference()?;
        let mut sum = Crc::new();
        let decoded = decode(
            method,
            &self.encrypted.deciphered(opening, work.clone()),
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
        let fits =
            !some_fits_already && given.length > 0 && self.proof.some_tells_the_check_of(given);
        if !fits && !self.proof.is_furthered_by(given) {
            released_unfinished(production);
            return Ok(None);
        }
        Ok(Some(Deciphered {
            given,
            kept: production.finished(),
            read: decoded.read,
            extent: decoded.extent,
        }))
    }
}
