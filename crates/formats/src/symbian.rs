mod carried_files;
mod old_package_as_the_reference_reads;
mod old_packages;
mod old_records;
mod packages_of_fields;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::{ContentBeingScanned, ModuleContext};
use crate::formats::Format;
use crate::little_endian::{Fields, read_within};
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleError, ObjectWindow,
    PartSource, Stage,
};
use crate::object::Object;
use crate::symbian::old_package_as_the_reference_reads::OldPackageAsTheReferenceReads;
use crate::symbian::old_packages::OldPackage;
use crate::symbian::packages_of_fields::PackageOfFields;
use crate::where_it_ends::WhereItEnds;

pub struct SymbianPackages;

pub static SYMBIAN_PACKAGES: SymbianPackages = SymbianPackages;

pub const FORMAT: Format = Format {
    name: "symbian",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&SYMBIAN_PACKAGES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 2] = [
    ObjectKind::SymbianInstaller,
    ObjectKind::SymbianPackageFoundByDebarAlone,
];
const IDENTIFIER_BYTES: u64 = 16;
const IDENTIFIES_AN_OLD_PACKAGE_AT: usize = 8;
const IDENTIFIES_AN_OLD_PACKAGE: u32 = 0x1000_0419;
const IDENTIFIES_A_PACKAGE_OF_FIELDS: u32 = 0x1020_1a7a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Old,
    OfFields,
    Neither,
}

fn form_of(object: &Object<'_>) -> Result<Form, InputError> {
    let length = object.length().min(IDENTIFIER_BYTES);
    let start = read_within(object, 0, length)?.unwrap_or_default();
    let fields = Fields::of(&start);
    Ok(if fields.u32_at(0) == IDENTIFIES_A_PACKAGE_OF_FIELDS {
        Form::OfFields
    } else if fields.u32_at(IDENTIFIES_AN_OLD_PACKAGE_AT) == IDENTIFIES_AN_OLD_PACKAGE {
        Form::Old
    } else {
        Form::Neither
    })
}

fn is_an_old_package_to_the_reference(object: &Object<'_>) -> Result<bool, InputError> {
    let length = object.length().min(IDENTIFIER_BYTES);
    let start = read_within(object, 0, length)?.unwrap_or_default();
    Ok(Fields::of(&start).u32_at(IDENTIFIES_AN_OLD_PACKAGE_AT) == IDENTIFIES_AN_OLD_PACKAGE)
}

impl FormatModule for SymbianPackages {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        Ok(match form_of(from)? {
            Form::Old | Form::OfFields => HeaderCheck::NotNeeded,
            Form::Neither => HeaderCheck::HoldsNothingOfItsFormat {
                because: "a mark of a Symbian package with no identifier of either form",
            },
        })
    }

    fn ends_with_an_archive_found_beyond_the_reference(
        &self,
        object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        Ok(form_of(object)? != Form::Neither)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        if context.content_being_scanned() == ContentBeingScanned::Required {
            return Ok(Box::new(OldPackageAsTheReferenceReads::opened(
                object, context,
            )?));
        }
        Ok(match form_of(&object)? {
            Form::OfFields => Box::new(PackageOfFields::opened(object, context)),
            Form::Old | Form::Neither => Box::new(OldPackage::opened(object, context)?),
        })
    }
}

impl StatesBytesInUse for SymbianPackages {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        each(everything_in(object));
        Ok(BytesInUse::Stated)
    }
}
