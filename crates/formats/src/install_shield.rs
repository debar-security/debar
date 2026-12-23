mod chunks;
mod encoded_files;
mod gaps;
mod kept_cabinets;
mod packages;
mod programs;
mod read_ahead;
mod records;
mod scrambled_names;
mod set_as_the_reference_reads;
mod setup_stream;

use debar_image::{EngineFeature, ObjectKind};
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::facts::Unsupported;
use crate::install_shield::packages::Package;
use crate::module::{FeatureSwitch, FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;

pub use programs::{INSTALL_SHIELD_PROGRAMS, InstallShieldPrograms};

pub struct InstallShieldPackages;

pub static INSTALL_SHIELD_PACKAGES: InstallShieldPackages = InstallShieldPackages;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::InstallShieldMsi];

impl FormatModule for InstallShieldPackages {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ArchiveInstallShield,
            left_unopened_when_off: package_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Package::opened(object, context)?))
    }
}

#[allow(clippy::unnecessary_wraps)]
fn package_left_unopened(_: &Object<'_>) -> Result<Option<Unsupported>, InputError> {
    Ok(Some(Unsupported::InstallShieldInstaller))
}

impl StatesBytesInUse for InstallShieldPackages {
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
