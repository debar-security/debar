use debar_image::{EngineFeature, ObjectKind};

use crate::authenticode::{CertificateList, ListedCertificate};
use crate::context::ModuleContext;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, PartSource, Stage,
    nothing_left_unopened,
};
use crate::object::Object;

pub struct WindowsExecutableSignatures;

pub static WINDOWS_EXECUTABLE_SIGNATURES: WindowsExecutableSignatures = WindowsExecutableSignatures;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];

impl FormatModule for WindowsExecutableSignatures {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ExecutableCertificates,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let list = CertificateList::of(&object, &object.work())?;
        Ok(Box::new(EmbeddedCertificates { object, list }))
    }
}

struct EmbeddedCertificates<'o> {
    object: Object<'o>,
    list: Option<CertificateList>,
}

impl<'o> PartSource<'o> for EmbeddedCertificates<'o> {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(list) = &mut self.list else {
            return Ok(None);
        };
        match list.next(&self.object, &self.object.work())? {
            ListedCertificate::Read(certificate) => {
                Ok(Some(ModuleOutput::EmbeddedCertificate(certificate)))
            }
            ListedCertificate::EveryOneRead => {
                self.list = None;
                Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead))
            }
            ListedCertificate::ListUnreadable { at } => {
                self.list = None;
                Err(ModuleError::Damaged { at })
            }
        }
    }
}
