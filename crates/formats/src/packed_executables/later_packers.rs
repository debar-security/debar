use debar_platform::input::{InputError, ObjectBytes};

use crate::aspack_packed_executables::{AspackAttempt, aspack_attempt, aspack_recognised};
use crate::context::{ModuleContext, UnpackersSwitchedOn};
use crate::executable_layout::PackingLayout;
use crate::facts::{Fact, LeftByASwitch};
use crate::module::{ModuleError, ModuleOutput};
use crate::nspack_packed_executables::{NspackAttempt, nspack_attempt, nspack_recognised};
use crate::object::Object;
use crate::pespin_packed_executables::{PespinAttempt, pespin_attempt, pespin_recognised};
use crate::petite_packed_executables::{PetiteAttempt, petite_attempt, petite_recognised};
use crate::wwpack_packed_executables::{WwpackAttempt, wwpack_attempt, wwpack_recognised};
use crate::yc_packed_executables::{YcAttempt, yc_attempt, yc_recognised};

const ENTRY_BYTES_BEFORE_THE_LATER_PACKERS: u64 = 200;

#[derive(Clone, Copy)]
enum LaterPacker {
    Petite,
    Pespin,
    Yc,
    Wwpack,
    Aspack,
    Nspack,
}

const IN_THE_REFERENCE_ORDER: [LaterPacker; 6] = [
    LaterPacker::Petite,
    LaterPacker::Pespin,
    LaterPacker::Yc,
    LaterPacker::Wwpack,
    LaterPacker::Aspack,
    LaterPacker::Nspack,
];

pub enum LaterOutcome<'o> {
    Unpacked(ModuleOutput<'o>),
    Left { not_unpacked: bool },
    ScanEnds { not_unpacked: bool },
}

enum Tried<'o> {
    Unpacked(ModuleOutput<'o>),
    ScanEnds,
    DamagedEndsTheScan,
    SwitchedOff(LeftByASwitch),
    NotUnpacked,
    NotUnpackedAndReported(Fact),
    Passed,
}

pub fn reaches_the_later_packers(object: &Object<'_>, layout: &PackingLayout) -> bool {
    object
        .length()
        .saturating_sub(u64::from(layout.entry_point))
        >= ENTRY_BYTES_BEFORE_THE_LATER_PACKERS
}

pub fn a_later_packer_recognised(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<bool, InputError> {
    for packer in IN_THE_REFERENCE_ORDER {
        if recognised(packer, object, layout)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn later_packers<'o>(
    object: &Object<'o>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
    outputs: &mut Vec<ModuleOutput<'o>>,
) -> Result<LaterOutcome<'o>, ModuleError> {
    let mut not_unpacked = false;
    for packer in IN_THE_REFERENCE_ORDER {
        match tried(packer, object, layout, switched_on, context)? {
            Tried::Unpacked(child) => return Ok(LaterOutcome::Unpacked(child)),
            Tried::ScanEnds => {
                return Ok(LaterOutcome::ScanEnds {
                    not_unpacked: false,
                });
            }
            Tried::DamagedEndsTheScan => {
                return Ok(LaterOutcome::ScanEnds { not_unpacked: true });
            }
            Tried::SwitchedOff(unopened) => {
                if context.records_wanted() {
                    outputs.push(ModuleOutput::SwitchedOff(unopened));
                }
            }
            Tried::NotUnpacked => not_unpacked = true,
            Tried::NotUnpackedAndReported(fact) => {
                outputs.push(ModuleOutput::Fact(fact));
                not_unpacked = true;
            }
            Tried::Passed => {}
        }
    }
    Ok(LaterOutcome::Left { not_unpacked })
}

fn recognised(
    packer: LaterPacker,
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<bool, InputError> {
    match packer {
        LaterPacker::Petite => petite_recognised(object, layout),
        LaterPacker::Pespin => pespin_recognised(object, layout),
        LaterPacker::Yc => yc_recognised(object, layout),
        LaterPacker::Wwpack => wwpack_recognised(object, layout),
        LaterPacker::Aspack => aspack_recognised(object, layout),
        LaterPacker::Nspack => nspack_recognised(object, layout),
    }
}

fn tried<'o>(
    packer: LaterPacker,
    object: &Object<'o>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<Tried<'o>, ModuleError> {
    Ok(match packer {
        LaterPacker::Petite => petite_attempt(object, layout, switched_on, context)?.into(),
        LaterPacker::Pespin => pespin_attempt(object, layout, switched_on, context)?.into(),
        LaterPacker::Yc => yc_attempt(object, layout, switched_on, context)?.into(),
        LaterPacker::Wwpack => wwpack_attempt(object, layout, switched_on, context)?.into(),
        LaterPacker::Aspack => aspack_attempt(object, layout, switched_on, context)?.into(),
        LaterPacker::Nspack => nspack_attempt(object, layout, switched_on, context)?.into(),
    })
}

impl<'o> From<PetiteAttempt<'o>> for Tried<'o> {
    fn from(attempt: PetiteAttempt<'o>) -> Self {
        match attempt {
            PetiteAttempt::Unpacked(child) => Self::Unpacked(child),
            PetiteAttempt::ScanEnds => Self::ScanEnds,
            PetiteAttempt::DamagedEndsTheScan => Self::DamagedEndsTheScan,
            PetiteAttempt::SwitchedOff => Self::SwitchedOff(LeftByASwitch::PetitePackedImage),
            PetiteAttempt::NotUnpacked => Self::NotUnpacked,
            PetiteAttempt::NotPetite | PetiteAttempt::RefusedAtALimit => Self::Passed,
        }
    }
}

impl<'o> From<PespinAttempt<'o>> for Tried<'o> {
    fn from(attempt: PespinAttempt<'o>) -> Self {
        match attempt {
            PespinAttempt::Unpacked(child) => Self::Unpacked(child),
            PespinAttempt::ScanEnds => Self::ScanEnds,
            PespinAttempt::DamagedEndsTheScan => Self::DamagedEndsTheScan,
            PespinAttempt::SwitchedOff => Self::SwitchedOff(LeftByASwitch::PespinPackedImage),
            PespinAttempt::NotUnpacked => Self::NotUnpacked,
            PespinAttempt::NotPespin | PespinAttempt::RefusedAtALimit => Self::Passed,
        }
    }
}

impl<'o> From<YcAttempt<'o>> for Tried<'o> {
    fn from(attempt: YcAttempt<'o>) -> Self {
        match attempt {
            YcAttempt::Unpacked(child) => Self::Unpacked(child),
            YcAttempt::DamagedEndsTheScan => Self::DamagedEndsTheScan,
            YcAttempt::SwitchedOff => Self::SwitchedOff(LeftByASwitch::YcPackedImage),
            YcAttempt::NotUnpacked => Self::NotUnpacked,
            YcAttempt::ReadsPastTheFile => {
                Self::NotUnpackedAndReported(Fact::UnpackingReadsPastTheFile)
            }
            YcAttempt::NotYc | YcAttempt::RefusedAtALimit => Self::Passed,
        }
    }
}

impl<'o> From<WwpackAttempt<'o>> for Tried<'o> {
    fn from(attempt: WwpackAttempt<'o>) -> Self {
        match attempt {
            WwpackAttempt::Unpacked(child) => Self::Unpacked(child),
            WwpackAttempt::ScanEnds => Self::ScanEnds,
            WwpackAttempt::DamagedEndsTheScan => Self::DamagedEndsTheScan,
            WwpackAttempt::SwitchedOff => Self::SwitchedOff(LeftByASwitch::WwpackPackedImage),
            WwpackAttempt::NotUnpacked => Self::NotUnpacked,
            WwpackAttempt::NotWwpack | WwpackAttempt::RefusedAtALimit => Self::Passed,
        }
    }
}

impl<'o> From<AspackAttempt<'o>> for Tried<'o> {
    fn from(attempt: AspackAttempt<'o>) -> Self {
        match attempt {
            AspackAttempt::Unpacked(child) => Self::Unpacked(child),
            AspackAttempt::ScanEnds => Self::ScanEnds,
            AspackAttempt::DamagedEndsTheScan => Self::DamagedEndsTheScan,
            AspackAttempt::SwitchedOff => Self::SwitchedOff(LeftByASwitch::AspackPackedImage),
            AspackAttempt::NotUnpacked => Self::NotUnpacked,
            AspackAttempt::NotAspack | AspackAttempt::RefusedAtALimit => Self::Passed,
        }
    }
}

impl<'o> From<NspackAttempt<'o>> for Tried<'o> {
    fn from(attempt: NspackAttempt<'o>) -> Self {
        match attempt {
            NspackAttempt::Unpacked(child) => Self::Unpacked(child),
            NspackAttempt::SwitchedOff => Self::SwitchedOff(LeftByASwitch::NspackPackedImage),
            NspackAttempt::NotUnpacked => Self::NotUnpacked,
            NspackAttempt::NotNspack | NspackAttempt::RefusedAtALimit | NspackAttempt::ScanEnds => {
                Self::Passed
            }
        }
    }
}
