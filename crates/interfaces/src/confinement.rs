use std::fmt;
use std::path::PathBuf;

use debar_platform::process as gate;
use debar_platform::spill;

use crate::image_handle::Image;
use crate::written_enum::written_enum;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingFilter {
    FilesystemRules,
    SystemCallFilter,
    InheritedDescriptorClosing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confinement {
    Whole { filesystem_rules_version: i64 },
    Unconfined { missing: Vec<MissingFilter> },
}

written_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConfinementInForce {
        Confined => "confined",
        Unconfined => "unconfined",
    }
}

#[derive(Debug)]
pub struct InheritedDescriptors(gate::InheritedDescriptors);

#[derive(Clone, Copy)]
pub struct ScannerReach<'paths> {
    pub image: &'paths Image,
    pub private_spill_directory: Option<&'paths PrivateSpillDirectory>,
    pub named: &'paths [PathBuf],
    pub inherited: &'paths InheritedDescriptors,
    pub confinement_required: bool,
}

#[derive(Debug)]
pub struct PrivateSpillDirectory(spill::PrivateSpillDirectory);

#[derive(Debug)]
pub struct ProcessError(gate::ProcessError);

#[derive(Debug)]
pub struct SpillSetupError(spill::SpillSetupError);

pub fn close_the_inherited_descriptors(
    named: &[PathBuf],
) -> Result<InheritedDescriptors, ProcessError> {
    gate::close_the_inherited_descriptors(named)
        .map(InheritedDescriptors)
        .map_err(ProcessError)
}

pub fn confine_this_scanner(reach: &ScannerReach<'_>) -> Result<Confinement, ProcessError> {
    let reach = gate::ScannerReach {
        image_place: reach.image.place(),
        private_spill_directory: reach.private_spill_directory.map(|private| &private.0),
        named: reach.named,
        inherited: &reach.inherited.0,
        confinement_required: reach.confinement_required,
    };
    gate::confine_this_scanner(&reach)
        .map(Confinement::from_the_gate)
        .map_err(ProcessError)
}

impl Confinement {
    fn from_the_gate(confinement: gate::Confinement) -> Self {
        match confinement {
            gate::Confinement::Whole {
                filesystem_rules_version,
            } => Self::Whole {
                filesystem_rules_version,
            },
            gate::Confinement::Unconfined { missing } => Self::Unconfined {
                missing: missing
                    .into_iter()
                    .map(MissingFilter::from_the_gate)
                    .collect(),
            },
        }
    }
}

impl MissingFilter {
    const fn from_the_gate(missing: gate::MissingFilter) -> Self {
        match missing {
            gate::MissingFilter::FilesystemRules => Self::FilesystemRules,
            gate::MissingFilter::SystemCallFilter => Self::SystemCallFilter,
            gate::MissingFilter::InheritedDescriptorClosing => Self::InheritedDescriptorClosing,
        }
    }
}

impl ConfinementInForce {
    pub(crate) fn of_this_process() -> Self {
        match gate::confinement_in_force() {
            gate::ConfinementInForce::Confined => Self::Confined,
            gate::ConfinementInForce::Unconfined => Self::Unconfined,
        }
    }
}

impl InheritedDescriptors {
    #[must_use]
    pub fn left_open_because(&self) -> Option<&str> {
        match &self.0 {
            gate::InheritedDescriptors::Closed(_) => None,
            gate::InheritedDescriptors::LeftOpen { reason } => Some(reason),
        }
    }
}

impl PrivateSpillDirectory {
    pub(crate) const fn from_the_gate(private: spill::PrivateSpillDirectory) -> Self {
        Self(private)
    }
}

impl SpillSetupError {
    pub(crate) const fn from_the_gate(error: spill::SpillSetupError) -> Self {
        Self(error)
    }
}

impl fmt::Display for ProcessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for ProcessError {}

impl fmt::Display for SpillSetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for SpillSetupError {}
