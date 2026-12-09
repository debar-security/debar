use std::fs::Metadata;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::directory_descriptor::{DirectoryDescriptor, NotOpenedWithoutLinks};
use crate::effective_user::EffectiveUser;

const WRITABLE_BY_GROUP_OR_OTHERS: u32 = 0o022;
const STICKY: u32 = 0o1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTrustedBecause {
    OwnedBy(u32),
    WritableByOthersWithoutStickyBit,
    ALinkInItsPath(PathBuf),
    AParentStepInItsPath,
}

#[derive(Debug)]
pub(crate) enum DirectoryRefusal {
    NotTrusted(NotTrustedBecause),
    Failed(io::Error),
}

pub(crate) fn open_trusted_directory(path: &Path) -> Result<DirectoryDescriptor, DirectoryRefusal> {
    let directory =
        DirectoryDescriptor::open_without_links(path).map_err(|refused| match refused {
            NotOpenedWithoutLinks::ALinkInItsPath(link) => {
                DirectoryRefusal::NotTrusted(NotTrustedBecause::ALinkInItsPath(link))
            }
            NotOpenedWithoutLinks::AParentStepInItsPath => {
                DirectoryRefusal::NotTrusted(NotTrustedBecause::AParentStepInItsPath)
            }
            NotOpenedWithoutLinks::Failed(reason) => DirectoryRefusal::Failed(reason),
        })?;
    let found = directory.metadata().map_err(DirectoryRefusal::Failed)?;
    match why_not_trusted(&found) {
        None => Ok(directory),
        Some(because) => Err(DirectoryRefusal::NotTrusted(because)),
    }
}

fn why_not_trusted(directory: &Metadata) -> Option<NotTrustedBecause> {
    if !EffectiveUser::of_this_process().trusts_files_owned_by(directory.uid()) {
        return Some(NotTrustedBecause::OwnedBy(directory.uid()));
    }
    let others_may_write = directory.mode() & WRITABLE_BY_GROUP_OR_OTHERS != 0;
    let only_owners_rename = directory.mode() & STICKY != 0;
    (others_may_write && !only_owners_rename)
        .then_some(NotTrustedBecause::WritableByOthersWithoutStickyBit)
}
