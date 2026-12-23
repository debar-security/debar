use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, DecodingEnd, WhereItLies};
use crate::cabinet::catalogue::{CabinetFile, Catalogue, Compression, Folder};
use crate::cabinet::data_blocks::{BlockLayout, DataBlocks, Piece};
use crate::cabinet::folder_bytes::Progress;
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

pub struct ProgressOfEachFolder(ChargedList<ProgressKept>);

#[derive(Clone, Copy, Default)]
struct ProgressKept {
    packed_bytes_read: u32,
    decoded_up_to: u32,
}

impl ProgressOfEachFolder {
    pub fn within(accounts: &Accounts, folders: usize) -> Self {
        let mut kept = ChargedList::within(accounts.memory());
        for _ in 0..folders {
            if !kept.pushed(ProgressKept::default()) {
                break;
            }
        }
        Self(kept)
    }

    pub fn came_to(&mut self, folder: usize, progress: Progress) {
        let furthest = self.of(folder).or_further(progress);
        if let Some(kept) = self.0.get_mut(folder) {
            *kept = ProgressKept {
                packed_bytes_read: u32::try_from(furthest.packed_bytes_read).unwrap_or(u32::MAX),
                decoded_up_to: u32::try_from(furthest.decoded_up_to).unwrap_or(u32::MAX),
            };
        }
    }

    fn of(&self, folder: usize) -> Progress {
        let kept = self.0.as_slice().get(folder).copied().unwrap_or_default();
        Progress {
            packed_bytes_read: u64::from(kept.packed_bytes_read),
            decoded_up_to: u64::from(kept.decoded_up_to),
        }
    }
}

pub fn each_folder_accounted_for(
    catalogue: &mut Catalogue,
    progress: &ProgressOfEachFolder,
    cabinet: &Object<'_>,
    context: &ModuleContext,
) -> Result<(), ModuleError> {
    let Some(accounts) = context.accounts().cloned() else {
        return Ok(());
    };
    match folders_accounted_for(catalogue, progress, cabinet, &accounts, context) {
        Err(InputError::WorkSpent) => Ok(()),
        accounted => Ok(accounted?),
    }
}

fn folders_accounted_for(
    catalogue: &mut Catalogue,
    progress: &ProgressOfEachFolder,
    cabinet: &Object<'_>,
    accounts: &Accounts,
    context: &ModuleContext,
) -> Result<(), InputError> {
    let cabinet = accounts.read_apart(cabinet);
    let files = u64::try_from(catalogue.files.len()).unwrap_or(u64::MAX);
    accounts.work().charge_within_the_budget(files)?;
    catalogue
        .files
        .sort_unstable_by_key(|file| (file.folder, file.offset));
    for files in catalogue
        .files
        .chunk_by(|file, next| file.folder == next.folder)
    {
        let Some(folder) = files
            .first()
            .and_then(|file| catalogue.folders.get(usize::from(file.folder)))
            .filter(|folder| is_read(folder))
        else {
            continue;
        };
        let progress = files.first().map_or_else(Progress::default, |file| {
            progress.of(usize::from(file.folder))
        });
        let layout = folder.layout(catalogue.data_reserve);
        let stored = folder.compression == Compression::Stored;
        folder_accounted_for(&cabinet, layout, stored, files, progress, context)?;
    }
    Ok(())
}

const fn is_read(folder: &Folder) -> bool {
    !folder.continued_from_before && !matches!(folder.compression, Compression::Unreadable)
}

pub struct FoldersAsTheCabinetStatesThem {
    pub end_at: u64,
    pub contradict_themselves: bool,
}

pub fn folders_as_the_cabinet_states_them(
    catalogue: &Catalogue,
    cabinet: &Object<'_>,
) -> Result<FoldersAsTheCabinetStatesThem, InputError> {
    let mut stated = FoldersAsTheCabinetStatesThem {
        end_at: catalogue.tables_end,
        contradict_themselves: !catalogue.files_are_where_the_header_says,
    };
    for folder in &catalogue.folders {
        let stored = folder.compression == Compression::Stored;
        let layout = folder.layout(catalogue.data_reserve);
        let extent = DataBlocks::each_block_whatever_it_decodes_to(cabinet, layout, |block| {
            stated.contradict_themselves |= stored && block.packed.length != block.decodes_to;
        })?;
        stated.contradict_themselves |= !extent.lies_whole_in_the_cabinet;
        stated.end_at = stated.end_at.max(extent.ends_at);
    }
    let declared = u64::from(catalogue.declared_length);
    stated.contradict_themselves |= declared < stated.end_at || declared > cabinet.length();
    stated.end_at = stated.end_at.max(declared);
    Ok(stated)
}

fn folder_accounted_for(
    cabinet: &Object<'_>,
    layout: BlockLayout,
    stored: bool,
    files: &[CabinetFile],
    progress: Progress,
    context: &ModuleContext,
) -> Result<(), InputError> {
    let mut lies = WhereItLies::noted_in(context.accounts());
    let mut read = progress.packed_bytes_read;
    let mut packed = 0u64;
    let mut decoded = 0u64;
    let mut closed = false;
    DataBlocks::each_block_whatever_it_decodes_to(cabinet, layout, |block| {
        let Piece { offset, length } = block.packed;
        closed |= block.decodes_to == 0;
        packed = packed.saturating_add(length);
        if !closed && block.is_whole {
            decoded = decoded.saturating_add(block.decodes_to);
        }
        let length = length.min(read);
        read = read.saturating_sub(length);
        lies.read_on_from(ObjectWindow { offset, length });
    })?;
    let declared = if stored { packed } else { decoded };
    let run = context.decoded_run(declared);
    for file in files {
        run.was_scanned(ObjectWindow {
            offset: u64::from(file.offset),
            length: u64::from(file.length),
        });
    }
    let ended = if progress.decoded_up_to > declared {
        DecodingEnd::BeforeIt
    } else {
        DecodingEnd::WhereTheFormatEndsIt
    };
    run.was_decoded_from(lies, ended);
    Ok(())
}
