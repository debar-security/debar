use debar_platform::input::InputError;

use crate::accounts::Accounts;
use crate::context::ModuleContext;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::pulled::{Pull as _, Reading};
use crate::seven_zip::folder::{Decoding, Folder};
use crate::seven_zip::folder_bytes::{Ending, FolderBytes, FolderSource, PackedStream};
use crate::seven_zip::methods::{FOUR_STREAMS_OF_NOTHING, PackedNothing, method_of};

#[derive(Debug, Default)]
pub struct TakenByItsSize {
    one_was: bool,
}

pub fn account_for_a_folder_no_file_leads_to(
    folder: &Folder,
    source: Option<FolderSource>,
    packs: &[PackedStream],
    object: &Object<'_>,
    accounts: &Accounts,
    context: &ModuleContext,
    taken_by_its_size: &mut TakenByItsSize,
) -> Result<(), InputError> {
    if !folder.declares_nothing() {
        accounts.content_was_left_out();
        return Ok(());
    }
    let decoding = folder.decoding();
    let decoded = matches!(
        decoding,
        Decoding::Decoded(_) | Decoding::DecodedInFourStreams(_)
    ) && decoding.model_memory() <= context.decoder_memory().room_left();
    if let Some(source) = source.filter(|_| decoded) {
        let archive = accounts.read_apart(object);
        let mut bytes = FolderBytes::new(
            archive.clone(),
            source,
            Reading::First,
            context.decoder_memory(),
        )?
        .accounting_for_its_end_through(Some(archive));
        while bytes.pull(&mut Vec::new())? {}
        if bytes.ending() != Ending::HistoryOutgrown {
            bytes.packed_read().counted_in(accounts);
            return Ok(());
        }
    }
    let has_bytes = packs.iter().any(|pack| pack.length > 0);
    if !(has_bytes && taken_by_its_size.one_was) && folder.packs_hold_nothing(packs) {
        taken_by_its_size.one_was |= has_bytes;
        for pack in packs {
            accounts.scanned_window(ObjectWindow {
                offset: pack.offset,
                length: pack.length,
            });
        }
    } else {
        accounts.content_was_left_out();
    }
    Ok(())
}

impl Folder {
    fn declares_nothing(&self) -> bool {
        self.unpack_size() == 0
            && (0u32..).zip(&self.unpack_sizes).all(|(stream, size)| {
                self.nothing_takes_in_out_stream(stream, self.coders.len())
                    .is_some_and(|most| *size <= most)
            })
    }

    fn packs_hold_nothing(&self, packs: &[PackedStream]) -> bool {
        packs.len() == self.pack_streams.len()
            && packs.iter().zip(&self.pack_streams).all(|(pack, stream)| {
                self.nothing_takes_in_in_stream(*stream, self.coders.len())
                    .is_some_and(|most| pack.length <= most)
            })
    }

    fn nothing_takes_in_out_stream(&self, stream: u32, coders_left: usize) -> Option<u64> {
        match self.bind_pairs.iter().find(|(_, bound)| *bound == stream) {
            Some((read_as, _)) => self.nothing_takes_in_in_stream(*read_as, coders_left),
            None => Some(0),
        }
    }

    fn nothing_takes_in_in_stream(&self, stream: u32, coders_left: usize) -> Option<u64> {
        let coders_left = coders_left.checked_sub(1)?;
        let (mut first_in, mut first_out) = (0u32, 0u32);
        for coder in &self.coders {
            let within = stream.checked_sub(first_in)?;
            if within < coder.in_streams {
                let unpacked = |streams: u32| {
                    (coder.in_streams == streams && coder.out_streams == 1)
                        .then(|| self.nothing_takes_in_out_stream(first_out, coders_left))
                        .flatten()
                };
                return match method_of(coder.method)?.packs_nothing_into {
                    PackedNothing::Bytes(bytes) => (unpacked(1)? == 0).then_some(bytes),
                    PackedNothing::WhatItUnpacksTo => unpacked(1),
                    PackedNothing::WhatItUnpacksToInWholeBlocks { of } => {
                        unpacked(1)?.checked_next_multiple_of(of)
                    }
                    PackedNothing::FourStreams => (unpacked(4)? == 0)
                        .then(|| {
                            let within = usize::try_from(within).ok()?;
                            FOUR_STREAMS_OF_NOTHING.get(within).copied()
                        })
                        .flatten(),
                };
            }
            first_in = first_in.checked_add(coder.in_streams)?;
            first_out = first_out.checked_add(coder.out_streams)?;
        }
        None
    }
}
