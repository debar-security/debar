use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::accounts::Accounts;
use crate::context::ModuleContext;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::pulled::{Pull as _, Reading};
use crate::seven_zip::folder::{Decoding, Folder};
use crate::seven_zip::folder_bytes::{Ending, FolderBytes, FolderSource, PackedStream};
use crate::seven_zip::methods::method_of;

pub fn account_for_a_folder_no_file_leads_to(
    folder: &Folder,
    source: Option<FolderSource>,
    packs: &[PackedStream],
    object: &Object<'_>,
    accounts: &Accounts,
    context: &ModuleContext,
) -> Result<(), InputError> {
    let streams = [
        folder.coders.len(),
        folder.bind_pairs.len(),
        folder.pack_streams.len(),
    ];
    object
        .work()
        .charge_setup_within_the_budget(SetupWork::FolderOfNothing {
            streams: streams
                .iter()
                .map(|count| u64::try_from(*count).unwrap_or(u64::MAX))
                .fold(0, u64::saturating_add),
        })?;
    let Some(nothing) = folder.packs_nothing_into() else {
        accounts.content_was_left_out();
        return Ok(());
    };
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
    let holds_nothing = packs.len() == nothing.len()
        && packs
            .iter()
            .zip(&nothing)
            .all(|(pack, most)| pack.length <= *most);
    if holds_nothing {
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

struct ReadBy {
    coder: usize,
    stream_of_it: usize,
}

impl Folder {
    fn packs_nothing_into(&self) -> Option<Vec<u64>> {
        let mut readers = Vec::new();
        for (coder, of) in self.coders.iter().enumerate() {
            if of.out_streams != 1 {
                return None;
            }
            for stream_of_it in 0..usize::try_from(of.in_streams).ok()? {
                readers.push(ReadBy {
                    coder,
                    stream_of_it,
                });
            }
        }
        let streams = self.bind_pairs.len().checked_add(self.pack_streams.len())?;
        if streams != readers.len() || self.unpack_sizes.len() != self.coders.len() {
            return None;
        }

        let mut bound_to = vec![None; self.coders.len()];
        let mut unbound: Vec<bool> = vec![true; readers.len()];
        for (read_as, unpacked_by) in &self.bind_pairs {
            let read_as = usize::try_from(*read_as).ok()?;
            let bound = bound_to.get_mut(usize::try_from(*unpacked_by).ok()?)?;
            if bound.replace(read_as).is_some() || !std::mem::take(unbound.get_mut(read_as)?) {
                return None;
            }
        }
        let mut reads = vec![Vec::new(); self.coders.len()];
        for (coder, bound) in bound_to.iter().enumerate() {
            if let Some(read_as) = bound {
                let reader = readers.get(*read_as)?;
                reads
                    .get_mut(reader.coder)?
                    .push((coder, reader.stream_of_it));
            }
        }

        let mut packed_by = vec![None; self.coders.len()];
        let mut to_visit = vec![(bound_to.iter().position(Option::is_none)?, 0)];
        while let Some((coder, unpacks_to)) = to_visit.pop() {
            let of = self.coders.get(coder)?;
            if *self.unpack_sizes.get(coder)? > unpacks_to {
                return None;
            }
            let packed = method_of(of.method)?.packs_nothing_into(of.in_streams, unpacks_to)?;
            for (unpacker, stream_of_it) in reads.get(coder)? {
                to_visit.push((*unpacker, *packed.get(*stream_of_it)?));
            }
            *packed_by.get_mut(coder)? = Some(packed);
        }
        self.pack_streams
            .iter()
            .map(|stream| {
                let stream = usize::try_from(*stream).ok()?;
                if !std::mem::take(unbound.get_mut(stream)?) {
                    return None;
                }
                let reader = readers.get(stream)?;
                packed_by
                    .get(reader.coder)?
                    .as_ref()?
                    .get(reader.stream_of_it)
                    .copied()
            })
            .collect::<Option<Vec<u64>>>()
            .filter(|_| packed_by.iter().all(Option::is_some))
    }
}
