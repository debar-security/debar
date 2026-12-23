use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::WhereItLies;
use crate::apple_disk_image::block_table::{BlockTable, Holding, Run, SECTOR_BYTES};
use crate::apple_disk_image::partition_checksum::PartitionChecksum;
use crate::apple_disk_image::run_decoder::RunDecoder;
use crate::byte_store::{Production, released_unfinished};
use crate::context::ModuleContext;
use crate::decoding::Decoding;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

const PIECE_BYTES: usize = 8192;
const UNITS_FOR_A_RUN_LOOKED_AT: u64 = 2;
const MOST_SECTORS: u64 = u64::MAX / SECTOR_BYTES;

pub enum Unpacked {
    Partition {
        kept: Rc<dyn ObjectBytes>,
        lies: WhereItLies,
        checksum: PartitionChecksum,
        is_the_whole_partition: bool,
    },
    NothingToUnpack,
    EndsTheWalk,
}

enum RunUnpacked {
    Whole { is_as_declared: bool },
    Refused,
}

pub fn unpacked_by_the_reference(
    image: &Object<'_>,
    list_starts_at: u64,
    table: &mut BlockTable,
    context: &mut ModuleContext,
) -> Result<Unpacked, ModuleError> {
    let Some(sectors) = sectors_counted(image, list_starts_at, table)? else {
        return Ok(Unpacked::EndsTheWalk);
    };
    let holds_data = table
        .runs
        .as_slice()
        .iter()
        .any(|run| run.holding.is_read_by_the_reference() && run.holding.holds_data());
    if !holds_data || sectors == 0 || sectors > MOST_SECTORS {
        return Ok(Unpacked::NothingToUnpack);
    }
    let declared = sectors.checked_mul(SECTOR_BYTES);
    if context.admit_a_declared_size(declared).is_err() {
        return Ok(Unpacked::EndsTheWalk);
    }
    let mut lies = WhereItLies::noted_in(context.accounts());
    let mut checksum = PartitionChecksum::of_nothing();
    let mut production = context.produce()?;
    let mut written = Written {
        lies: &mut lies,
        checksum: &mut checksum,
        production: production.as_mut(),
    };
    match runs_unpacked(image, table, context, &mut written) {
        Ok(RunUnpacked::Whole { is_as_declared }) => Ok(Unpacked::Partition {
            is_the_whole_partition: is_as_declared && table.data_starts_at == 0,
            kept: production.finished(),
            lies,
            checksum,
        }),
        Ok(RunUnpacked::Refused) => {
            released_unfinished(production);
            Ok(Unpacked::EndsTheWalk)
        }
        Err(error) => {
            released_unfinished(production);
            Err(error)
        }
    }
}

fn sectors_counted(
    image: &Object<'_>,
    list_starts_at: u64,
    table: &BlockTable,
) -> Result<Option<u64>, InputError> {
    let runs = u64::try_from(table.runs.len()).unwrap_or(u64::MAX);
    image
        .work()
        .charge_within_the_budget(runs.saturating_mul(UNITS_FOR_A_RUN_LOOKED_AT))?;
    let mut sectors = 0u64;
    for run in table.runs.as_slice() {
        let lies_before_the_list = run
            .offset
            .checked_add(run.length)
            .is_some_and(|end| end <= list_starts_at);
        if !lies_before_the_list {
            return Ok(None);
        }
        if run.holding.is_read_by_the_reference() {
            let Some(counted) = sectors.checked_add(run.sectors) else {
                return Ok(None);
            };
            sectors = counted;
        }
    }
    Ok(Some(sectors))
}

struct Written<'w> {
    lies: &'w mut WhereItLies,
    checksum: &'w mut PartitionChecksum,
    production: &'w mut dyn Production,
}

fn runs_unpacked(
    image: &Object<'_>,
    table: &mut BlockTable,
    context: &ModuleContext,
    written: &mut Written<'_>,
) -> Result<RunUnpacked, ModuleError> {
    let mut all_as_declared = true;
    for run in table.runs.as_mut_slice() {
        if !run.holding.is_read_by_the_reference() {
            all_as_declared &= run.holding == Holding::Nothing;
            continue;
        }
        let starts_at = written.production.length();
        match run_unpacked(image, run, context, written)? {
            RunUnpacked::Whole { is_as_declared } => {
                all_as_declared &= is_as_declared && run.first_byte() == starts_at;
            }
            RunUnpacked::Refused => return Ok(RunUnpacked::Refused),
        }
    }
    Ok(RunUnpacked::Whole {
        is_as_declared: all_as_declared,
    })
}

fn run_unpacked(
    image: &Object<'_>,
    run: &mut Run,
    context: &ModuleContext,
    written: &mut Written<'_>,
) -> Result<RunUnpacked, ModuleError> {
    let holds_bytes = run.holding.holds_data();
    if holds_bytes && run.length == 0 {
        return Ok(if run.holding == Holding::Bzip2 {
            RunUnpacked::Refused
        } else {
            RunUnpacked::Whole {
                is_as_declared: run.sectors == 0,
            }
        });
    }
    let window = if holds_bytes {
        ObjectWindow {
            offset: run.offset,
            length: run.length,
        }
    } else {
        ObjectWindow {
            offset: 0,
            length: 0,
        }
    };
    let Some(held) = image.window(window.offset, window.length) else {
        return Ok(RunUnpacked::Refused);
    };
    let mut decoder = match RunDecoder::of(run, held, &context.decoder_memory()) {
        Ok(Some(decoder)) => decoder,
        Ok(None) => return Ok(RunUnpacked::Refused),
        Err(limit) => return Err(crate::byte_store::StoreError::Refused(limit).into()),
    };
    let keeps_whole_pieces_when_cut = run.holding == Holding::Bzip2;
    let largest_file = context.largest_file();
    let mut piece = vec![0u8; PIECE_BYTES];
    let mut produced = 0u64;
    loop {
        let filled = decoder.fill(&mut piece)?;
        let is_a_whole_piece = filled.written == piece.len();
        let every_byte_was_taken =
            run.holding == Holding::Zlib && decoder.bytes_taken() >= window.length;
        let ends = filled.decoding != Decoding::Going || !is_a_whole_piece || every_byte_was_taken;
        if filled.decoding == Decoding::Failed
            || (run.holding == Holding::Adc && filled.decoding == Decoding::CutShort)
        {
            return Ok(RunUnpacked::Refused);
        }
        let is_left_out = keeps_whole_pieces_when_cut
            && filled.decoding == Decoding::CutShort
            && !is_a_whole_piece;
        if !is_left_out {
            let before = produced;
            produced = produced.saturating_add(u64::try_from(filled.written).unwrap_or(u64::MAX));
            if passes_what_is_declared(run, before, produced) {
                return Ok(RunUnpacked::Refused);
            }
            if run.holding == Holding::Bzip2
                && largest_file.is_some_and(|largest| {
                    produced.saturating_add(u64::try_from(PIECE_BYTES).unwrap_or(u64::MAX))
                        > largest
                })
            {
                return Err(crate::byte_store::StoreError::Refused(Limit::LargestFile).into());
            }
            let piece = piece.get(..filled.written).unwrap_or_default();
            written.checksum.decoded(run, piece);
            written.production.write(piece)?;
        }
        if ends {
            if run.holding == Holding::Zlib && produced == 0 && filled.decoding == Decoding::Ended {
                return Ok(RunUnpacked::Refused);
            }
            if holds_bytes && filled.decoding == Decoding::Ended {
                run.length = decoder.bytes_taken();
            }
            written.lies.read_on_from(ObjectWindow {
                length: run.length.min(window.length),
                ..window
            });
            return Ok(RunUnpacked::Whole {
                is_as_declared: filled.decoding == Decoding::Ended
                    && produced == run.bytes_declared(),
            });
        }
    }
}

const fn passes_what_is_declared(run: &Run, before: u64, decoded: u64) -> bool {
    match run.holding {
        Holding::Zlib => decoded > before && before > run.bytes_declared(),
        Holding::Adc | Holding::Bzip2 => {
            let pieces = decoded / 8192;
            pieces.saturating_mul(8192) > run.bytes_declared()
        }
        Holding::Zeros
        | Holding::Ignored
        | Holding::Stored
        | Holding::Lzfse
        | Holding::Lzma
        | Holding::Nothing
        | Holding::Unknown => false,
    }
}
