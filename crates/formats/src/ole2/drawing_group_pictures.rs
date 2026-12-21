use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;

use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::ole2::biff_records::{BiffRecords, NextRecord};
use crate::ole2::office_art_pictures::office_art_pictures;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};

pub fn drawing_group_pictures<'o>(
    sectors: &Rc<Sectors<'o>>,
    chain: StreamChain,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    let Some(workbook) = ChainedStream::measured(Rc::clone(sectors), chain)? else {
        return Ok(());
    };
    let Some(collected) = collected(workbook, context)? else {
        return Ok(());
    };
    if collected.is_empty() {
        return Ok(());
    }
    let Ok(held) = context.hold(collected) else {
        context.reached_silently(Limit::MostProducedBytesHeld);
        return Ok(());
    };
    let drawing_group = Rc::new(held);
    for window in office_art_pictures(&drawing_group.as_slice())? {
        pending.push_back(ModuleOutput::Part(Part {
            bytes: PartBytes::HeldElsewhere {
                bytes: Rc::clone(&drawing_group),
                offset: window.offset,
                length: window.length,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        }));
    }
    Ok(())
}

fn collected(
    workbook: ChainedStream<'_>,
    context: &mut ModuleContext,
) -> Result<Option<Vec<u8>>, ModuleError> {
    let most_held = context.room_to_produce();
    let mut records = BiffRecords::new(workbook);
    let mut collected = Vec::new();
    loop {
        match records.next()? {
            NextRecord::Record { .. } => {}
            NextRecord::End => return Ok(Some(collected)),
            NextRecord::Damaged(_) => return Ok(None),
        }
        if !records.record_is_drawing_group() {
            continue;
        }
        let data = records.record().data();
        if collected.as_slice().length().saturating_add(data.length()) > most_held {
            context.reached_silently(Limit::MostProducedBytesHeld);
            return Ok(None);
        }
        context
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, data.length())?;
        collected.extend_from_slice(data);
    }
}
