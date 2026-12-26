use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;

use crate::accounts::{DecodingEnd, ReadFrom};
use crate::byte_store::{Production, released_unfinished};
use crate::context::ModuleContext;
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::ole2::biff_records::{BiffRecords, NextRecord};
use crate::ole2::office_art_pictures::office_art_pictures;
use crate::ole2::stream_bytes::ChainedStream;

pub fn drawing_group_pictures(
    workbook: &ChainedStream<'_>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'_>>,
) -> Result<(), ModuleError> {
    let mut production = context.produce()?;
    match collected(workbook, production.as_mut(), context)? {
        Collected::Whole => {}
        Collected::Damaged => {
            context.reached_silently(Limit::DamagedStructure);
            released_unfinished(production);
            return Ok(());
        }
    }
    let drawing_group = production.finished();
    for window in office_art_pictures(drawing_group.as_ref())? {
        let Some(picture) = KeptWindow::of(&drawing_group, window.offset, window.length) else {
            continue;
        };
        pending.push_back(ModuleOutput::Part(Part {
            bytes: PartBytes::Decoded {
                kept: Rc::new(picture),
                from: ReadFrom::BytesOtherPartsHold,
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        }));
    }
    Ok(())
}

enum Collected {
    Whole,
    Damaged,
}

fn collected(
    workbook: &ChainedStream<'_>,
    production: &mut dyn Production,
    context: &ModuleContext,
) -> Result<Collected, ModuleError> {
    let mut records = BiffRecords::new(workbook);
    loop {
        match records.next()? {
            NextRecord::Record { .. } => {}
            NextRecord::End => return Ok(Collected::Whole),
            NextRecord::Damaged(_) if records.sheets_have_ended() => {
                return Ok(Collected::Whole);
            }
            NextRecord::Damaged(_) => return Ok(Collected::Damaged),
        }
        if !records.record_is_drawing_group() {
            continue;
        }
        let data = records.record().data();
        context
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, data.length())?;
        production.write(data)?;
    }
}
