use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::ObjectBytes;

use crate::accounts::{DecodingEnd, ReadFrom};
use crate::byte_store::{Production, released_unfinished};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::ole2::biff_records::{BiffRecords, NextRecord};
use crate::ole2::office_art_pictures::OfficeArtPictures;
use crate::ole2::stream_bytes::ChainedStream;

pub struct DrawingGroupPictures {
    drawing_group: Rc<dyn ObjectBytes>,
    pictures: OfficeArtPictures,
    work: WorkMeter,
    found_by: FoundBy,
    awaiting_the_picture: bool,
}

pub fn drawing_group_pictures(
    workbook: &ChainedStream<'_>,
    context: &mut ModuleContext,
) -> Result<Option<DrawingGroupPictures>, ModuleError> {
    let mut production = context.produce()?;
    match collected(workbook, production.as_mut(), context)? {
        Collected::Whole => {}
        Collected::Damaged => {
            context.reached_silently(Limit::DamagedStructure);
            released_unfinished(production);
            return Ok(None);
        }
    }
    Ok(Some(DrawingGroupPictures {
        drawing_group: production.finished(),
        pictures: OfficeArtPictures::default(),
        work: context.work(),
        found_by: FoundBy::TheReference,
        awaiting_the_picture: false,
    }))
}

impl DrawingGroupPictures {
    pub fn found_by_debar_alone(self) -> Self {
        Self {
            found_by: FoundBy::DebarAlone,
            ..self
        }
    }

    pub fn next<'o>(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_the_picture) && every_picture_is_refused(context) {
            return Ok(None);
        }
        while let Some(window) = self
            .pictures
            .next(self.drawing_group.as_ref(), &self.work)?
        {
            let Some(picture) = KeptWindow::of(&self.drawing_group, window.offset, window.length)
            else {
                continue;
            };
            if self.found_by == FoundBy::DebarAlone
                && window.length > LARGEST_OBJECT_LEFT_UNSCANNED
                && let Some(limit) = context.no_place_beyond_the_reference()
            {
                context.reached_beyond_the_reference(limit);
                return Ok(None);
            }
            self.awaiting_the_picture = true;
            return Ok(Some(Part {
                bytes: PartBytes::Decoded {
                    kept: Rc::new(picture),
                    from: ReadFrom::BytesOtherPartsHold,
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                },
                role: PartRole::Child {
                    kind: None,
                    found_by: self.found_by,
                },
            }));
        }
        Ok(None)
    }
}

fn every_picture_is_refused(context: &ModuleContext) -> bool {
    let Some(PartOutcome::Refused(limit)) = context.last_part() else {
        return false;
    };
    limit == Limit::MostFiles
        || limit == Limit::DeepestLevel
        || context
            .scan_bytes_left()
            .is_some_and(|left| left <= LARGEST_OBJECT_LEFT_UNSCANNED)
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
