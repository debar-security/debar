use debar_image::{Arguments, DocumentCall};

use crate::document_at_a_hook_point::{DocumentHookPoint, DocumentObject, DocumentPhase};
use crate::program_buffers::bytes_in_whole_pages;

use super::{FAILED, NULL_POINTER, input_read_into, integer, word_result};
use crate::signature_program::{ByteWork, ProgramFault, Run, RunStop, malformed};

const DONE: u32 = 0;
const SIZE_OF_NO_OBJECT: u32 = 0;
const BYTES_BEFORE_THE_NEXT_OBJECT_LEFT_OUT: u32 = 4;
const EXTRACTED_OBJECT: u32 = 0;
const OBJECT_LOOK_UP_WORK: u64 = 1;
const SEARCH_BY_ID_WORK: u64 = 4;
const OBJECT_AND_THE_NEXT_LOOK_UP_WORK: u64 = 2;
const BUFFER_COPIED_INTO_WORK: u64 = 12;

fn hook_point<'r>(run: &Run<'r>) -> Result<DocumentHookPoint<'r>, RunStop> {
    run.place.runs_on.document().ok_or_else(malformed)
}

fn object_asked_about(
    run: &mut Run<'_>,
    arguments: Arguments<'_>,
) -> Result<Option<DocumentObject>, RunStop> {
    let index = integer(run, arguments, 0)?;
    run.charge_work(OBJECT_LOOK_UP_WORK)?;
    Ok(hook_point(run)?.document.object(index))
}

#[inline(never)]
pub fn answer(
    run: &mut Run<'_>,
    call: DocumentCall,
    arguments: Arguments<'_>,
) -> Result<u64, RunStop> {
    word_result(match call {
        DocumentCall::ObjectBytes => return object_bytes(run, arguments),
        DocumentCall::ObjectCount => object_count(run),
        DocumentCall::Flags => flags(run),
        DocumentCall::SetFlags => set_flags(run, arguments),
        DocumentCall::FindObject => find_object(run, arguments),
        DocumentCall::ObjectSize => object_size(run, arguments),
        DocumentCall::ObjectId => object_id(run, arguments),
        DocumentCall::ObjectFlags => object_flags(run, arguments),
        DocumentCall::SetObjectFlags => set_object_flags(run, arguments),
        DocumentCall::ObjectStart => object_start(run, arguments),
        DocumentCall::Phase => phase(run),
        DocumentCall::ExtractedObject => extracted_object(run),
    })
}

fn object_count(run: &Run<'_>) -> Result<u32, RunStop> {
    Ok(hook_point(run)?.document.object_count())
}

fn flags(run: &Run<'_>) -> Result<u32, RunStop> {
    Ok(hook_point(run)?.document.flags())
}

fn set_flags(run: &Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let flags = integer(run, arguments, 0)?;
    hook_point(run)?.document.set_flags(flags);
    Ok(DONE)
}

fn find_object(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let id = integer(run, arguments, 0)?;
    let document = hook_point(run)?.document;
    run.charge_work(SEARCH_BY_ID_WORK.saturating_add(halvings_of(document.object_count())))?;
    Ok(document.first_object_with_id(id).unwrap_or(FAILED))
}

fn halvings_of(objects: u32) -> u64 {
    u64::from(u32::BITS.saturating_sub(objects.leading_zeros()))
}

fn object_id(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let object = object_asked_about(run, arguments)?;
    Ok(object.map_or(FAILED, |object| object.id))
}

fn object_flags(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let object = object_asked_about(run, arguments)?;
    Ok(object.map_or(FAILED, |object| object.flags))
}

fn set_object_flags(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let index = integer(run, arguments, 0)?;
    let flags = integer(run, arguments, 1)?;
    run.charge_work(OBJECT_LOOK_UP_WORK)?;
    let set = hook_point(run)?.document.set_object_flags(index, flags);
    Ok(set.map_or(FAILED, |()| DONE))
}

fn object_start(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let header_at = hook_point(run)?.document.header_at();
    let object = object_asked_about(run, arguments)?;
    Ok(object.map_or(FAILED, |object| {
        header_at.wrapping_add(object.start_as_recorded)
    }))
}

fn phase(run: &Run<'_>) -> Result<u32, RunStop> {
    let answers = run.rules.hooks.host_answers.document_phases;
    Ok(match hook_point(run)?.phase {
        DocumentPhase::BeforeItsObjectsAreFound => answers.before_its_objects_are_found,
        DocumentPhase::ItsObjectsAreFound => answers.its_objects_are_found,
        DocumentPhase::AnObjectIsExtracted => answers.an_object_is_extracted,
        DocumentPhase::ItsExtractionEnded => answers.its_extraction_ended,
    })
}

fn extracted_object(run: &Run<'_>) -> Result<u32, RunStop> {
    Ok(match hook_point(run)?.phase {
        DocumentPhase::AnObjectIsExtracted => EXTRACTED_OBJECT,
        DocumentPhase::BeforeItsObjectsAreFound
        | DocumentPhase::ItsObjectsAreFound
        | DocumentPhase::ItsExtractionEnded => FAILED,
    })
}

fn object_size(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u32, RunStop> {
    let index = integer(run, arguments, 0)?;
    run.charge_work(OBJECT_AND_THE_NEXT_LOOK_UP_WORK)?;
    let point = hook_point(run)?;
    let object = point.document.object(index);
    Ok(object.map_or(SIZE_OF_NO_OBJECT, |object| size_of(point, index, object)))
}

fn size_of(point: DocumentHookPoint<'_>, index: u32, object: DocumentObject) -> u32 {
    if point.phase == DocumentPhase::AnObjectIsExtracted {
        return SIZE_OF_NO_OBJECT;
    }
    let next = index
        .checked_add(1)
        .and_then(|next| point.document.object(next));
    match next {
        Some(next) => next
            .start_as_recorded
            .wrapping_sub(object.start_as_recorded)
            .wrapping_sub(BYTES_BEFORE_THE_NEXT_OBJECT_LEFT_OUT),
        None => point
            .document
            .length_from_its_header()
            .wrapping_sub(object.start_as_recorded),
    }
}

fn object_bytes(run: &mut Run<'_>, arguments: Arguments<'_>) -> Result<u64, RunStop> {
    let index = integer(run, arguments, 0)?;
    let wanted = integer(run, arguments, 1)?;
    run.charge_work(OBJECT_AND_THE_NEXT_LOOK_UP_WORK)?;
    let known = run.place.runs_on.document().and_then(|point| {
        let object = point.document.object(index)?;
        Some((object, size_of(point, index, object)))
    });
    let Some((object, size)) = known else {
        return if wanted == 0 {
            Err(RunStop::Fault(ProgramFault::OutsideRegion))
        } else {
            Ok(NULL_POINTER)
        };
    };
    let start = u64::from(object.start_as_recorded);
    let ends_past_the_input = start.saturating_add(u64::from(wanted)) > run.input_length;
    if wanted == 0 || wanted > size || ends_past_the_input {
        return Ok(NULL_POINTER);
    }
    run.charge_work(BUFFER_COPIED_INTO_WORK)?;
    run.charge_bytes(ByteWork::BufferPageFilled, bytes_in_whole_pages(wanted))?;
    run.charge_bytes(ByteWork::ObjectRead, u64::from(wanted))?;
    let copy = run.memory.allocate(wanted)?;
    input_read_into(run, start, copy, wanted)?;
    Ok(copy.0)
}
