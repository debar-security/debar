use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::SetupWork;
use debar_platform::input::ObjectBytes;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::byte_store::released_unfinished;
use crate::context::{ItsMember, ModuleContext, UnprovedExtraContent};
use crate::limits::{Extent, Limit};
use crate::module::ModuleError;
use crate::object::Object;
use crate::zip::decoded::{Method, WhereItIsKept, decode};
use crate::zip::members::Packed;

pub struct DecodedAhead {
    pub decoded: Rc<dyn ObjectBytes>,
    pub read: u64,
}

pub fn decoded_before_the_damage(
    method: Method,
    packed: &Packed<'_>,
    context: &mut ModuleContext,
) -> Result<Option<DecodedAhead>, ModuleError> {
    let wanted = match proof_of_what_was_held_in(method) {
        ProofOfItsKind::ByTheComparison => context.content_the_reference_passes_over_is_scanned(),
        ProofOfItsKind::NoneYet => {
            context.unproved_extra_content() == UnprovedExtraContent::Scanned
        }
    };
    if !wanted || context.its_member() == ItsMember::ScannedInAPart {
        return Ok(None);
    }
    let Some(work) = context.work_beyond_the_reference() else {
        return Ok(None);
    };
    if let Some(limit) = context.no_place_beyond_the_reference() {
        context.reached_beyond_the_reference(limit);
        return Ok(None);
    }
    let read_again = packed.read_again_and_metered_by(work);
    let decoded = decoded_within_the_extra_limits(method, &read_again, context);
    let Some((decoded, extent, read)) =
        contained_beyond_the_reference(FoundBy::DebarAlone, decoded, context)?
    else {
        return Ok(None);
    };
    if matches!(extent, Extent::Cut { .. }) {
        context.reached_beyond_the_reference(Limit::LargestFile);
    }
    Ok(Some(DecodedAhead { decoded, read }))
}

enum ProofOfItsKind {
    ByTheComparison,
    NoneYet,
}

const fn proof_of_what_was_held_in(method: Method) -> ProofOfItsKind {
    match method {
        Method::Deflate => ProofOfItsKind::ByTheComparison,
        Method::Stored | Method::Deflate64 | Method::Bzip2 | Method::Implode { .. } => {
            ProofOfItsKind::NoneYet
        }
    }
}

fn decoded_within_the_extra_limits(
    method: Method,
    compressed: &Object<'_>,
    context: &ModuleContext,
) -> Result<(Rc<dyn ObjectBytes>, Extent, u64), ModuleError> {
    compressed
        .work()
        .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    let mut production = context.produce_beyond_the_reference()?;
    match decode(
        method,
        compressed,
        context.largest_file(),
        WhereItIsKept {
            production: production.as_mut(),
            most_written: u64::MAX,
            summed_in: None,
        },
    ) {
        Ok(member) => Ok((production.finished(), member.extent, member.read)),
        Err(error) => {
            released_unfinished(production);
            Err(error)
        }
    }
}
