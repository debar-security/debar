mod attempts;
mod fixed_headers;
mod image_fields;
mod nrv_streams;
mod rebuilt_image;

use debar_image::{EngineFeature, ObjectKind};

use crate::context::ModuleContext;
use crate::executable_layout::{PackingLayout, PackingSection, narrow_packing_layout};
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;
use crate::upx_packed_executables::attempts::{
    ENTRY_CODE_BYTES, Outcome, PackedExecutable, unpacked,
};

pub struct UpxPackedExecutables;

pub static UPX_PACKED_EXECUTABLES: UpxPackedExecutables = UpxPackedExecutables;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];
const LEAST_PACKED_BYTES: u32 = 0x1a;
const LARGEST_IMAGE: u32 = 1 << 30;
const ROOM_BEYOND_THE_IMAGE: u32 = 8192;

impl FormatModule for UpxPackedExecutables {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn engine_feature_needed(&self) -> Option<EngineFeature> {
        Some(EngineFeature::UnpackUpx)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(UnpackedImage {
            object: Some(object),
        }))
    }
}

struct UnpackedImage<'o> {
    object: Option<Object<'o>>,
}

impl<'o> PartSource<'o> for UnpackedImage<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(object) = self.object.take() else {
            return Ok(None);
        };
        let Some(image) = unpacked_image(&object, context)? else {
            return Ok(None);
        };
        let mut production = context.produce()?;
        production.write(&image)?;
        Ok(Some(ModuleOutput::Part(Part {
            bytes: PartBytes::Kept(production.finished()),
            role: PartRole::Child { kind: None },
        })))
    }
}

struct PackedPair {
    unpacked: PackingSection,
    packed: PackingSection,
}

fn unpacked_image(
    object: &Object<'_>,
    context: &mut ModuleContext,
) -> Result<Option<Vec<u8>>, ModuleError> {
    let Some(layout) = narrow_packing_layout(object)? else {
        return Ok(None);
    };
    let Some(pair) = packed_pair(&layout) else {
        return Ok(None);
    };
    let Some(entry_code) = read_within(
        object,
        u64::from(layout.entry_point),
        u64::try_from(ENTRY_CODE_BYTES).unwrap_or(u64::MAX),
    )?
    else {
        return Ok(None);
    };
    let Ok(entry_code) = <[u8; ENTRY_CODE_BYTES]>::try_from(entry_code) else {
        return Ok(None);
    };
    let packed_length = pair.packed.length;
    let room = pair
        .unpacked
        .virtual_size
        .wrapping_add(pair.packed.virtual_size);
    if context.admit(u64::from(room.max(packed_length))).is_err() {
        return Ok(None);
    }
    if packed_length < LEAST_PACKED_BYTES || room <= packed_length || room > LARGEST_IMAGE {
        return Ok(None);
    }
    let working_bytes = u64::from(room).saturating_add(u64::from(ROOM_BEYOND_THE_IMAGE));
    if working_bytes > context.largest_decoder_history() {
        context.reached_silently(Limit::LargestDecoderHistory);
        return Ok(None);
    }
    let Some(packed) = read_within(
        object,
        u64::from(pair.packed.start),
        u64::from(packed_length),
    )?
    else {
        return Ok(None);
    };
    let Ok(working_bytes) = usize::try_from(working_bytes) else {
        return Ok(None);
    };
    let mut image = vec![0u8; working_bytes];
    let unpacking = unpacked(
        &PackedExecutable {
            packed: &packed,
            room,
            entry_code: &entry_code,
            entry_point_address: layout.entry_point_address,
            image_base: layout.image_base,
            unpacked_address: pair.unpacked.virtual_address,
            packed_address: pair.packed.virtual_address,
        },
        &mut image,
    );
    object.count_decoded_after_the_budget(
        usize::try_from(unpacking.streams_decoded.saturating_mul(u64::from(room)))
            .unwrap_or(usize::MAX),
    );
    let Outcome::Unpacked { length } = unpacking.outcome else {
        return Ok(None);
    };
    image.truncate(usize::try_from(length).unwrap_or(usize::MAX));
    Ok(Some(image))
}

fn packed_pair(layout: &PackingLayout) -> Option<PackedPair> {
    layout.sections.windows(2).find_map(|pair| match pair {
        [unpacked, packed]
            if unpacked.length == 0
                && unpacked.virtual_size != 0
                && packed.length != 0
                && packed.virtual_size != 0 =>
        {
            Some(PackedPair {
                unpacked: *unpacked,
                packed: *packed,
            })
        }
        _ => None,
    })
}
