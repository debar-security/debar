use debar_image::FoundBy;
use debar_matching::WorkMeter;

use crate::limits::Limit;
use crate::upx_packed_executables::image_fields::u32_at;
use crate::upx_packed_executables::lzma_streams::{
    LZMA_IMPORT_POINTER_PLACES, LzmaDecoding, LzmaStub, LzmaStubForm, lzma_decoded, lzma_skew,
    lzma_stub,
};
use crate::upx_packed_executables::nrv_streams::{EVERY_NRV_STREAM, NrvStream, decoded_length};
use crate::upx_packed_executables::rebuilt_image::{Decoded, UnpackedImage, rebuilt};
use crate::upx_packed_executables::working_image::WorkingImage;

pub const ENTRY_CODE_BYTES: usize = 168;

pub struct PackedExecutable<'p> {
    pub packed: &'p [u8],
    pub packed_and_what_follows: &'p [u8],
    pub room_left_under_the_bound: u64,
    pub room: u32,
    pub entry_code: &'p [u8; ENTRY_CODE_BYTES],
    pub entry_point_address: u32,
    pub image_base: u32,
    pub unpacked_address: u32,
    pub packed_address: u32,
    pub work_beyond_the_reference: Option<&'p WorkMeter>,
    pub no_place_beyond_the_reference: Option<Limit>,
}

pub enum Outcome {
    Unpacked(UnpackedImage, FoundBy),
    UnpackedFromDataCutShort(UnpackedImage, FoundBy),
    PastTheDecoderBound,
    NamedButNotDecoded,
    NothingNamedNorDecoded,
    WorkRanOut,
    WorkBeyondTheReferenceRanOut,
    LeftOutBeyondTheReference(Limit),
}

const NRV2B_DECOMPRESSOR: [u8; 24] = [
    0x11, 0xdb, 0x11, 0xc9, 0x01, 0xdb, 0x75, 0x07, 0x8b, 0x1e, 0x83, 0xee, 0xfc, 0x11, 0xdb, 0x11,
    0xc9, 0x11, 0xc9, 0x75, 0x20, 0x41, 0x01, 0xdb,
];
const NRV2D_DECOMPRESSOR: [u8; 24] = [
    0x83, 0xf0, 0xff, 0x74, 0x78, 0xd1, 0xf8, 0x89, 0xc5, 0xeb, 0x0b, 0x01, 0xdb, 0x75, 0x07, 0x8b,
    0x1e, 0x83, 0xee, 0xfc, 0x11, 0xdb, 0x11, 0xc9,
];
const NRV2E_DECOMPRESSOR: [u8; 24] = [
    0xeb, 0x52, 0x31, 0xc9, 0x83, 0xe8, 0x03, 0x72, 0x11, 0xc1, 0xe0, 0x08, 0x8a, 0x06, 0x46, 0x83,
    0xf0, 0xff, 0x74, 0x75, 0xd1, 0xf8, 0x89, 0xc5,
];
const DECOMPRESSOR_PIECE_BYTES: usize = 13;
const DECOMPRESSOR_PIECES_AT: [usize; 2] = [0x69, 0x71];

const LOADS_THE_PACKED_DATA: u8 = 0xbe;
const LOADS_THE_PACKED_DATA_AT: usize = 1;
const PACKED_DATA_ADDRESS_AT: usize = 2;
const LARGEST_SKEW: u32 = 0xfff;
const SKEW_OF_THE_SECOND_TRY: u32 = 0x15;

pub fn names_a_decompressor(entry_code: &[u8; ENTRY_CODE_BYTES]) -> bool {
    named_stream(entry_code).is_some() || lzma_stub(entry_code).is_some()
}

pub fn unpacked(executable: &PackedExecutable<'_>, image: &mut WorkingImage<'_, '_>) -> Outcome {
    let named = named_stream(executable.entry_code);
    let tries = tries(executable, named);
    let unpacked = first_decoded(executable, image, &tries.by_the_reference);
    if image.work_ran_out() {
        return Outcome::WorkRanOut;
    }
    let stub = lzma_stub(executable.entry_code);
    let current_length = unpacked
        .as_ref()
        .map_or(executable.room, UnpackedImage::length);
    match &stub {
        Some(stub)
            if stub.form == LzmaStubForm::TheReferenceRecognises
                && stub.output_length <= current_length =>
        {
            let outcome = lzma_unpacked(
                executable,
                image,
                stub,
                unpacked.as_ref(),
                current_length,
                FoundBy::TheReference,
            );
            if unpacked.is_some() || !matches!(outcome, Outcome::NamedButNotDecoded) {
                return outcome;
            }
        }
        Some(_) | None => {
            if let Some(made) = unpacked {
                return Outcome::Unpacked(made, FoundBy::TheReference);
            }
        }
    }
    if let Some(limit) = executable.no_place_beyond_the_reference
        && tries_beyond_the_reference(executable, &tries.by_debar_alone, stub.as_ref())
    {
        return Outcome::LeftOutBeyondTheReference(limit);
    }
    let outcome = match executable.work_beyond_the_reference {
        Some(beyond) => image.charging_beyond_the_reference(beyond, |image| {
            unpacked_beyond_the_reference(executable, image, &tries.by_debar_alone, stub.as_ref())
        }),
        None => {
            unpacked_beyond_the_reference(executable, image, &tries.by_debar_alone, stub.as_ref())
        }
    };
    if image.work_beyond_the_reference_ran_out() {
        return Outcome::WorkBeyondTheReferenceRanOut;
    }
    outcome
}

fn tries_beyond_the_reference(
    executable: &PackedExecutable<'_>,
    tries: &[(NrvStream, u32)],
    stub: Option<&LzmaStub>,
) -> bool {
    !tries.is_empty()
        || stub.is_some_and(|stub| {
            stub.form == LzmaStubForm::WrittenByLaterUpx && stub.output_length <= executable.room
        })
}

fn unpacked_beyond_the_reference(
    executable: &PackedExecutable<'_>,
    image: &mut WorkingImage<'_, '_>,
    tries: &[(NrvStream, u32)],
    stub: Option<&LzmaStub>,
) -> Outcome {
    let unpacked = first_decoded(executable, image, tries);
    if image.work_ran_out() {
        return work_ran_out_of(image);
    }
    if let Some(made) = unpacked {
        return Outcome::Unpacked(made, FoundBy::DebarAlone);
    }
    match stub {
        Some(stub)
            if stub.form == LzmaStubForm::WrittenByLaterUpx
                && stub.output_length <= executable.room =>
        {
            lzma_unpacked(
                executable,
                image,
                stub,
                None,
                executable.room,
                FoundBy::DebarAlone,
            )
        }
        Some(_) => Outcome::NamedButNotDecoded,
        None if names_a_decompressor(executable.entry_code) => Outcome::NamedButNotDecoded,
        None => Outcome::NothingNamedNorDecoded,
    }
}

fn first_decoded(
    executable: &PackedExecutable<'_>,
    image: &mut WorkingImage<'_, '_>,
    tries: &[(NrvStream, u32)],
) -> Option<UnpackedImage> {
    for (stream, skew) in tries {
        let unpacked = decoded_from(executable, image, *stream, *skew);
        if unpacked.is_some() || image.work_ran_out() {
            return unpacked;
        }
    }
    None
}

const fn work_ran_out_of(image: &WorkingImage<'_, '_>) -> Outcome {
    if image.work_beyond_the_reference_ran_out() {
        Outcome::WorkBeyondTheReferenceRanOut
    } else {
        Outcome::WorkRanOut
    }
}

fn named_stream(entry_code: &[u8; ENTRY_CODE_BYTES]) -> Option<NrvStream> {
    let pieces: Vec<&[u8]> = DECOMPRESSOR_PIECES_AT
        .iter()
        .filter_map(|at| entry_code.get(*at..at.checked_add(DECOMPRESSOR_PIECE_BYTES)?))
        .collect();
    EVERY_NRV_STREAM.into_iter().find(|stream| {
        let decompressor = decompressor_of(*stream);
        pieces.iter().any(|piece| {
            decompressor
                .windows(DECOMPRESSOR_PIECE_BYTES)
                .any(|window| window == *piece)
        })
    })
}

const fn decompressor_of(stream: NrvStream) -> &'static [u8; 24] {
    match stream {
        NrvStream::TwoB => &NRV2B_DECOMPRESSOR,
        NrvStream::TwoD => &NRV2D_DECOMPRESSOR,
        NrvStream::TwoE => &NRV2E_DECOMPRESSOR,
    }
}

fn tries(executable: &PackedExecutable<'_>, named: Option<NrvStream>) -> Tries {
    let loaded_at = loaded_displacement(executable);
    let mut by_the_reference = Vec::new();
    if let Some(named) = named {
        by_the_reference.push((named, loaded_at));
        if loaded_at != 0 {
            by_the_reference.push((named, 0));
        }
    }
    for stream in EVERY_NRV_STREAM {
        if Some(stream) != named {
            by_the_reference.push((stream, 0));
            by_the_reference.push((stream, SKEW_OF_THE_SECOND_TRY));
        }
    }
    let by_debar_alone = EVERY_NRV_STREAM
        .into_iter()
        .map(|stream| (stream, loaded_at))
        .filter(|tried| !by_the_reference.contains(tried))
        .collect();
    Tries {
        by_the_reference,
        by_debar_alone,
    }
}

struct Tries {
    by_the_reference: Vec<(NrvStream, u32)>,
    by_debar_alone: Vec<(NrvStream, u32)>,
}

fn loaded_displacement(executable: &PackedExecutable<'_>) -> u32 {
    if executable.entry_code.get(LOADS_THE_PACKED_DATA_AT) != Some(&LOADS_THE_PACKED_DATA) {
        return 0;
    }
    let Some(address) = u32_at(executable.entry_code, PACKED_DATA_ADDRESS_AT) else {
        return 0;
    };
    let displacement = i64::from(address)
        .saturating_sub(i64::from(executable.image_base))
        .saturating_sub(i64::from(executable.packed_address));
    let packed_length = i64::try_from(executable.packed.len()).unwrap_or(i64::MAX);
    match u32::try_from(displacement) {
        Ok(displacement)
            if displacement > 0
                && displacement <= LARGEST_SKEW
                && i64::from(displacement) <= packed_length =>
        {
            displacement
        }
        _ => 0,
    }
}

fn decoded_from(
    executable: &PackedExecutable<'_>,
    image: &mut WorkingImage<'_, '_>,
    stream: NrvStream,
    skew: u32,
) -> Option<UnpackedImage> {
    let packed = executable.packed.get(usize::try_from(skew).ok()?..)?;
    let end_of_the_data = decoded_length(stream, packed, image, executable.room)?;
    let decoded = Decoded {
        packed,
        import_pointer_places: stream.import_pointer_places(),
        entry_point_address: i64::from(executable.entry_point_address)
            .saturating_sub(i64::from(skew)),
        unpacked_address: executable.unpacked_address,
        packed_address: executable.packed_address,
        end_of_the_data,
    };
    rebuilt(&decoded, image, executable.room)
}

fn lzma_unpacked(
    executable: &PackedExecutable<'_>,
    image: &mut WorkingImage<'_, '_>,
    stub: &LzmaStub,
    unpacked: Option<&UnpackedImage>,
    current_length: u32,
    tried_by: FoundBy,
) -> Outcome {
    let room_left_under_the_bound = executable.room_left_under_the_bound;
    if let Some(earlier) = unpacked {
        match copied_over_the_working_image(earlier, image, room_left_under_the_bound) {
            CopyOver::Copied => {}
            CopyOver::PastTheDecoderBound => return Outcome::PastTheDecoderBound,
            CopyOver::NotCopied if image.work_ran_out() => return work_ran_out_of(image),
            CopyOver::NotCopied => return Outcome::NamedButNotDecoded,
        }
    }
    let skew = lzma_skew(
        executable.entry_code,
        executable.packed.len(),
        executable.packed_address,
        executable.image_base,
    );
    let Ok(skew_at) = usize::try_from(skew) else {
        return Outcome::NamedButNotDecoded;
    };
    let stream = executable
        .packed_and_what_follows
        .get(skew_at..)
        .unwrap_or_default();
    let cut_short = match lzma_decoded(stub, stream, image, room_left_under_the_bound) {
        LzmaDecoding::Decoded => false,
        LzmaDecoding::DecodedShort => true,
        LzmaDecoding::Failed => return Outcome::NamedButNotDecoded,
        LzmaDecoding::PastTheDecoderBound => return Outcome::PastTheDecoderBound,
        LzmaDecoding::WorkRanOut => return work_ran_out_of(image),
    };
    let decoded = Decoded {
        packed: executable.packed.get(skew_at..).unwrap_or_default(),
        import_pointer_places: &LZMA_IMPORT_POINTER_PLACES,
        entry_point_address: i64::from(executable.entry_point_address),
        unpacked_address: executable.unpacked_address,
        packed_address: executable.packed_address,
        end_of_the_data: stub.output_length,
    };
    let unpacked = match rebuilt(&decoded, image, stub.output_length) {
        Some(made) => made.over_the_working_image(current_length),
        None if image.work_ran_out() => return work_ran_out_of(image),
        None => UnpackedImage::InTheWorkingImage {
            length: current_length,
        },
    };
    if cut_short {
        Outcome::UnpackedFromDataCutShort(unpacked, tried_by)
    } else {
        Outcome::Unpacked(unpacked, tried_by)
    }
}

enum CopyOver {
    Copied,
    PastTheDecoderBound,
    NotCopied,
}

fn copied_over_the_working_image(
    earlier: &UnpackedImage,
    image: &mut WorkingImage<'_, '_>,
    room_left_under_the_bound: u64,
) -> CopyOver {
    if matches!(earlier, UnpackedImage::InTheWorkingImage { .. }) {
        return CopyOver::Copied;
    }
    if u64::from(earlier.length()) > room_left_under_the_bound {
        return CopyOver::PastTheDecoderBound;
    }
    let mut copy = Vec::new();
    let Ok(copy_length) = usize::try_from(earlier.length()) else {
        return CopyOver::PastTheDecoderBound;
    };
    if copy.try_reserve_exact(copy_length).is_err() {
        return CopyOver::PastTheDecoderBound;
    }
    let written = earlier.write_from(image.bytes_mut(), &mut |bytes| {
        copy.extend_from_slice(bytes);
        Ok::<(), ()>(())
    });
    let copied = matches!(written, Some(Ok(())))
        && image
            .bytes_mut()
            .get_mut(..copy.len())
            .map(|start| start.copy_from_slice(&copy))
            .is_some()
        && image
            .charge(u64::try_from(copy.len()).unwrap_or(u64::MAX))
            .is_some();
    if copied {
        CopyOver::Copied
    } else {
        CopyOver::NotCopied
    }
}
