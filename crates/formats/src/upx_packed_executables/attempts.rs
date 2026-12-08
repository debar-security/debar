use crate::upx_packed_executables::image_fields::u32_at;
use crate::upx_packed_executables::nrv_streams::{EVERY_NRV_STREAM, NrvStream, decoded};
use crate::upx_packed_executables::rebuilt_image::{Decoded, UnpackedImage, rebuilt};

pub const ENTRY_CODE_BYTES: usize = 168;

pub struct PackedExecutable<'p> {
    pub packed: &'p [u8],
    pub room: u32,
    pub entry_code: &'p [u8; ENTRY_CODE_BYTES],
    pub entry_point_address: u32,
    pub image_base: u32,
    pub unpacked_address: u32,
    pub packed_address: u32,
}

pub enum Outcome {
    Unpacked(UnpackedImage),
    NotUnpacked,
    LeftForLzma,
}

pub struct Unpacking {
    pub outcome: Outcome,
    pub bytes_decoded: u64,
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

const LZMA_FIXED_PROPERTIES_DECOMPRESSOR: [u8; 20] = [
    0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03, 0x03, 0x00, 0x02, 0x00, 0x90, 0x90, 0x90, 0x90,
    0x90, 0x55, 0x57, 0x56,
];
const LZMA_FIXED_PROPERTIES_AT: usize = 0x2f;
const LZMA_FIXED_PROPERTIES_LENGTH_AT: usize = 0x21;
const LZMA_READ_PROPERTIES_START: [u8; 8] = [0x56, 0x83, 0xc3, 0x04, 0x53, 0x50, 0xc7, 0x03];
const LZMA_READ_PROPERTIES_START_AT: usize = 0x39;
const LZMA_READ_PROPERTIES_END: [u8; 8] = [0x90, 0x90, 0x90, 0x55, 0x57, 0x56, 0x53, 0x83];
const LZMA_READ_PROPERTIES_END_AT: usize = 0x45;
const LZMA_READ_PROPERTIES_LENGTH_AT: usize = 0x2b;

pub fn names_a_decompressor(entry_code: &[u8; ENTRY_CODE_BYTES]) -> bool {
    named_stream(entry_code).is_some() || lzma_output_length(entry_code).is_some()
}

pub fn unpacked(executable: &PackedExecutable<'_>, image: &mut [u8]) -> Unpacking {
    let named = named_stream(executable.entry_code);
    let mut bytes_decoded: u64 = 0;
    let mut unpacked = None;
    for (stream, skew) in tries(executable, named) {
        let (written, image_made) = decoded_from(executable, image, stream, skew);
        bytes_decoded = bytes_decoded.saturating_add(u64::from(written));
        if let Some(made) = image_made {
            bytes_decoded = bytes_decoded.saturating_add(u64::from(made.length()));
            unpacked = Some(made);
            break;
        }
    }
    let lzma_output_length = lzma_output_length(executable.entry_code);
    let left_for_lzma = lzma_output_length.is_some_and(|lzma_length| {
        lzma_length
            <= unpacked
                .as_ref()
                .map_or(executable.room, UnpackedImage::length)
    });
    let outcome = match unpacked {
        _ if left_for_lzma => Outcome::LeftForLzma,
        Some(made) => Outcome::Unpacked(made),
        None => Outcome::NotUnpacked,
    };
    Unpacking {
        outcome,
        bytes_decoded,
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

fn tries(executable: &PackedExecutable<'_>, named: Option<NrvStream>) -> Vec<(NrvStream, u32)> {
    let mut tries = Vec::new();
    if let Some(named) = named {
        let skew = named_skew(executable);
        tries.push((named, skew));
        if skew != 0 {
            tries.push((named, 0));
        }
    }
    for stream in EVERY_NRV_STREAM {
        if Some(stream) != named {
            tries.push((stream, 0));
            tries.push((stream, SKEW_OF_THE_SECOND_TRY));
        }
    }
    tries
}

fn named_skew(executable: &PackedExecutable<'_>) -> u32 {
    if executable.entry_code.get(LOADS_THE_PACKED_DATA_AT) != Some(&LOADS_THE_PACKED_DATA) {
        return 0;
    }
    let Some(address) = u32_at(executable.entry_code, PACKED_DATA_ADDRESS_AT) else {
        return 0;
    };
    let skew = address
        .wrapping_sub(executable.image_base)
        .wrapping_sub(executable.packed_address);
    let packed_length = u32::try_from(executable.packed.len()).unwrap_or(u32::MAX);
    if i32::from_le_bytes(skew.to_le_bytes()) > 0 && skew <= LARGEST_SKEW && skew <= packed_length {
        skew
    } else {
        0
    }
}

fn decoded_from(
    executable: &PackedExecutable<'_>,
    image: &mut [u8],
    stream: NrvStream,
    skew: u32,
) -> (u32, Option<UnpackedImage>) {
    let Some(packed) = usize::try_from(skew)
        .ok()
        .and_then(|skew| executable.packed.get(skew..))
    else {
        return (0, None);
    };
    let decoding = decoded(stream, packed, image, executable.room);
    let Some(end_of_the_data) = decoding.end else {
        return (decoding.written, None);
    };
    let decoded = Decoded {
        packed,
        import_pointer_places: stream.import_pointer_places(),
        entry_point_address: executable.entry_point_address.wrapping_sub(skew),
        unpacked_address: executable.unpacked_address,
        packed_address: executable.packed_address,
        end_of_the_data,
    };
    (decoding.written, rebuilt(&decoded, image, executable.room))
}

fn lzma_output_length(entry_code: &[u8; ENTRY_CODE_BYTES]) -> Option<u32> {
    let holds = |at: usize, expected: &[u8]| {
        at.checked_add(expected.len())
            .and_then(|end| entry_code.get(at..end))
            == Some(expected)
    };
    if holds(
        LZMA_FIXED_PROPERTIES_AT,
        &LZMA_FIXED_PROPERTIES_DECOMPRESSOR,
    ) {
        return u32_at(entry_code, LZMA_FIXED_PROPERTIES_LENGTH_AT);
    }
    if holds(LZMA_READ_PROPERTIES_START_AT, &LZMA_READ_PROPERTIES_START)
        && holds(LZMA_READ_PROPERTIES_END_AT, &LZMA_READ_PROPERTIES_END)
    {
        return u32_at(entry_code, LZMA_READ_PROPERTIES_LENGTH_AT);
    }
    None
}
