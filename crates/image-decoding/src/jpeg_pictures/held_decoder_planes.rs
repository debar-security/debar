use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};

use zune_core::bytestream::ZCursor;
use zune_jpeg::JpegDecoder;

use super::{Coding, CoefficientsHeld, Header, decoder_options};
use crate::jpeg_frames::JpegFrame;
use crate::jpeg_segments::DecoderState;
use crate::pixel_colours::grey_in_place;

const MOST_PIXELS_COMPARED: u64 = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Way {
    TheLumaWhereNoChannelIsClamped,
    EveryColour,
    Corrupt,
    TheHeldDecoder,
    NotComparedWhereTheHeldDecoderOverflows,
}

enum Held {
    Plane(Vec<u8>),
    NoPlane,
    Overflowed,
}

enum Ours {
    Plane(Vec<u8>, Way),
    Corrupt,
    LeftToTheHeldDecoder,
}

fn header_of(object: &[u8]) -> Option<Header> {
    Header::read::<()>(object, Coding::Progressive, CoefficientsHeld::ForEveryBlock)
        .ok()
        .filter(|header| header.frame.size.pixels() <= MOST_PIXELS_COMPARED)
}

fn held_reading(object: &[u8]) -> Held {
    let Some(header) = header_of(object) else {
        return Held::NoPlane;
    };
    let bytes = header
        .frame
        .size
        .pixels()
        .saturating_mul(header.layout_bytes());
    let mut picture = vec![0; usize::try_from(bytes).unwrap_or(0)];
    let options = decoder_options().jpeg_set_out_colorspace(header.output);
    let decoded = catch_unwind(AssertUnwindSafe(|| {
        JpegDecoder::new_with_options(ZCursor::new(object), options).decode_into(&mut picture)
    }));
    match decoded {
        Ok(Ok(())) => Held::Plane(grey_in_place(header.layout, picture)),
        Err(panic) if is_an_overflow_check(panic.as_ref()) => Held::Overflowed,
        Ok(Err(_)) | Err(_) => Held::NoPlane,
    }
}

pub(super) fn held_plane(object: &[u8]) -> Option<Vec<u8>> {
    match held_reading(object) {
        Held::Plane(plane) => Some(plane),
        Held::NoPlane | Held::Overflowed => None,
    }
}

fn is_an_overflow_check(panic: &(dyn Any + Send)) -> bool {
    panic
        .downcast_ref::<&str>()
        .is_some_and(|message| message.ends_with("with overflow"))
}

fn our_plane(object: &[u8]) -> Ours {
    let frame = header_of(object).and_then(|header| {
        DecoderState::through_the_first_scan_header(object)
            .ok()
            .and_then(|(state, entropy_start)| JpegFrame::of(state, object, entropy_start))
            .filter(|frame| header.is_read_alike_by(frame))
    });
    let Some(frame) = frame else {
        return Ours::LeftToTheHeldDecoder;
    };
    let way = if frame.takes_the_luma_where_no_channel_is_clamped() {
        Way::TheLumaWhereNoChannelIsClamped
    } else {
        Way::EveryColour
    };
    let mut plane = Vec::new();
    let decoded = frame.decode(
        object,
        |_| Ok::<(), ()>(()),
        |row| plane.extend_from_slice(row),
    );
    match decoded {
        Ok(()) => Ours::Plane(plane, way),
        Err(_) => Ours::Corrupt,
    }
}

pub(super) fn way_read_as_the_held_decoder_reads(name: &str, object: &[u8]) -> Way {
    let ours = catch_unwind(AssertUnwindSafe(|| our_plane(object)));
    let Ok(ours) = ours else {
        panic!("{name}: the decoder by rows panicked");
    };
    match ours {
        Ours::LeftToTheHeldDecoder => Way::TheHeldDecoder,
        Ours::Corrupt => match held_reading(object) {
            Held::Plane(_) => panic!("{name}: corrupt, where the held decoder gives a plane"),
            Held::NoPlane | Held::Overflowed => Way::Corrupt,
        },
        Ours::Plane(plane, way) => match held_reading(object) {
            Held::NoPlane => panic!("{name}: a plane, where the held decoder gives none"),
            Held::Overflowed => Way::NotComparedWhereTheHeldDecoderOverflows,
            Held::Plane(held) => {
                let differing = plane
                    .iter()
                    .zip(&held)
                    .position(|(ours, held)| ours != held);
                assert!(
                    plane.len() == held.len() && differing.is_none(),
                    "{name}: {} pixels for {}, first differing {differing:?}",
                    plane.len(),
                    held.len()
                );
                way
            }
        },
    }
}
