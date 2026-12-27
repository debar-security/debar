use crate::rar::rar3_channels::{ChannelCount, channels_stored_whole};

const COLOURS: usize = ChannelCount::COLOURS.get();

pub struct PictureLayout {
    to_the_pixel_above: usize,
    to_the_pixel_above_left: usize,
    first_pixel: usize,
}

impl PictureLayout {
    pub fn of(row_and_a_pixel: u32, first_pixel: u32, bytes: usize) -> Option<Self> {
        let to_the_pixel_above_left = usize::try_from(row_and_a_pixel).ok()?;
        let to_the_pixel_above = to_the_pixel_above_left.checked_sub(COLOURS)?;
        let first_pixel = usize::try_from(first_pixel).ok()?;
        let fits = bytes >= COLOURS && to_the_pixel_above <= bytes && first_pixel < COLOURS;
        fits.then_some(Self {
            to_the_pixel_above,
            to_the_pixel_above_left,
            first_pixel,
        })
    }
}

pub fn picture_decoded(stored: &[u8], picture: &mut [u8], layout: &PictureLayout) {
    for (colour, errors) in channels_stored_whole(stored, ChannelCount::COLOURS) {
        colour_decoded(errors, picture, colour, layout);
    }
    middle_colour_added(picture, layout.first_pixel);
}

fn colour_decoded(errors: &[u8], picture: &mut [u8], colour: usize, layout: &PictureLayout) {
    let mut left = 0u8;
    for (at, error) in (colour..).step_by(COLOURS).zip(errors) {
        let above = at
            .checked_sub(layout.to_the_pixel_above_left)
            .and_then(|up_left| {
                let up = at.checked_sub(layout.to_the_pixel_above)?;
                Some((*picture.get(up)?, *picture.get(up_left)?))
            });
        let predicted = match above {
            Some((up, up_left)) => nearest_to_the_slope(left, up, up_left),
            None => left,
        };
        left = predicted.wrapping_sub(*error);
        if let Some(place) = picture.get_mut(at) {
            *place = left;
        }
    }
}

fn nearest_to_the_slope(left: u8, up: u8, up_left: u8) -> u8 {
    let along_the_row = i16::from(up).abs_diff(i16::from(up_left));
    let down_the_column = i16::from(left).abs_diff(i16::from(up_left));
    let slope = i16::from(left)
        .wrapping_add(i16::from(up))
        .wrapping_sub(i16::from(up_left));
    let along_both = slope.abs_diff(i16::from(up_left));
    if along_the_row <= down_the_column.min(along_both) {
        left
    } else if down_the_column <= along_both {
        up
    } else {
        up_left
    }
}

fn middle_colour_added(picture: &mut [u8], first_pixel: usize) {
    let (pixels, _) = picture
        .get_mut(first_pixel..)
        .unwrap_or_default()
        .as_chunks_mut::<COLOURS>();
    for [first, middle, last] in pixels {
        *first = first.wrapping_add(*middle);
        *last = last.wrapping_add(*middle);
    }
}
