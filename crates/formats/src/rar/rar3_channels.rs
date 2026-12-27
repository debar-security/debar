use std::iter::StepBy;
use std::slice::IterMut;

#[derive(Clone, Copy)]
pub struct ChannelCount(usize);

impl ChannelCount {
    pub const COLOURS: Self = Self(3);

    pub fn stated(count: u32, most: u32) -> Option<Self> {
        let within = (1..=most).contains(&count);
        usize::try_from(count).ok().filter(|_| within).map(Self)
    }

    pub const fn get(self) -> usize {
        self.0
    }
}

pub fn channels_stored_whole(
    stored: &[u8],
    channels: ChannelCount,
) -> impl Iterator<Item = (usize, &[u8])> {
    let mut later = stored;
    (0..channels.get().min(stored.len())).map_while(move |channel| {
        let bytes = stored
            .len()
            .saturating_sub(channel)
            .div_ceil(channels.get());
        let (own, rest) = later.split_at_checked(bytes)?;
        later = rest;
        Some((channel, own))
    })
}

pub fn places_of_the_channel(
    interleaved: &mut [u8],
    channel: usize,
    channels: ChannelCount,
) -> StepBy<IterMut<'_, u8>> {
    interleaved
        .get_mut(channel..)
        .unwrap_or_default()
        .iter_mut()
        .step_by(channels.get())
}

pub fn delta_decoded(stored: &[u8], decoded: &mut [u8], channels: ChannelCount) {
    for (channel, differences) in channels_stored_whole(stored, channels) {
        let mut last = 0u8;
        for (difference, place) in differences
            .iter()
            .zip(places_of_the_channel(decoded, channel, channels))
        {
            last = last.wrapping_sub(*difference);
            *place = last;
        }
    }
}
