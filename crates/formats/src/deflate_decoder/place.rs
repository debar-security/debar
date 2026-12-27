use crate::deflate_decoder::history::{History, as_count};
use crate::deflate_decoder::{Codes, DeflateDecoder, State};
use crate::held_bytes::bytes_held_by;

pub struct DeflatePlace(DeflateDecoder);

impl DeflatePlace {
    #[must_use]
    pub fn gone_on_from(&self) -> DeflateDecoder {
        let Self(decoder) = self;
        decoder.standing_here_with(decoder.history.with_room_to_go_on())
    }
}

impl DeflateDecoder {
    #[must_use]
    pub fn place(&self) -> DeflatePlace {
        DeflatePlace(self.standing_here_with(self.history.reachable_alone()))
    }

    #[must_use]
    pub fn bytes_a_place_holds(&self) -> u64 {
        as_count(size_of::<DeflatePlace>())
            .saturating_add(as_count(self.history.reachable_bytes().len()))
            .saturating_add(bytes_held_by(&self.held))
            .saturating_add(self.state.bytes_held())
    }

    fn standing_here_with(&self, history: History) -> Self {
        Self {
            held: self.held.clone(),
            state: self.state.clone(),
            history,
            work: self.work.clone(),
            ..*self
        }
    }
}

impl State {
    fn bytes_held(&self) -> u64 {
        match self {
            Self::Dynamic(codes) => codes.bytes_held(),
            Self::ZlibHeader
            | Self::BlockHeader
            | Self::StoredData { .. }
            | Self::Fixed
            | Self::Trailer => 0,
        }
    }
}

impl Codes {
    fn bytes_held(&self) -> u64 {
        as_count(size_of::<Self>())
            .saturating_add(self.literals_and_lengths.bytes_held())
            .saturating_add(self.distances.bytes_held())
    }
}
