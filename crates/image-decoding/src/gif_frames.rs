use std::io::{self, Read};

use gif::streaming_decoder::{Block, Decoded, OutputBuffer, StreamingDecoder};

use crate::pixel_colours::{PixelLayout, grey_row};
use crate::shrinking::PictureSize;

const COLOURS: usize = 256;
const LONGEST_SUB_BLOCK: usize = 255;
const HELD_AT_ONCE: usize = 8 * 1024;
const BITS_THE_DECODER_HOLDS: usize = 64;
const WIDEST_CODE_BITS: usize = 12;
const PIXELS_OF_THE_LONGEST_CODE: usize = 1 << WIDEST_CODE_BITS;
const PIXELS_ONE_SUB_BLOCK_GIVES: usize = (LONGEST_SUB_BLOCK * 8 + BITS_THE_DECODER_HOLDS)
    / WIDEST_CODE_BITS
    * PIXELS_OF_THE_LONGEST_CODE;

pub(crate) const DECODER_BYTES: u64 = 64 * 1024;

pub(crate) struct Frame {
    pub(crate) left: u32,
    pub(crate) top: u32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) interlaced: bool,
}

impl Frame {
    pub(crate) fn pixels(&self) -> u64 {
        u64::from(self.width).saturating_mul(u64::from(self.height))
    }

    pub(crate) fn row_of_screen_row(&self, screen_row: u32) -> Option<u32> {
        let row = screen_row.wrapping_sub(self.top);
        (row < self.height).then_some(row)
    }
}

pub(crate) enum UnreadableGif {
    Ended,
    Refused { pixels_perhaps_decoded: u64 },
}

const REFUSED_BEFORE_ANY_PIXEL: UnreadableGif = UnreadableGif::Refused {
    pixels_perhaps_decoded: 0,
};

pub(crate) struct FirstFrame<R> {
    pub(crate) screen: PictureSize,
    pub(crate) frame: Frame,
    pub(crate) rows: GreyRows<R>,
}

pub(crate) fn first_frame<R: Read>(reader: R) -> Result<FirstFrame<R>, UnreadableGif> {
    let mut encoded = EncodedGif::new(reader);
    let mut palette_of_the_screen = None;
    loop {
        match encoded.next_event(&mut OutputBuffer::None)? {
            Decoded::GlobalPalette(palette) if !palette.is_empty() => {
                palette_of_the_screen = Some(palette);
            }
            Decoded::FrameMetadata(_) => break,
            Decoded::BlockStart(Block::Trailer) => return Err(UnreadableGif::Ended),
            _ => {}
        }
    }
    let described = encoded.decoder.current_frame();
    let palette = described
        .palette
        .as_deref()
        .or(palette_of_the_screen.as_deref())
        .ok_or(REFUSED_BEFORE_ANY_PIXEL)?;
    let grey_of_index = grey_of_each_index(palette);
    let frame = Frame {
        left: u32::from(described.left),
        top: u32::from(described.top),
        width: u32::from(described.width),
        height: u32::from(described.height),
        interlaced: described.interlaced,
    };
    let screen = PictureSize {
        width: u32::from(encoded.decoder.width()),
        height: u32::from(encoded.decoder.height()),
    };
    let indices = if frame.interlaced {
        Indices::OfOneRowAtATime
    } else {
        Indices::OfTheWholeFrame(FrameIndices::over(frame.pixels()))
    };
    Ok(FirstFrame {
        screen,
        frame,
        rows: GreyRows {
            encoded,
            indices,
            grey_of_index,
        },
    })
}

fn grey_of_each_index(palette: &[u8]) -> [u8; COLOURS] {
    let mut grey_of_index = [0; COLOURS];
    grey_row(PixelLayout::Rgb8, palette, &mut grey_of_index);
    grey_of_index
}

pub(crate) struct GreyRows<R> {
    encoded: EncodedGif<R>,
    indices: Indices,
    grey_of_index: [u8; COLOURS],
}

enum Indices {
    OfOneRowAtATime,
    OfTheWholeFrame(FrameIndices),
}

impl<R: Read> GreyRows<R> {
    pub(crate) fn bytes_beside_the_decoder(&self) -> u64 {
        match &self.indices {
            Indices::OfOneRowAtATime => 0,
            Indices::OfTheWholeFrame(indices) => {
                u64::try_from(indices.pixels_decoded_at_once()).unwrap_or(u64::MAX)
            }
        }
    }

    pub(crate) fn next_row(&mut self, row: &mut [u8]) -> Result<(), UnreadableGif> {
        if row.is_empty() {
            return Err(REFUSED_BEFORE_ANY_PIXEL);
        }
        match &mut self.indices {
            Indices::OfOneRowAtATime => fill_one_row(&mut self.encoded, row)?,
            Indices::OfTheWholeFrame(indices) => indices.fill(&mut self.encoded, row)?,
        }
        for pixel in row {
            if let Some(grey) = self.grey_of_index.get(usize::from(*pixel)) {
                *pixel = *grey;
            }
        }
        Ok(())
    }
}

fn fill_one_row<R: Read>(
    encoded: &mut EncodedGif<R>,
    mut row: &mut [u8],
) -> Result<(), UnreadableGif> {
    while !row.is_empty() {
        let given = encoded.next_indices(row)?;
        row = row.get_mut(given..).ok_or(REFUSED_BEFORE_ANY_PIXEL)?;
    }
    Ok(())
}

struct FrameIndices {
    decoded: Vec<u8>,
    taken: usize,
    given: usize,
    left_in_the_frame: u64,
}

impl FrameIndices {
    const fn over(pixels: u64) -> Self {
        Self {
            decoded: Vec::new(),
            taken: 0,
            given: 0,
            left_in_the_frame: pixels,
        }
    }

    fn pixels_decoded_at_once(&self) -> usize {
        usize::try_from(self.left_in_the_frame)
            .unwrap_or(usize::MAX)
            .min(PIXELS_ONE_SUB_BLOCK_GIVES)
    }

    fn fill<R: Read>(
        &mut self,
        encoded: &mut EncodedGif<R>,
        mut row: &mut [u8],
    ) -> Result<(), UnreadableGif> {
        while !row.is_empty() {
            if self.taken == self.given {
                self.decode_more(encoded)?;
            }
            let ready = self
                .decoded
                .get(self.taken..self.given)
                .ok_or(REFUSED_BEFORE_ANY_PIXEL)?;
            let count = ready.len().min(row.len());
            let (filled, rest) = row.split_at_mut(count);
            for (slot, index) in filled.iter_mut().zip(ready) {
                *slot = *index;
            }
            self.taken = self.taken.saturating_add(count);
            row = rest;
        }
        Ok(())
    }

    fn decode_more<R: Read>(&mut self, encoded: &mut EncodedGif<R>) -> Result<(), UnreadableGif> {
        let wanted = self.pixels_decoded_at_once();
        if self.decoded.is_empty() {
            self.decoded = vec![0; wanted];
        }
        let room = self
            .decoded
            .get_mut(..wanted)
            .ok_or(REFUSED_BEFORE_ANY_PIXEL)?;
        self.given = encoded.next_indices(room)?;
        self.taken = 0;
        self.left_in_the_frame = self
            .left_in_the_frame
            .saturating_sub(u64::try_from(self.given).unwrap_or(u64::MAX));
        Ok(())
    }
}

struct EncodedGif<R> {
    held: HeldBytes<R>,
    decoder: StreamingDecoder,
}

impl<R: Read> EncodedGif<R> {
    fn new(reader: R) -> Self {
        Self {
            held: HeldBytes::of(reader),
            decoder: StreamingDecoder::new(),
        }
    }

    fn next_indices(&mut self, room: &mut [u8]) -> Result<usize, UnreadableGif> {
        match self.next_event(&mut OutputBuffer::Slice(room))? {
            Decoded::BytesDecoded(count) => Ok(count.get()),
            _ => Err(UnreadableGif::Ended),
        }
    }

    fn next_event(&mut self, room: &mut OutputBuffer<'_>) -> Result<Decoded, UnreadableGif> {
        loop {
            let held = self.held.next().map_err(|_| UnreadableGif::Ended)?;
            if held.is_empty() {
                return Err(UnreadableGif::Ended);
            }
            let (consumed, event) =
                self.decoder
                    .update(held, room)
                    .map_err(|_| UnreadableGif::Refused {
                        pixels_perhaps_decoded: pixels_in(room),
                    })?;
            self.held.consume(consumed);
            if !matches!(event, Decoded::Nothing) {
                return Ok(event);
            }
        }
    }
}

fn pixels_in(room: &OutputBuffer<'_>) -> u64 {
    match room {
        OutputBuffer::Slice(slice) => u64::try_from(slice.len()).unwrap_or(u64::MAX),
        OutputBuffer::Vec(_) | OutputBuffer::None => 0,
    }
}

struct HeldBytes<R> {
    reader: R,
    bytes: Vec<u8>,
    start: usize,
    end: usize,
}

impl<R: Read> HeldBytes<R> {
    fn of(reader: R) -> Self {
        Self {
            reader,
            bytes: vec![0; HELD_AT_ONCE],
            start: 0,
            end: 0,
        }
    }

    fn next(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            while let Some(room) = self
                .bytes
                .get_mut(self.end..)
                .filter(|room| !room.is_empty())
            {
                match self.reader.read(room) {
                    Ok(0) => break,
                    Ok(count) => self.end = self.end.saturating_add(count),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(self.bytes.get(self.start..self.end).unwrap_or_default())
    }

    fn consume(&mut self, count: usize) {
        self.start = self.start.saturating_add(count).min(self.end);
    }
}
