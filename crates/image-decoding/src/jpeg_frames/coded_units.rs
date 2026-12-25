use crate::jpeg_entropy::BitReader;
use crate::jpeg_segments::{ByteCursor, Corrupt, DecoderState, MOST_COMPONENTS, Marker};

pub(super) struct CodedUnits<'object> {
    pub(super) state: DecoderState,
    pub(super) cursor: ByteCursor<'object>,
    pub(super) reader: BitReader,
    pub(super) dc_predictions: [i32; MOST_COMPONENTS],
}

impl<'object> CodedUnits<'object> {
    pub(super) fn at(state: DecoderState, object: &'object [u8], entropy_start: usize) -> Self {
        Self {
            state,
            cursor: ByteCursor::at(object, entropy_start),
            reader: BitReader::new(),
            dc_predictions: [0; MOST_COMPONENTS],
        }
    }

    pub(super) fn restart_where_due(&mut self) -> Result<(), Corrupt> {
        self.reader.refill_at_a_restart(&mut self.cursor)?;
        if self.state.restart_interval != 0
            && self.reader.marker.is_none()
            && !self.reader.seen_the_end_of_image
            && let Some(marker) = self.cursor.next_marker()
        {
            self.reader.marker = Some(marker);
        }
        self.restart()
    }

    pub(super) fn restart(&mut self) -> Result<(), Corrupt> {
        self.state.units_left = self.state.restart_interval;
        match self.reader.marker {
            Some(Marker::Restart) => {
                self.reader.restart();
                self.dc_predictions = [0; MOST_COMPONENTS];
                Ok(())
            }
            Some(Marker::EndOfImage) | None => Ok(()),
            Some(_) => Err(Corrupt),
        }
    }
}
