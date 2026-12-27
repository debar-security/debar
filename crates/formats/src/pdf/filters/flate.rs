use std::cell::RefCell;
use std::rc::Rc;

use debar_matching::WorkMeter;

use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::inflater::{self, DataWhenItRanOut, Inflated, InflatedFormat};

use crate::pdf::filters::INFLATER_HELD_BYTES;
use crate::pdf::filters::first_attempt::{FirstAttempt, Inflater, Inflation, LoneReturn, RanOut};

const OUTPUT_STEP_BYTES: usize = 4 * 1024;

pub type Flate = FirstAttempt<ZlibInflater>;

pub fn flate(limit: Option<u64>, work: &WorkMeter, kept: &KeptInflater) -> Flate {
    FirstAttempt::new(
        ZlibInflater::new(work, kept),
        LoneReturn::KeptAsDecoded,
        limit,
    )
}

struct InflaterInSteps {
    inflater: inflater::Inflater,
    step: Vec<u8>,
}

impl InflaterInSteps {
    fn new(work: &WorkMeter) -> Self {
        Self {
            inflater: inflater::Inflater::new(InflatedFormat::Zlib, work.clone()),
            step: vec![0; OUTPUT_STEP_BYTES],
        }
    }
}

type SharedInflater = Rc<RefCell<InflaterInSteps>>;

struct PlaceForOne {
    kept: RefCell<Option<SharedInflater>>,
    _held: ChargedRoom,
}

#[derive(Clone, Default)]
pub struct KeptInflater(Option<Rc<PlaceForOne>>);

impl KeptInflater {
    pub fn bytes_held() -> u64 {
        u64::try_from(INFLATER_HELD_BYTES).unwrap_or(u64::MAX)
    }

    pub fn where_there_is_room(memory: &BoundedMemory) -> Self {
        Self(memory.room_for(Self::bytes_held()).map(|held| {
            Rc::new(PlaceForOne {
                kept: RefCell::default(),
                _held: held,
            })
        }))
    }

    fn one_for_another_stream(&self, work: &WorkMeter) -> SharedInflater {
        let Some(place) = &self.0 else {
            return Rc::new(RefCell::new(InflaterInSteps::new(work)));
        };
        let mut kept = place.kept.borrow_mut();
        if let Some(inflater) = kept.as_ref()
            && Rc::strong_count(inflater) == 1
        {
            inflater
                .borrow_mut()
                .inflater
                .begin_another(InflatedFormat::Zlib, work.clone());
            return Rc::clone(inflater);
        }
        let inflater = Rc::new(RefCell::new(InflaterInSteps::new(work)));
        *kept = Some(Rc::clone(&inflater));
        inflater
    }
}

pub struct ZlibInflater(SharedInflater);

impl ZlibInflater {
    fn new(work: &WorkMeter, kept: &KeptInflater) -> Self {
        Self(kept.one_for_another_stream(work))
    }
}

impl Inflater for ZlibInflater {
    fn restart(&mut self) {
        self.0.borrow_mut().inflater.reset(InflatedFormat::Zlib);
    }

    fn inflate(&mut self, input: &[u8], output: &mut Vec<u8>) -> (usize, Inflation) {
        let mut in_steps = self.0.borrow_mut();
        let InflaterInSteps {
            inflater: decompress,
            step,
        } = &mut *in_steps;
        let read_before = decompress.total_in();
        let written_before = decompress.total_out();
        let result = decompress.inflate(input, step);
        let consumed = usize::try_from(decompress.total_in().saturating_sub(read_before))
            .unwrap_or(usize::MAX)
            .min(input.len());
        let produced = usize::try_from(decompress.total_out().saturating_sub(written_before))
            .unwrap_or(usize::MAX);
        output.extend_from_slice(step.get(..produced).unwrap_or_default());
        let inflation = match result {
            Inflated::Ended => Inflation::Ended,
            Inflated::Corrupt if decompress.made_everything_before_failing() => Inflation::Broken,
            Inflated::Corrupt => Inflation::Damaged,
            Inflated::Stalled => Inflation::WantsInput,
            Inflated::WorkSpent => Inflation::WorkSpent,
            Inflated::Progressed => Inflation::Producing,
        };
        (consumed, inflation)
    }

    fn ran_out(&mut self) -> RanOut {
        match self.0.borrow_mut().inflater.data_when_it_ran_out() {
            DataWhenItRanOut::Cut => RanOut::InsideItsData,
            DataWhenItRanOut::WholeAfterABlock => RanOut::WhereMoreDataMayFollow,
            DataWhenItRanOut::WholeButForItsChecksum => RanOut::AfterItsLastData,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write as _;
    use std::rc::Rc;

    use debar_matching::WorkMeter;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use super::{Flate, KeptInflater, flate};
    use crate::held_bytes::BoundedMemory;
    use crate::pdf::filters::{Decoder as _, StageOutcome};

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn decoded(decoder: &mut Flate, stream: &[u8]) -> (Vec<u8>, Option<StageOutcome>) {
        let mut output = Vec::new();
        let mut all = Vec::new();
        let mut at = 0;
        while decoder.finished().is_none() {
            let consumed = decoder.decode(&stream[at..], true, &mut output).unwrap();
            at = at.saturating_add(consumed);
            all.append(&mut output);
        }
        (all, decoder.finished())
    }

    #[test]
    fn an_inflater_kept_from_one_stream_decodes_the_next_as_a_new_one_does() {
        let work = WorkMeter::unlimited();
        let kept = KeptInflater::where_there_is_room(&BoundedMemory::default());
        let long = b"a line of a page, ".repeat(9_000);
        let mut damaged = zlib(&long);
        let middle = damaged.len() / 2;
        damaged.truncate(middle);
        let mut reaches_too_far_back = vec![0x78, 0x9c];
        reaches_too_far_back.extend_from_slice(&[0x4b, 0x04, 0x22, 0x00, 0x11]);
        let streams = [
            zlib(&long),
            zlib(b"short"),
            damaged,
            b"no zlib data\nat all\n".to_vec(),
            reaches_too_far_back,
            zlib(&long[..100]),
        ];
        for before in &streams {
            for stream in &streams {
                decoded(&mut flate(None, &work, &kept), before);
                let by_the_kept_one = decoded(&mut flate(None, &work, &kept), stream);
                let by_a_new_one =
                    decoded(&mut flate(None, &work, &KeptInflater::default()), stream);
                assert_eq!(by_the_kept_one, by_a_new_one);
            }
        }
        let inflater = kept.one_for_another_stream(&work);
        assert_eq!(Rc::strong_count(&inflater), 2, "the document holds one");
    }

    #[test]
    fn an_inflater_in_use_is_not_given_to_another_stream() {
        let work = WorkMeter::unlimited();
        let kept = KeptInflater::where_there_is_room(&BoundedMemory::default());
        let first = kept.one_for_another_stream(&work);
        let second = kept.one_for_another_stream(&work);
        assert!(!Rc::ptr_eq(&first, &second));
        drop(second);
        assert!(!Rc::ptr_eq(&first, &kept.one_for_another_stream(&work)));
    }
}
