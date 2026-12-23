use debar_image::{ByteSet, rarity_of_any_byte};
use debar_platform::input::InputError;

use crate::searched_work::SearchedWork;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::ExpressionWork;

const HOW_OFTEN_THE_COMMONEST_BYTE_IS_MET: u32 = 1 << 16;
const RARITY_OF_A_BIT: u8 = 16;
const VALUES_LOOKED_FOR_AT_ONCE: u32 = 3;
const BYTES_BETWEEN_CHARGES: usize = 64 * 1024;

pub(crate) struct TextFinder<'a> {
    one_of: &'a [Vec<u8>],
    looked_for_at: usize,
    looked_for: WantedBytes,
}

impl<'a> TextFinder<'a> {
    pub(crate) fn of(one_of: &'a [Vec<u8>]) -> Option<Self> {
        let shortest = one_of.iter().map(Vec::len).min()?;
        let looked_for_at = (0..shortest).min_by_key(|place| commonness_at(one_of, *place))?;
        let looked_for = WantedBytes::in_the_set(&ByteSet::of(bytes_at(one_of, looked_for_at)));
        Some(Self {
            one_of,
            looked_for_at,
            looked_for,
        })
    }

    pub(crate) fn next(
        &self,
        object: &[u8],
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, InputError> {
        let mut from = from;
        loop {
            let Some(ahead) = object
                .get(from.saturating_add(self.looked_for_at)..)
                .filter(|ahead| !ahead.is_empty())
            else {
                return Ok(None);
            };
            let step = ahead.get(..BYTES_BETWEEN_CHARGES).unwrap_or(ahead);
            let met = self.looked_for.first_in(step);
            let passed = met.unwrap_or(step.len());
            searched.expression_worked(ExpressionWork::TextLookedFor {
                units_passing_over: passed.div_ceil(self.looked_for.bytes_passed_over_for_a_unit()),
                places_tried: usize::from(met.is_some()),
            })?;
            from = from.saturating_add(passed);
            if met.is_none() {
                continue;
            }
            if self.is_at(object.get(from..).unwrap_or_default()) {
                return Ok(Some(from));
            }
            from = from.saturating_add(1);
        }
    }

    fn is_at(&self, here: &[u8]) -> bool {
        self.one_of.iter().any(|text| {
            here.get(..text.len())
                .is_some_and(|held| held.eq_ignore_ascii_case(text))
        })
    }
}

fn bytes_at(one_of: &[Vec<u8>], place: usize) -> impl Iterator<Item = u8> {
    one_of
        .iter()
        .filter_map(move |text| text.get(place))
        .flat_map(|byte| [byte.to_ascii_lowercase(), byte.to_ascii_uppercase()])
}

fn commonness_at(one_of: &[Vec<u8>], place: usize) -> (bool, u32) {
    let bytes = ByteSet::of(bytes_at(one_of, place));
    let (values, commonness) = (0..=u8::MAX)
        .filter(|byte| bytes.contains(*byte))
        .map(|byte| {
            HOW_OFTEN_THE_COMMONEST_BYTE_IS_MET >> (rarity_of_any_byte(byte) / RARITY_OF_A_BIT)
        })
        .fold((0u32, 0u32), |(values, all), one| {
            (values.saturating_add(1), all.saturating_add(one))
        });
    (values > VALUES_LOOKED_FOR_AT_ONCE, commonness)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::TextFinder;
    use crate::searched_work::SearchedWork;
    use crate::wanted_bytes::WantedBytes;
    use crate::work_meter::WorkMeter;

    fn places(one_of: &[&str], object: &[u8]) -> Vec<usize> {
        let one_of: Vec<Vec<u8>> = one_of.iter().map(|text| text.as_bytes().to_vec()).collect();
        let finder = TextFinder::of(&one_of).unwrap();
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        std::iter::successors(finder.next(object, 0, &searched).unwrap(), |at| {
            finder
                .next(object, at.saturating_add(1), &searched)
                .unwrap()
        })
        .collect()
    }

    #[test]
    fn each_place_of_one_of_the_texts_is_found_in_order_whatever_their_case() {
        assert_eq!(places(&["eval(", "ex"], b"eEVAL( exeval(x eva"), [1, 7, 9]);
        assert_eq!(places(&["aa"], b"aAaa"), [0, 1, 2]);
        let mut far = vec![b'v'; 200_000];
        far.extend_from_slice(b"eval(");
        assert_eq!(places(&["eval("], &far), [200_000]);
        assert_eq!(places(&["eval("], b"val("), Vec::<usize>::new());
    }

    #[test]
    fn the_rarest_byte_the_texts_hold_is_looked_for() {
        let one_of = [b"eval(".to_vec()];
        let finder = TextFinder::of(&one_of).unwrap();
        assert!(finder.looked_for_at > 0);
        assert_ne!(finder.looked_for, WantedBytes::Two(b'E', b'e'));
        assert!(TextFinder::of(&[]).is_none());
        assert!(TextFinder::of(&[Vec::new()]).is_none());
    }
}
