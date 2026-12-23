use debar_platform::input::InputError;

use crate::searched_work::SearchedWork;
use crate::text_finder::TextFinder;

struct TextAhead<'a> {
    text: TextFinder<'a>,
    at: Option<usize>,
}

pub(crate) struct TextsAhead<'a> {
    object: &'a [u8],
    in_order: Vec<TextAhead<'a>>,
    one_is_lacking: bool,
}

impl<'a> TextsAhead<'a> {
    pub(crate) fn of(in_order: &'a [Vec<Vec<u8>>], object: &'a [u8]) -> Self {
        Self {
            object,
            in_order: in_order
                .iter()
                .filter_map(|one_of| TextFinder::of(one_of))
                .map(|text| TextAhead { text, at: None })
                .collect(),
            one_is_lacking: false,
        }
    }

    pub(crate) fn are_met_from(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<bool, InputError> {
        if self.one_is_lacking {
            return Ok(false);
        }
        let mut from = from;
        for ahead in &mut self.in_order {
            if ahead.at.is_some_and(|at| at >= from) {
                return Ok(true);
            }
            ahead.at = ahead.text.next(self.object, from, searched)?;
            let Some(at) = ahead.at else {
                self.one_is_lacking = true;
                return Ok(false);
            };
            from = at.saturating_add(1);
        }
        Ok(true)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::TextsAhead;
    use crate::searched_work::SearchedWork;
    use crate::work_meter::WorkMeter;

    #[test]
    fn texts_are_met_only_where_each_follows_the_one_before_it() {
        let texts = ["ab", "cd", "ab"].map(|text| vec![text.as_bytes().to_vec()]);
        let work = WorkMeter::unlimited();
        for (object, met_up_to) in [
            (b"ab.cd.ab.cd.ab.".as_slice(), Some(6)),
            (b"cd.ab.ab.cd.ab.", Some(6)),
            (b"ab.cd.", None),
            (b"cd.ab.ab.", None),
            (b"AB.Cd.aB", Some(0)),
        ] {
            let mut ahead = TextsAhead::of(&texts, object);
            for from in 0..=object.len() {
                assert_eq!(
                    ahead
                        .are_met_from(from, &SearchedWork::charging(&work))
                        .unwrap(),
                    met_up_to.is_some_and(|last| from <= last),
                    "{object:?} from {from}"
                );
            }
        }
    }

    #[test]
    fn looking_from_every_place_costs_little_more_than_looking_once() {
        let texts = ["a", "b", "c", "zz"].map(|text| vec![text.as_bytes().to_vec()]);
        let object = [b"abc ".repeat(20_000), b"zz".to_vec()].concat();
        let charged = |places: usize| {
            let work = WorkMeter::unlimited();
            let mut ahead = TextsAhead::of(&texts, &object);
            for from in 0..places {
                assert!(
                    ahead
                        .are_met_from(from, &SearchedWork::charging(&work))
                        .unwrap()
                );
            }
            work.spent()
        };
        assert!(charged(20_000) < 200_000, "{}", charged(20_000));
        assert!(charged(1) < 2_000, "{}", charged(1));
    }
}
