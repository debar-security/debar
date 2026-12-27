use std::cmp::Ordering;

use debar_image::RequiredText;

use crate::expression_search::ExpressionSearchFailure;
use crate::searched_work::SearchedWork;
use crate::text_finder::TextFinder;

const PLACES_COUNTED_AT_FIRST: usize = 16;
const BYTES_FOR_A_PLACE_COUNTED: usize = 16;

struct TextAhead<'a> {
    required: &'a RequiredText,
    text: TextFinder<'a>,
    at: Option<usize>,
}

pub(crate) struct TextsAhead<'a> {
    object: &'a [u8],
    in_order: Vec<TextAhead<'a>>,
    one_is_lacking: bool,
}

pub(crate) struct RarestText<'a> {
    pub(crate) required: &'a RequiredText,
    pub(crate) text: TextFinder<'a>,
}

#[derive(Clone, Copy)]
struct Counted {
    met: usize,
    from: usize,
    is_counted_to_the_end: bool,
}

impl Counted {
    fn compared_by_how_often_met(self, other: Self, counted_from: usize) -> Ordering {
        let (met, bytes) = self.met_in_bytes(counted_from);
        let (other_met, other_bytes) = other.met_in_bytes(counted_from);
        met.saturating_mul(other_bytes)
            .cmp(&other_met.saturating_mul(bytes))
    }

    fn met_in_bytes(self, counted_from: usize) -> (u64, u64) {
        let widened = |count| u64::try_from(count).unwrap_or(u64::MAX);
        match self.from.saturating_sub(counted_from) {
            0 => (1, 1),
            bytes => (widened(self.met), widened(bytes)),
        }
    }
}

impl<'a> TextsAhead<'a> {
    pub(crate) fn of(in_order: &'a [RequiredText], object: &'a [u8]) -> Self {
        Self {
            object,
            in_order: in_order
                .iter()
                .filter_map(|required| {
                    Some(TextAhead {
                        required,
                        text: TextFinder::of(&required.one_of)?,
                        at: None,
                    })
                })
                .collect(),
            one_is_lacking: false,
        }
    }

    pub(crate) async fn are_met_from(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<bool, ExpressionSearchFailure> {
        if self.one_is_lacking {
            return Ok(false);
        }
        let mut from = from;
        for ahead in &mut self.in_order {
            if ahead.at.is_some_and(|at| at >= from) {
                return Ok(true);
            }
            ahead.at = ahead.text.next(self.object, from, searched).await?;
            let Some(at) = ahead.at else {
                self.one_is_lacking = true;
                return Ok(false);
            };
            from = at.saturating_add(1);
        }
        Ok(true)
    }

    pub(crate) async fn rarest_inside(
        &self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<RarestText<'a>>, ExpressionSearchFailure> {
        let inside: Vec<&TextAhead<'a>> = self
            .in_order
            .iter()
            .filter(|ahead| !ahead.required.starts_a_match)
            .collect();
        let counted = self.counted_from(&inside, from, searched).await?;
        let rarest = inside
            .into_iter()
            .zip(counted)
            .min_by(|(_, one), (_, other)| one.compared_by_how_often_met(*other, from));
        Ok(rarest.map(|(ahead, _)| RarestText {
            required: ahead.required,
            text: ahead.text.clone(),
        }))
    }

    async fn counted_from(
        &self,
        texts: &[&TextAhead<'a>],
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Vec<Counted>, ExpressionSearchFailure> {
        let started = Counted {
            met: 0,
            from,
            is_counted_to_the_end: false,
        };
        let mut counted = vec![started; texts.len()];
        let mut places_left = self.object.len().saturating_sub(from) / BYTES_FOR_A_PLACE_COUNTED;
        let mut places = PLACES_COUNTED_AT_FIRST;
        if counted.is_empty() {
            return Ok(counted);
        }
        'counting: while !counted.iter().any(|counted| counted.is_counted_to_the_end) {
            for (ahead, counted) in texts.iter().zip(&mut counted) {
                while counted.met < places && !counted.is_counted_to_the_end {
                    let Some(left) = places_left.checked_sub(1) else {
                        break 'counting;
                    };
                    places_left = left;
                    let met = ahead.text.next(self.object, counted.from, searched).await?;
                    counted.is_counted_to_the_end = met.is_none();
                    counted.met = counted.met.saturating_add(usize::from(met.is_some()));
                    counted.from = met.map_or(self.object.len(), |at| at.saturating_add(1));
                }
            }
            places = places.saturating_mul(2);
        }
        Ok(counted)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use debar_image::texts_of;

    use super::TextsAhead;
    use crate::expression_search::without_turns;
    use crate::searched_work::SearchedWork;
    use crate::work_meter::WorkMeter;

    #[test]
    fn texts_are_met_only_where_each_follows_the_one_before_it() {
        let texts = texts_of("ab.*cd.*ab").unwrap().in_order;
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
                    without_turns(ahead.are_met_from(from, &SearchedWork::charging(&work)))
                        .unwrap(),
                    met_up_to.is_some_and(|last| from <= last),
                    "{object:?} from {from}"
                );
            }
        }
    }

    #[test]
    fn looking_from_every_place_costs_little_more_than_looking_once() {
        let texts = texts_of("a.*b.*c.*zz").unwrap().in_order;
        let object = [b"abc ".repeat(20_000), b"zz".to_vec()].concat();
        let charged = |places: usize| {
            let work = WorkMeter::unlimited();
            let mut ahead = TextsAhead::of(&texts, &object);
            for from in 0..places {
                assert!(
                    without_turns(ahead.are_met_from(from, &SearchedWork::charging(&work)))
                        .unwrap()
                );
            }
            work.spent()
        };
        assert!(charged(20_000) < 200_000, "{}", charged(20_000));
        assert!(charged(1) < 2_000, "{}", charged(1));
    }

    fn rarest(expression: &str, object: &[u8], from: usize) -> (Option<Vec<Vec<u8>>>, u64) {
        let texts = texts_of(expression).unwrap().in_order;
        let work = WorkMeter::unlimited();
        let ahead = TextsAhead::of(&texts, object);
        let rarest =
            without_turns(ahead.rarest_inside(from, &SearchedWork::charging(&work))).unwrap();
        (
            rarest.map(|rarest| rarest.required.one_of.clone()),
            work.spent(),
        )
    }

    #[test]
    fn the_text_met_least_often_ahead_is_the_rarest_wherever_it_stands() {
        let object = [b"object ab ".repeat(2_000), b"# ab".to_vec()].concat();
        for expression in ["a.*object.*#", "ab.*#.*object", "[a-z].*#.*object.*ab"] {
            let (text, _) = rarest(expression, &object, 0);
            assert_eq!(text, Some(vec![b"#".to_vec()]), "{expression}");
        }
        let (text, _) = rarest("#.*object", &object, 0);
        assert_eq!(text, Some(vec![b"object".to_vec()]));
        let (text, _) = rarest("a.*object.*#.*ab", &object, object.len() - 3);
        assert_eq!(text, Some(vec![b"object".to_vec()]));
        assert_eq!(rarest("ab[0-9]*", &object, 0).0, None);
        assert_eq!(rarest("[a-z]*", &object, 0).0, None);
    }

    #[test]
    fn the_rarest_text_is_told_before_common_ones_are_counted_to_the_end() {
        let common = b"abcdefgh".repeat(100_000);
        let units = |object: &[u8]| rarest("[a-z].*a.*b.*c.*d.*e.*f.*g.*#", object, 0).1;
        let with_a_rare_one = [common.as_slice(), b"#"].concat();
        assert!(units(&with_a_rare_one) < 20_000);
        let as_common = b"abcdefg#".repeat(100_000);
        assert!(units(&as_common) < 400_000, "{}", units(&as_common));
    }
}
