use regex_syntax::hir::{Class, Hir, HirKind};
use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const SET_BYTES: usize = 32;
const SHORTEST_RUN_WORTH_REQUIRING: u32 = 32;

#[derive(
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
)]
#[repr(C)]
pub struct RequiredRun {
    length: U32,
    set: [u8; SET_BYTES],
}

impl RequiredRun {
    #[must_use]
    pub fn of(expression: &Hir) -> Self {
        longest_run(expression).unwrap_or_default()
    }

    fn over(class: &Class, length: u32) -> Option<Self> {
        let Class::Bytes(bytes) = class else {
            return None;
        };
        let mut set = [0u8; SET_BYTES];
        for byte in bytes.iter().flat_map(|range| range.start()..=range.end()) {
            if let Some(held) = set.get_mut(usize::from(byte >> 3)) {
                *held |= 1 << (byte & 7);
            }
        }
        Some(Self {
            length: U32::new(length),
            set,
        })
    }

    fn holds(&self, byte: u8) -> bool {
        self.set
            .get(usize::from(byte >> 3))
            .is_some_and(|held| held >> (byte & 7) & 1 == 1)
    }

    #[must_use]
    pub fn is_required(&self) -> bool {
        self.length.get() > 0
    }

    #[must_use]
    pub fn looked_for_in(&self, bytes: &[u8]) -> RunLookedFor {
        let length = usize::try_from(self.length.get()).unwrap_or(usize::MAX);
        let mut run_start = 0usize;
        let mut examined = 0usize;
        let mut places_tried = 0usize;
        while let Some(run) = bytes.get(run_start..).and_then(|from| from.get(..length)) {
            places_tried = places_tried.saturating_add(1);
            let Some(outside) = run.iter().rposition(|byte| !self.holds(*byte)) else {
                return RunLookedFor {
                    first_ends_at: Some(run_start.saturating_add(length)),
                    examined: examined.saturating_add(length),
                    places_tried,
                };
            };
            examined = examined.saturating_add(length.saturating_sub(outside));
            run_start = run_start.saturating_add(outside).saturating_add(1);
        }
        RunLookedFor {
            first_ends_at: None,
            examined,
            places_tried,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLookedFor {
    pub first_ends_at: Option<usize>,
    pub examined: usize,
    pub places_tried: usize,
}

fn longest_run(expression: &Hir) -> Option<RequiredRun> {
    match expression.kind() {
        HirKind::Empty
        | HirKind::Look(_)
        | HirKind::Literal(_)
        | HirKind::Class(_)
        | HirKind::Alternation(_) => None,
        HirKind::Capture(capture) => longest_run(&capture.sub),
        HirKind::Concat(parts) => parts
            .iter()
            .filter_map(longest_run)
            .max_by_key(|run| run.length.get()),
        HirKind::Repetition(repetition) => {
            if repetition.min == 0 {
                return None;
            }
            match repetition.sub.kind() {
                HirKind::Class(class) if repetition.min >= SHORTEST_RUN_WORTH_REQUIRING => {
                    RequiredRun::over(class, repetition.min)
                }
                _ => longest_run(&repetition.sub),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::{RequiredRun, RunLookedFor};

    fn required(expression: &str) -> RequiredRun {
        RequiredRun::of(
            &regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(expression)
                .unwrap(),
        )
    }

    #[test]
    fn a_run_every_match_holds_is_looked_for_and_found_wherever_it_lies() {
        let run = required("x[a-z]{40}[0-9]*");
        let letters = "k".repeat(40);

        assert!(run.is_required());
        for held in [
            letters.clone(),
            format!("..{letters}"),
            format!("{}.{letters}.", "k".repeat(39)),
        ] {
            assert_eq!(
                run.looked_for_in(held.as_bytes()).first_ends_at,
                held.rfind('k').map(|last| last + 1),
                "{held}"
            );
        }
        for lacking in [
            String::new(),
            "k".repeat(39),
            format!("{}.kk", "k".repeat(39)),
        ] {
            assert_eq!(
                run.looked_for_in(lacking.as_bytes()).first_ends_at,
                None,
                "{lacking}"
            );
        }
    }

    #[test]
    fn bytes_a_run_cannot_cross_are_passed_over_together() {
        let run = required("[a-z]{100}");

        assert_eq!(
            run.looked_for_in(&vec![b'.'; 1000]),
            RunLookedFor {
                first_ends_at: None,
                examined: 10,
                places_tried: 10
            }
        );
    }

    #[test]
    fn a_run_a_match_may_lack_is_not_required() {
        assert!(!required("([a-z]{40})?x").is_required());
        assert!(!required("[a-z]{40}|x").is_required());
        assert!(!required("[a-z]{3}").is_required());
    }
}
