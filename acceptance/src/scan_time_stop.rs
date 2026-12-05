#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    Weak,
    Strong,
    PotentiallyUnwanted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Noted {
    Alert {
        name: String,
        kind: AlertKind,
        trusted: Option<bool>,
    },
    Limit {
        limit: String,
        object: u64,
    },
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoppedVerdict {
    StrongIndicator,
    PotentiallyUnwanted,
    NotWhollyScanned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppedReport {
    pub verdict: StoppedVerdict,
    pub reported: Vec<String>,
    pub limits: Vec<String>,
}

impl StoppedReport {
    #[must_use]
    pub fn of(verdict: StoppedVerdict, mut reported: Vec<String>, mut limits: Vec<String>) -> Self {
        reported.sort();
        limits.sort();
        Self {
            verdict,
            reported,
            limits,
        }
    }
}

#[must_use]
pub fn the_report_a_scan_time_stop_leaves(
    before_the_stop: &[Noted],
    scan_time: &str,
    stopped_in: u64,
) -> StoppedReport {
    let mut reported = Vec::new();
    let mut a_strong_alert = false;
    let mut a_potentially_unwanted_alert = false;
    let mut limits_reached: Vec<(&str, u64)> = Vec::new();
    for noted in before_the_stop {
        match noted {
            Noted::Alert {
                name,
                kind,
                trusted: Some(false),
            } => match kind {
                AlertKind::Strong => {
                    a_strong_alert = true;
                    reported.push(name.clone());
                }
                AlertKind::PotentiallyUnwanted => {
                    a_potentially_unwanted_alert = true;
                    reported.push(name.clone());
                }
                AlertKind::Weak => {}
            },
            Noted::Limit { limit, object } => {
                if !limits_reached.contains(&(limit.as_str(), *object)) {
                    limits_reached.push((limit.as_str(), *object));
                }
            }
            Noted::Alert { .. } | Noted::Other => {}
        }
    }
    if !limits_reached.contains(&(scan_time, stopped_in)) {
        limits_reached.push((scan_time, stopped_in));
    }
    let verdict = if a_strong_alert {
        StoppedVerdict::StrongIndicator
    } else if a_potentially_unwanted_alert {
        StoppedVerdict::PotentiallyUnwanted
    } else {
        StoppedVerdict::NotWhollyScanned
    };
    StoppedReport::of(
        verdict,
        reported,
        limits_reached
            .into_iter()
            .map(|(limit, _)| limit.to_owned())
            .collect(),
    )
}

#[must_use]
pub fn reads_cut_short_by_the_stop<Read: PartialEq>(
    whole: &[Read],
    cut_short: &[Read],
    offset_and_length: impl Fn(&Read) -> Option<(u64, u64)>,
) -> bool {
    let Some((last, before)) = cut_short.split_last() else {
        return true;
    };
    whole.starts_with(before)
        && whole.get(before.len()).is_some_and(|whole_read| {
            whole_read == last
                || matches!(
                    (offset_and_length(whole_read), offset_and_length(last)),
                    (Some((whole_offset, whole_length)), Some((cut_offset, cut_length)))
                        if whole_offset == cut_offset && cut_length < whole_length
                )
        })
}

#[cfg(test)]
mod tests {
    use super::{
        AlertKind, Noted, StoppedReport, StoppedVerdict, reads_cut_short_by_the_stop,
        the_report_a_scan_time_stop_leaves,
    };

    const SCAN_TIME: &str = "ScanTime";

    fn alert(name: &str, kind: AlertKind, trusted: Option<bool>) -> Noted {
        Noted::Alert {
            name: name.to_owned(),
            kind,
            trusted,
        }
    }

    fn limit(limit: &str, object: u64) -> Noted {
        Noted::Limit {
            limit: limit.to_owned(),
            object,
        }
    }

    #[test]
    fn a_stop_before_any_alert_leaves_not_wholly_scanned_naming_the_scan_time() {
        assert_eq!(
            the_report_a_scan_time_stop_leaves(&[Noted::Other], SCAN_TIME, 0),
            StoppedReport::of(
                StoppedVerdict::NotWhollyScanned,
                Vec::new(),
                vec![SCAN_TIME.to_owned()]
            )
        );
    }

    #[test]
    fn only_untrusted_strong_and_potentially_unwanted_alerts_are_reported() {
        let before_the_stop = [
            alert("Test.Trusted", AlertKind::Strong, Some(true)),
            alert("Test.Weak", AlertKind::Weak, None),
            alert("Test.Unwanted", AlertKind::PotentiallyUnwanted, Some(false)),
        ];

        assert_eq!(
            the_report_a_scan_time_stop_leaves(&before_the_stop, SCAN_TIME, 0),
            StoppedReport::of(
                StoppedVerdict::PotentiallyUnwanted,
                vec!["Test.Unwanted".to_owned()],
                vec![SCAN_TIME.to_owned()]
            )
        );
    }

    #[test]
    fn a_strong_alert_before_the_stop_keeps_a_strong_verdict_and_every_repeat_of_its_name() {
        let before_the_stop = [
            alert("Test.Body", AlertKind::Strong, Some(false)),
            alert("Test.Body", AlertKind::Strong, Some(false)),
            alert("Test.Unwanted", AlertKind::PotentiallyUnwanted, Some(false)),
        ];

        assert_eq!(
            the_report_a_scan_time_stop_leaves(&before_the_stop, SCAN_TIME, 0),
            StoppedReport::of(
                StoppedVerdict::StrongIndicator,
                vec![
                    "Test.Body".to_owned(),
                    "Test.Body".to_owned(),
                    "Test.Unwanted".to_owned()
                ],
                vec![SCAN_TIME.to_owned()]
            )
        );
    }

    #[test]
    fn a_limit_is_named_once_for_each_object_that_reaches_it() {
        let before_the_stop = [
            limit("MostProducedBytesHeld", 1),
            limit("MostProducedBytesHeld", 1),
            limit("MostProducedBytesHeld", 2),
            limit(SCAN_TIME, 0),
        ];

        assert_eq!(
            the_report_a_scan_time_stop_leaves(&before_the_stop, SCAN_TIME, 0),
            StoppedReport::of(
                StoppedVerdict::NotWhollyScanned,
                Vec::new(),
                vec![
                    "MostProducedBytesHeld".to_owned(),
                    "MostProducedBytesHeld".to_owned(),
                    SCAN_TIME.to_owned()
                ]
            )
        );
    }

    fn cut_short(whole: &[(u64, u64, u8)], cut: &[(u64, u64, u8)]) -> bool {
        reads_cut_short_by_the_stop(whole, cut, |(offset, length, _)| Some((*offset, *length)))
    }

    #[test]
    fn reads_cut_short_by_the_stop_are_the_whole_pass_s_reads_up_to_a_last_one_cut_shorter() {
        let whole = [(0, 4, 1), (4, 4, 2), (8, 4, 3)];

        assert!(cut_short(&whole, &[(0, 4, 1), (4, 4, 2)]));
        assert!(cut_short(&whole, &[]));
        assert!(cut_short(&whole, &[(0, 4, 1), (4, 3, 9)]));
        assert!(!cut_short(&whole, &[(0, 4, 1), (4, 4, 9)]));
        assert!(!cut_short(&whole, &[(0, 4, 1), (5, 3, 9)]));
        assert!(!cut_short(&whole, &[(0, 3, 9), (4, 4, 2)]));
        assert!(!cut_short(&whole[..2], &whole));
    }
}
