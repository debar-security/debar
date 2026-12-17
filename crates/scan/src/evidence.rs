use std::collections::BTreeMap;

use crate::report::{LayerId, MadeOrder, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alerting {
    Strong,
    PotentiallyUnwanted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Repeats {
    EachTime,
    OnceUntilTheNextPass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Alert {
    pub(crate) name: String,
    pub(crate) alerting: Alerting,
    pub(crate) layer: LayerId,
    pub(crate) object: LayerId,
    pub(crate) made: MadeOrder,
    pub(crate) last_made: MadeOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WhereMade {
    layer: LayerId,
    object: LayerId,
    made: MadeOrder,
    last_made: MadeOrder,
}

#[derive(Debug, Default)]
struct HeldOnceByName {
    strong: BTreeMap<String, WhereMade>,
    potentially_unwanted: BTreeMap<String, WhereMade>,
}

impl HeldOnceByName {
    fn of(&mut self, alerting: Alerting) -> &mut BTreeMap<String, WhereMade> {
        match alerting {
            Alerting::Strong => &mut self.strong,
            Alerting::PotentiallyUnwanted => &mut self.potentially_unwanted,
        }
    }

    fn len(&self) -> usize {
        self.strong
            .len()
            .saturating_add(self.potentially_unwanted.len())
    }

    fn holds(&self, alerting: Alerting) -> bool {
        match alerting {
            Alerting::Strong => !self.strong.is_empty(),
            Alerting::PotentiallyUnwanted => !self.potentially_unwanted.is_empty(),
        }
    }

    fn into_alerts(self) -> impl Iterator<Item = Alert> {
        let strong = self
            .strong
            .into_iter()
            .map(|(name, made)| alert_of(name, Alerting::Strong, made));
        let unwanted = self
            .potentially_unwanted
            .into_iter()
            .map(|(name, made)| alert_of(name, Alerting::PotentiallyUnwanted, made));
        strong.chain(unwanted)
    }

    fn potentially_unwanted(&self) -> impl Iterator<Item = Alert> + '_ {
        self.potentially_unwanted
            .iter()
            .map(|(name, made)| alert_of(name.clone(), Alerting::PotentiallyUnwanted, *made))
    }
}

fn alert_of(name: String, alerting: Alerting, made: WhereMade) -> Alert {
    Alert {
        name,
        alerting,
        layer: made.layer,
        object: made.object,
        made: made.made,
        last_made: made.last_made,
    }
}

#[derive(Debug, Default)]
pub(crate) struct Evidence {
    held_until_the_next_pass: HeldOnceByName,
    recorded: Vec<Alert>,
}

impl Evidence {
    pub(crate) fn begin_a_pass(&mut self) {
        let held = std::mem::take(&mut self.held_until_the_next_pass);
        self.recorded.extend(held.into_alerts());
    }

    pub(crate) fn made_again_before_the_next_pass(
        &mut self,
        name: &str,
        alerting: Alerting,
        made: MadeOrder,
    ) -> bool {
        let Some(held) = self.held_until_the_next_pass.of(alerting).get_mut(name) else {
            return false;
        };
        held.last_made = made;
        true
    }

    pub(crate) fn record(&mut self, alert: Alert, repeats: Repeats) {
        match repeats {
            Repeats::EachTime => self.recorded.push(alert),
            Repeats::OnceUntilTheNextPass => {
                let made = WhereMade {
                    layer: alert.layer,
                    object: alert.object,
                    made: alert.made,
                    last_made: alert.last_made,
                };
                self.held_until_the_next_pass
                    .of(alert.alerting)
                    .insert(alert.name, made);
            }
        }
    }

    pub(crate) fn merge(&mut self, nested: Self) {
        self.recorded
            .extend(nested.held_until_the_next_pass.into_alerts());
        self.recorded.extend(nested.recorded);
    }

    pub(crate) fn alerts_recorded(&self) -> usize {
        self.held_until_the_next_pass
            .len()
            .saturating_add(self.recorded.len())
    }

    pub(crate) fn clear(&mut self) {
        self.held_until_the_next_pass = HeldOnceByName::default();
        self.recorded.clear();
    }

    pub(crate) fn verdict(&self) -> Verdict {
        if self.holds(Alerting::Strong) {
            Verdict::StrongIndicator
        } else if self.holds(Alerting::PotentiallyUnwanted) {
            Verdict::PotentiallyUnwanted
        } else {
            Verdict::NothingFound
        }
    }

    pub(crate) fn potentially_unwanted_as_made(&self) -> Vec<Alert> {
        let mut unwanted: Vec<Alert> = self
            .recorded
            .iter()
            .filter(|alert| alert.alerting == Alerting::PotentiallyUnwanted)
            .cloned()
            .chain(self.held_until_the_next_pass.potentially_unwanted())
            .collect();
        unwanted.sort_by_key(|alert| alert.made);
        unwanted
    }

    fn holds(&self, alerting: Alerting) -> bool {
        self.held_until_the_next_pass.holds(alerting)
            || self.recorded.iter().any(|alert| alert.alerting == alerting)
    }
}
