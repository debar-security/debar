use std::collections::BTreeMap;

use crate::report::{LayerId, MadeOrder, Reported, Verdict};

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

#[derive(Debug, Default)]
pub(crate) struct Evidence {
    alerts: Vec<Alert>,
}

impl Evidence {
    pub(crate) fn record(&mut self, alert: Alert) -> AlertPosition {
        let position = AlertPosition(self.alerts.len());
        self.alerts.push(alert);
        position
    }

    pub(crate) fn made_again_at(
        &mut self,
        position: AlertPosition,
        held: &HeldAlert<'_>,
        made: MadeOrder,
    ) -> bool {
        let Some(alert) = self
            .alerts
            .get_mut(position.0)
            .filter(|alert| alert.layer == held.layer && alert.alerting == held.alerting)
            .filter(|alert| alert.name == held.name)
        else {
            return false;
        };
        alert.last_made = made;
        true
    }

    pub(crate) fn merge(&mut self, child: Self) {
        self.alerts.extend(child.alerts);
    }

    pub(crate) fn alerts_recorded(&self) -> usize {
        self.alerts.len()
    }

    pub(crate) fn clear(&mut self) {
        self.alerts.clear();
    }

    pub(crate) fn verdict(&self) -> Verdict {
        if self.alerts.is_empty() {
            Verdict::NothingFound
        } else if self.holds(Alerting::Strong) {
            Verdict::StrongIndicator
        } else if self.holds(Alerting::PotentiallyUnwanted) {
            Verdict::PotentiallyUnwanted
        } else {
            Verdict::NothingFound
        }
    }

    pub(crate) fn potentially_unwanted(&self) -> impl Iterator<Item = &Alert> {
        self.alerts
            .iter()
            .filter(|alert| alert.alerting == Alerting::PotentiallyUnwanted)
    }

    fn holds(&self, alerting: Alerting) -> bool {
        self.alerts.iter().any(|alert| alert.alerting == alerting)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AlertPosition(usize);

pub(crate) struct HeldAlert<'n> {
    pub(crate) layer: LayerId,
    pub(crate) alerting: Alerting,
    pub(crate) name: &'n str,
}

#[derive(Debug, Default)]
struct NamesHeld {
    strong: BTreeMap<String, AlertPosition>,
    potentially_unwanted: BTreeMap<String, AlertPosition>,
}

impl NamesHeld {
    fn of(&self, alerting: Alerting) -> &BTreeMap<String, AlertPosition> {
        match alerting {
            Alerting::Strong => &self.strong,
            Alerting::PotentiallyUnwanted => &self.potentially_unwanted,
        }
    }

    fn of_mut(&mut self, alerting: Alerting) -> &mut BTreeMap<String, AlertPosition> {
        match alerting {
            Alerting::Strong => &mut self.strong,
            Alerting::PotentiallyUnwanted => &mut self.potentially_unwanted,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct AlertsHeldUntilTheNextPass {
    by_layer: Option<Box<HeldByLayer>>,
}

#[derive(Debug, Default)]
struct HeldByLayer {
    names: BTreeMap<LayerId, NamesHeld>,
}

impl AlertsHeldUntilTheNextPass {
    pub(crate) fn position_of(&self, held: &HeldAlert<'_>) -> Option<AlertPosition> {
        self.by_layer
            .as_ref()?
            .names
            .get(&held.layer)?
            .of(held.alerting)
            .get(held.name)
            .copied()
    }

    pub(crate) fn hold(
        &mut self,
        layer: LayerId,
        alerting: Alerting,
        name: String,
        position: AlertPosition,
    ) {
        self.by_layer
            .get_or_insert_with(Box::default)
            .names
            .entry(layer)
            .or_default()
            .of_mut(alerting)
            .insert(name, position);
    }

    #[inline]
    pub(crate) fn end(self) {
        if let Some(by_layer) = self.by_layer {
            drop(by_layer);
        }
    }

    #[inline]
    pub(crate) fn release(&mut self, layer: LayerId) {
        if let Some(by_layer) = &mut self.by_layer {
            by_layer.names.remove(&layer);
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct AlertsWaitingForRequiredContent {
    evidence: Evidence,
    reported: Vec<Reported>,
}

impl AlertsWaitingForRequiredContent {
    pub(crate) fn add(&mut self, evidence: Evidence, reported: Vec<Reported>) {
        self.evidence.merge(evidence);
        self.reported.extend(reported);
    }

    pub(crate) const fn hold_a_detection(&self) -> bool {
        !self.reported.is_empty()
    }

    pub(crate) fn made_known(self) -> (Evidence, Vec<Reported>) {
        (self.evidence, self.reported)
    }
}
