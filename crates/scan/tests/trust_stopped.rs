#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::sync::LazyLock;

use debar_formats::{
    FeatureSwitch, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object, PartSource,
    Stage, nothing_left_unopened,
};
use debar_image::{EngineFeature, Image, ObjectKind};
use debar_scan::{
    CertificateTrust, Completion, FormatModules, ScanFailure, ScanSettings, ScanStop, StopReason,
    Unobserved, scan_with_modules_unless_stopped,
};
use test_container::signed_test_container_image_builder;

static STOP: LazyLock<ScanStop> = LazyLock::new(ScanStop::new);

struct StoppedWhileTrustIsJudged;

static STOPPED_WHILE_TRUST_IS_JUDGED: StoppedWhileTrustIsJudged = StoppedWhileTrustIsJudged;

const ONLY_STOPPED_WHILE_TRUST_IS_JUDGED: &[&dyn FormatModule] = &[&STOPPED_WHILE_TRUST_IS_JUDGED];

struct AskedToStopOnce {
    asked: bool,
}

impl FormatModule for StoppedWhileTrustIsJudged {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Text]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ExecutableCertificates,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(AskedToStopOnce { asked: false }))
    }
}

impl<'o> PartSource<'o> for AskedToStopOnce {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if !self.asked {
            self.asked = true;
            STOP.request(StopReason::ShuttingDown);
            if let Some(trust) = context.signature_trust() {
                assert_eq!(
                    trust.work.reserve(1),
                    0,
                    "the trust meter sees the stop as soon as it is asked"
                );
            }
        }
        Ok(None)
    }
}

#[test]
fn a_stop_seen_while_trust_is_judged_leaves_the_scan_stopped() {
    let image = signed_test_container_image_builder()
        .unwrap()
        .finish()
        .unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        certificate_trust: CertificateTrust::ByTrustingRules,
        ..ScanSettings::default()
    };

    let report = scan_with_modules_unless_stopped(
        &image,
        &b"a short text file judged for trust".as_slice(),
        &settings,
        FormatModules::new(ONLY_STOPPED_WHILE_TRUST_IS_JUDGED),
        &STOP,
        &mut Unobserved,
    );

    assert!(
        matches!(
            report.completion,
            Completion::Incomplete(ScanFailure::Stopped(StopReason::ShuttingDown))
        ),
        "a stop the trust meter saw stops the scan even when the work left never reaches another check: {:?}",
        report.completion
    );
}
