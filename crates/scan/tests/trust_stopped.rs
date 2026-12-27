#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::cell::RefCell;

use debar_formats::{
    AccountsForItself, FeatureSwitch, FormatModule, ModuleContext, ModuleError, ModuleOutput,
    Object, PartSource, Stage, nothing_left_unopened,
};
use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust as RuleTrust,
    EngineFeature, Image, Indicator, ObjectKind,
};
use debar_scan::{
    CertificateTrust, Completion, FormatModules, ScanFailure, ScanSettings, ScanStop, StopReason,
    Unobserved, scan_with_modules_unless_stopped,
};
use test_container::signed_test_container_image_builder;

thread_local! {
    static STOP_FOR_THIS_SCAN: RefCell<Option<ScanStop>> = const { RefCell::new(None) };
}

const BLOCKED_KEY: [u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH] = [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH];

#[derive(Debug, Clone, Copy)]
enum Rules {
    TrustingOnly,
    WithABlockingRule,
}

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

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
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
            STOP_FOR_THIS_SCAN.with(|stop| {
                if let Some(stop) = stop.borrow().as_ref() {
                    stop.request(StopReason::ShuttingDown);
                }
            });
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

fn stopped_while_trust_is_judged(rules: Rules) -> Completion {
    let mut builder = signed_test_container_image_builder().unwrap();
    match rules {
        Rules::TrustingOnly => {}
        Rules::WithABlockingRule => builder.add_certificate_rule(CertificateRule {
            reported_name: "Test.Block".to_owned(),
            indicator: Indicator::Strong,
            trust: RuleTrust::Blocked,
            subject: BLOCKED_KEY,
            serial: BLOCKED_KEY,
            compares_serial: false,
            modulus: vec![0xc7; 128],
            exponent: 65537,
            code_signing: true,
            time_stamping: true,
            certificate_signing: true,
            not_before: 0,
        }),
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let settings = ScanSettings {
        certificate_trust: CertificateTrust::ByTrustingRules,
        ..ScanSettings::default()
    };
    let stop = ScanStop::new();
    STOP_FOR_THIS_SCAN.with(|current| *current.borrow_mut() = Some(stop.clone()));
    scan_with_modules_unless_stopped(
        &image,
        &b"a short text file judged for trust".as_slice(),
        &settings,
        FormatModules::new(ONLY_STOPPED_WHILE_TRUST_IS_JUDGED),
        &stop,
        &mut Unobserved,
    )
    .completion
}

#[test]
fn a_stop_seen_while_trust_is_judged_leaves_the_scan_stopped() {
    for rules in [Rules::TrustingOnly, Rules::WithABlockingRule] {
        let completion = stopped_while_trust_is_judged(rules);

        assert!(
            matches!(
                completion,
                Completion::Incomplete(ScanFailure::Stopped(StopReason::ShuttingDown))
            ),
            "{rules:?}: a stop the trust meter saw stops the scan even when the work left never reaches another check: {completion:?}"
        );
    }
}
