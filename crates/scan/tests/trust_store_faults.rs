#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FeatureSwitch, FormatModule, ModuleContext, ModuleError, ModuleOutput,
    Object, PartSource, Stage, nothing_left_unopened,
};
use debar_image::{EngineFeature, Image, ObjectKind};
use debar_scan::{
    CertificateTrust, Completion, DeepestLevel, FormatModules, ScanFailure, ScanSettings,
    StoreFault, Unobserved, scan_with_modules,
};
use test_container::signed_test_container_image_builder;

const LARGEST: u64 = 1000;
const PRODUCED_IN_PIECES_OF: usize = 64 * 1024;
const PIECES_PAST_THE_KEPT_BOUND: usize = 64;

struct ProducingPastTheKeptBound;

static PRODUCING_PAST_THE_KEPT_BOUND: ProducingPastTheKeptBound = ProducingPastTheKeptBound;

const ONLY_PRODUCING_PAST_THE_KEPT_BOUND: &[&dyn FormatModule] = &[&PRODUCING_PAST_THE_KEPT_BOUND];

struct ProducedOnce {
    produced: bool,
}

impl FormatModule for ProducingPastTheKeptBound {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Text]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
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
        Ok(Box::new(ProducedOnce { produced: false }))
    }
}

impl<'o> PartSource<'o> for ProducedOnce {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if !self.produced {
            self.produced = true;
            assert!(
                context.signature_trust().is_some(),
                "the module runs only to judge trust"
            );
            let mut production = context.produce()?;
            let piece = vec![0u8; PRODUCED_IN_PIECES_OF];
            for _ in 0..PIECES_PAST_THE_KEPT_BOUND {
                production.write(&piece)?;
            }
            drop(production.finished());
        }
        Ok(None)
    }
}

#[test]
fn bytes_produced_past_the_kept_bound_while_trust_is_judged_fail_the_scan() {
    let image = signed_test_container_image_builder()
        .unwrap()
        .finish()
        .unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        certificate_trust: CertificateTrust::ByTrustingRules,
        ..ScanSettings::default()
    };
    settings.limits.largest_file = Some(LARGEST);
    settings.limits.largest_scan = Some(LARGEST);
    settings.limits.largest_solid_blocks = Some(0);
    settings.limits.most_program_buffer_bytes = 0;
    settings.limits.deepest_level = DeepestLevel::new(0).unwrap();

    let report = scan_with_modules(
        &image,
        &b"a short text file judged for trust".as_slice(),
        &settings,
        FormatModules::new(ONLY_PRODUCING_PAST_THE_KEPT_BOUND),
        &mut Unobserved,
    );

    assert!(
        matches!(
            report.completion,
            Completion::Incomplete(ScanFailure::Store(StoreFault::BoundExceeded { .. }))
        ),
        "a fault of the scan's own store reaches the result even while trust is judged: {:?}, {:?}",
        report.completion,
        report.verdict
    );
}
