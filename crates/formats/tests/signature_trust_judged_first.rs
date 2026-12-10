#![forbid(unsafe_code)]

use debar_formats::{BUILT_IN_MODULES, FormatModule, Stage};
use debar_image::EngineFeature;

fn judges_signature_trust(module: &dyn FormatModule) -> bool {
    module
        .feature_switch()
        .is_some_and(|switch| switch.feature == EngineFeature::ExecutableCertificates)
}

#[test]
fn a_signature_is_judged_before_any_other_module_opens_the_executable_it_trusts() {
    let judging: Vec<(usize, &dyn FormatModule)> = BUILT_IN_MODULES
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, module)| judges_signature_trust(*module))
        .collect();
    assert!(!judging.is_empty());
    for (position, judge) in judging {
        assert_eq!(judge.stage(), Stage::BeforeOwnBytes);
        for earlier in BUILT_IN_MODULES.iter().take(position) {
            let opens_a_kind_it_judges = earlier
                .kinds()
                .iter()
                .any(|kind| judge.kinds().contains(kind));
            assert!(
                !(opens_a_kind_it_judges && earlier.stage() == Stage::BeforeOwnBytes),
                "a module before the signature's judgement opens a kind it judges, so a detection there would refuse the signature's trust"
            );
        }
    }
}
