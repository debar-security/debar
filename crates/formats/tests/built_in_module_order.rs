#![forbid(unsafe_code)]

use debar_formats::{BUILT_IN_MODULES, Stage};
use debar_image::{EngineFeature, ObjectKind};

#[test]
fn a_windows_executable_meets_its_signature_judgement_before_any_other_module() {
    let first_before_its_own_bytes = BUILT_IN_MODULES.iter().find(|module| {
        module.kinds().contains(&ObjectKind::WindowsExecutable)
            && module.stage() == Stage::BeforeOwnBytes
    });
    assert!(
        first_before_its_own_bytes.is_some_and(|module| {
            module
                .feature_switch()
                .is_some_and(|switch| switch.feature == EngineFeature::ExecutableCertificates)
        }),
        "the signature module is the first to run on a Windows executable, before its own bytes are matched, so no detection can come before trust is judged"
    );
}
