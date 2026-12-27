use debar_image::{BuildError, EngineAlert, ImageBuilder, Indicator};

const ENGINE_ALERT_NAMES: [(EngineAlert, &str); 13] = [
    (
        EngineAlert::ScanSizeLimitExceeded,
        "Heuristics.Limits.Exceeded.MaxScanSize",
    ),
    (
        EngineAlert::FileSizeLimitExceeded,
        "Heuristics.Limits.Exceeded.MaxFileSize",
    ),
    (
        EngineAlert::FileCountLimitExceeded,
        "Heuristics.Limits.Exceeded.MaxFiles",
    ),
    (
        EngineAlert::RecursionLimitExceeded,
        "Heuristics.Limits.Exceeded.MaxRecursion",
    ),
    (
        EngineAlert::ScanTimeLimitExceeded,
        "Heuristics.Limits.Exceeded.MaxScanTime",
    ),
    (
        EngineAlert::OverlappingParts,
        "Heuristics.Zip.OverlappingFiles",
    ),
    (
        EngineAlert::ObfuscatedNames,
        "Heuristics.PDF.ObfuscatedNameObject",
    ),
    (
        EngineAlert::BlockedAddress,
        "Heuristics.Phishing.URL.Blocked",
    ),
    (
        EngineAlert::SuspectedPhishingAddress,
        "Heuristics.Safebrowsing.Suspected-phishing_safebrowsing.clamav.net",
    ),
    (
        EngineAlert::SuspectedMalwareAddress,
        "Heuristics.Safebrowsing.Suspected-malware_safebrowsing.clamav.net",
    ),
    (
        EngineAlert::LinkShownAsAMonitoredDomain,
        "Heuristics.Phishing.Email.SpoofedDomain",
    ),
    (
        EngineAlert::LinkShownAsSecure,
        "Heuristics.Phishing.Email.SSL-Spoof",
    ),
    (
        EngineAlert::LinkHoldingANullByte,
        "Heuristics.Phishing.Email.Cloaked.Null",
    ),
];

pub fn name_engine_alerts(image: &mut ImageBuilder) -> Result<(), BuildError> {
    for (alert, name) in ENGINE_ALERT_NAMES {
        image.name_engine_alert(alert, name, Indicator::PotentiallyUnwanted)?;
    }
    Ok(())
}
