use debar_image::{BuildError, EngineAlert, ImageBuilder, Indicator};

const ENGINE_ALERT_NAMES: [(EngineAlert, &str); 22] = [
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
    (EngineAlert::InfectedByParite, "Heuristics.W32.Parite.B"),
    (EngineAlert::InfectedByKriz, "Heuristics.W32.Kriz"),
    (EngineAlert::InfectedByMagistrA, "Heuristics.W32.Magistr.A"),
    (
        EngineAlert::InfectedByMagistrADamaged,
        "Heuristics.W32.Magistr.A.dam",
    ),
    (EngineAlert::InfectedByMagistrB, "Heuristics.W32.Magistr.B"),
    (
        EngineAlert::InfectedByMagistrBDamaged,
        "Heuristics.W32.Magistr.B.dam",
    ),
    (EngineAlert::InfectedByPolipos, "Heuristics.W32.Polipos.A"),
    (
        EngineAlert::CursorHeaderOfAnotherSize,
        "Heuristics.Exploit.W32.MS05-002",
    ),
    (
        EngineAlert::UnpackingReadsPastTheFile,
        "Heuristics.BoundsCheck",
    ),
];

pub fn name_engine_alerts(image: &mut ImageBuilder) -> Result<(), BuildError> {
    for (alert, name) in ENGINE_ALERT_NAMES {
        image.name_engine_alert(alert, name, Indicator::PotentiallyUnwanted)?;
    }
    Ok(())
}
