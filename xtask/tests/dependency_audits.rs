#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use xtask::dependency_audits::{AuditFinding, audit_findings};

const COVERED: &str = r#"
[[audits.weezl]]
criteria = "safe-to-deploy"
version = "0.1.10"
notes = "Read every line built for Linux; there is no unsafe code."
"#;
const EXEMPTED: &str = r#"
[cargo-vet]
version = "0.10"

[imports.mozilla]
url = "https://raw.githubusercontent.com/mozilla/supply-chain/main/audits.toml"

[[exemptions.ring]]
version = "0.17.14"
criteria = "safe-to-deploy"
notes = "Its C and assembly wait for a review of their own."
"#;
const IMPORTED: &str = r#"
[[audits.mozilla.audits.half]]
who = "A Person <person@example.org>"
criteria = "safe-to-deploy"
version = "2.5.0"
"#;
const LOCKED: &str = r#"
[[package]]
name = "ring"
version = "0.17.14"

[[package]]
name = "weezl"
version = "0.1.10"
"#;

#[test]
fn an_audit_and_an_exemption_that_say_why_pass() {
    assert_eq!(findings(COVERED, EXEMPTED), []);
}

#[test]
fn every_audit_and_every_exemption_is_looked_at() {
    let silent = "[[audits.weezl]]\ncriteria = \"safe-to-deploy\"\ndelta = \"0.1.10 -> 0.1.11\"\n[[audits.zmij]]\ncriteria = \"safe-to-deploy\"\nversion = \"1.0.21\"\nnotes = \"Read.\"\n[[audits.zmij]]\ncriteria = \"safe-to-deploy\"\ndelta = \"1.0.21 -> 1.0.22\"\n";
    assert_eq!(
        findings(&format!("{COVERED}{silent}"), EXEMPTED),
        [("weezl", "0.1.10 -> 0.1.11"), ("zmij", "1.0.21 -> 1.0.22")].map(|(name, audited)| {
            AuditFinding::AuditSaysNothing {
                name: name.to_owned(),
                audited: audited.to_owned(),
            }
        })
    );
    let silent =
        "[[exemptions.ring]]\nversion = \"0.17.15\"\n[[exemptions.wasi]]\nversion = \"0.11.1\"\n";
    assert_eq!(
        findings(COVERED, &format!("{EXEMPTED}{silent}")),
        [("ring", "0.17.15"), ("wasi", "0.11.1")].map(|(name, version)| {
            AuditFinding::ExemptionWithoutReason {
                name: name.to_owned(),
                version: version.to_owned(),
            }
        })
    );
}

#[test]
fn an_audit_that_does_not_say_what_was_read_is_refused() {
    let silent = COVERED.replace(
        "Read every line built for Linux; there is no unsafe code.",
        " ",
    );
    let expected = [AuditFinding::AuditSaysNothing {
        name: "weezl".to_owned(),
        audited: "0.1.10".to_owned(),
    }];
    assert_eq!(findings(&silent, EXEMPTED), expected);
    let missing = COVERED.replace(
        "notes = \"Read every line built for Linux; there is no unsafe code.\"",
        "",
    );
    assert_eq!(findings(&missing, EXEMPTED), expected);
}

#[test]
fn an_audit_of_a_change_is_named_by_the_change() {
    let audits = "[[audits.half]]\ncriteria = \"safe-to-deploy\"\ndelta = \"2.5.0 -> 2.7.1\"\n";
    assert_eq!(
        findings(audits, EXEMPTED),
        [AuditFinding::AuditSaysNothing {
            name: "half".to_owned(),
            audited: "2.5.0 -> 2.7.1".to_owned(),
        }]
    );
}

#[test]
fn an_exemption_without_a_reason_is_refused() {
    let silent = EXEMPTED.replace(
        "notes = \"Its C and assembly wait for a review of their own.\"",
        "",
    );
    assert_eq!(
        findings(COVERED, &silent),
        [AuditFinding::ExemptionWithoutReason {
            name: "ring".to_owned(),
            version: "0.17.14".to_owned(),
        }]
    );
}

#[test]
fn an_exemption_covers_no_version_but_its_own_even_where_the_change_is_audited() {
    let audited_change = "[[audits.mozilla.audits.ring]]\ncriteria = \"safe-to-deploy\"\ndelta = \"0.17.14 -> 0.17.15\"\n";
    let raised = LOCKED.replace("0.17.14", "0.17.15");
    let both = format!("{LOCKED}\n[[package]]\nname = \"ring\"\nversion = \"0.17.15\"\n");
    let refused = [AuditFinding::ExemptedAtAnotherVersion {
        name: "ring".to_owned(),
        locked: "0.17.15".to_owned(),
    }];
    let exempted_too =
        format!("{EXEMPTED}[[exemptions.ring]]\nversion = \"0.17.15\"\nnotes = \"Decided.\"\n");
    for (configuration, lock_file, expected) in [
        (EXEMPTED, raised.as_str(), refused.as_slice()),
        (EXEMPTED, both.as_str(), refused.as_slice()),
        (exempted_too.as_str(), both.as_str(), &[]),
    ] {
        assert_eq!(
            audit_findings(COVERED, configuration, audited_change, lock_file)
                .unwrap_or_else(|error| panic!("{error}")),
            expected
        );
    }
}

#[test]
fn nothing_but_audits_and_exemptions_lets_a_crate_in() {
    for table in ["trusted", "wildcard-audits", "criteria"] {
        let audits = format!("{COVERED}\n[[{table}.syn]]\ncriteria = \"safe-to-deploy\"\n");
        assert_eq!(
            findings(&audits, EXEMPTED),
            [not_allowed("supply-chain/audits.toml", table)]
        );
    }
    let configuration = format!("{EXEMPTED}\n[policy.debar]\ncriteria = []\ndev-criteria = []\n");
    assert_eq!(
        findings(COVERED, &configuration),
        [not_allowed("supply-chain/config.toml", "policy")]
    );
    for (table, named) in [
        ("[[publisher.syn]]", "publisher"),
        (
            "[[audits.mozilla.wildcard-audits.syn]]",
            "audits.mozilla.wildcard-audits",
        ),
        ("[[audits.mozilla.trusted.syn]]", "audits.mozilla.trusted"),
        (
            "[audits.mozilla.criteria.ub-risk]",
            "audits.mozilla.criteria",
        ),
    ] {
        let imported = format!("{IMPORTED}\n{table}\n");
        assert_eq!(
            audit_findings(COVERED, EXEMPTED, &imported, LOCKED)
                .unwrap_or_else(|error| panic!("{error}")),
            [not_allowed("supply-chain/imports.lock", named)]
        );
    }
}

#[test]
fn an_organisation_nobody_agreed_on_is_refused() {
    let another = "\n[imports.example]\nurl = \"https://raw.githubusercontent.com/example/audits/main/audits.toml\"\n";
    assert_eq!(
        findings(COVERED, &format!("{EXEMPTED}{another}")),
        [AuditFinding::OrganisationNotTrusted {
            name: "example".to_owned()
        }]
    );
    let refused = [AuditFinding::OrganisationNotTrusted {
        name: "mozilla".to_owned(),
    }];
    let moved = EXEMPTED.replace("com/mozilla/", "com/somebody/");
    assert_eq!(findings(COVERED, &moved), refused);
    let translated = EXEMPTED.replace(
        "main/audits.toml\"\n",
        "main/audits.toml\"\n[imports.mozilla.criteria-map]\nread-once = \"safe-to-deploy\"\n",
    );
    assert_eq!(findings(COVERED, &translated), refused);
    let imported = IMPORTED.replace("mozilla", "example");
    assert_eq!(
        audit_findings(COVERED, EXEMPTED, &imported, LOCKED)
            .unwrap_or_else(|error| panic!("{error}")),
        [AuditFinding::OrganisationNotTrusted {
            name: "example".to_owned()
        }]
    );
}

#[test]
fn a_file_that_is_not_toml_is_an_error() {
    assert!(audit_findings("[", EXEMPTED, IMPORTED, LOCKED).is_err());
    assert!(audit_findings(COVERED, "[", IMPORTED, LOCKED).is_err());
    assert!(audit_findings(COVERED, EXEMPTED, "[", LOCKED).is_err());
    assert!(audit_findings(COVERED, EXEMPTED, IMPORTED, "[").is_err());
}

fn findings(audits: &str, configuration: &str) -> Vec<AuditFinding> {
    audit_findings(audits, configuration, IMPORTED, LOCKED)
        .unwrap_or_else(|error| panic!("{error}"))
}

fn not_allowed(file: &'static str, table: &str) -> AuditFinding {
    AuditFinding::NotAllowed {
        file,
        table: table.to_owned(),
    }
}
