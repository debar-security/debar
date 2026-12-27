use std::fmt;

use toml::{Table, Value};

pub const AUDIT_FOLDER: &str = "supply-chain";
pub const AUDITS: &str = "supply-chain/audits.toml";
pub const AUDIT_CONFIGURATION: &str = "supply-chain/config.toml";
pub const LOCK_FILE: &str = "Cargo.lock";
pub const IMPORTED_AUDITS: &str = "supply-chain/imports.lock";
const TABLE_OF_AUDITS: [&str; 1] = ["audits"];
const TABLES_OF_THE_CONFIGURATION: [&str; 3] = ["cargo-vet", "exemptions", "imports"];
const TRUSTED_ORGANISATIONS: [(&str, &str); 4] = [
    (
        "bytecode-alliance",
        "https://raw.githubusercontent.com/bytecodealliance/wasmtime/main/supply-chain/audits.toml",
    ),
    (
        "google",
        "https://raw.githubusercontent.com/google/supply-chain/main/audits.toml",
    ),
    (
        "isrg",
        "https://raw.githubusercontent.com/divviup/libprio-rs/main/supply-chain/audits.toml",
    ),
    (
        "mozilla",
        "https://raw.githubusercontent.com/mozilla/supply-chain/main/audits.toml",
    ),
];

#[derive(Debug, PartialEq, Eq)]
pub enum AuditFinding {
    AuditSaysNothing { name: String, audited: String },
    ExemptionWithoutReason { name: String, version: String },
    ExemptedAtAnotherVersion { name: String, locked: String },
    NotAllowed { file: &'static str, table: String },
    OrganisationNotTrusted { name: String },
}

impl fmt::Display for AuditFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuditSaysNothing { name, audited } => write!(
                formatter,
                "the audit of {name} {audited} in {AUDITS} must say in `notes` what was read and why its unsafe code holds (Constitution §18)"
            ),
            Self::ExemptionWithoutReason { name, version } => write!(
                formatter,
                "the exemption of {name} {version} in {AUDIT_CONFIGURATION} must say in `notes` why nobody has audited it yet"
            ),
            Self::ExemptedAtAnotherVersion { name, locked } => write!(
                formatter,
                "{LOCK_FILE} has {name} {locked}, and {AUDIT_CONFIGURATION} exempts another version of it; an exemption is for the version it names, whatever audits of the changes since then say, so decide on {locked} anew or audit it whole and remove the exemption"
            ),
            Self::NotAllowed { file, table } => write!(
                formatter,
                "`{table}` in {file} can let a crate in that nobody audited; audit the version Debar uses, or exempt it with the reason"
            ),
            Self::OrganisationNotTrusted { name } => write!(
                formatter,
                "the audits of {name} are not from an organisation and an address that architecture-overview/dependency-audits.md names; only the owner adds one"
            ),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuditFileNotToml {
    pub file: &'static str,
    pub reason: String,
}

impl fmt::Display for AuditFileNotToml {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} is not TOML: {}", self.file, self.reason)
    }
}

pub fn audit_findings(
    audits: &str,
    configuration: &str,
    imported: &str,
    lock_file: &str,
) -> Result<Vec<AuditFinding>, AuditFileNotToml> {
    let audits = parsed(AUDITS, audits)?;
    let configuration = parsed(AUDIT_CONFIGURATION, configuration)?;
    let imported = parsed(IMPORTED_AUDITS, imported)?;
    let lock_file = parsed(LOCK_FILE, lock_file)?;
    let silent_audits = entries(&audits, "audits")
        .filter(|(_, audit)| !says_something(audit))
        .map(|(name, audit)| AuditFinding::AuditSaysNothing {
            name: name.to_owned(),
            audited: text(audit, "version")
                .or_else(|| text(audit, "delta"))
                .unwrap_or_default()
                .to_owned(),
        });
    let silent_exemptions = entries(&configuration, "exemptions")
        .filter(|(_, exemption)| !says_something(exemption))
        .map(|(name, exemption)| AuditFinding::ExemptionWithoutReason {
            name: name.to_owned(),
            version: text(exemption, "version").unwrap_or_default().to_owned(),
        });
    let not_allowed = beyond(AUDITS, &audits, &TABLE_OF_AUDITS)
        .chain(beyond(
            AUDIT_CONFIGURATION,
            &configuration,
            &TABLES_OF_THE_CONFIGURATION,
        ))
        .chain(beyond(IMPORTED_AUDITS, &imported, &TABLE_OF_AUDITS));
    Ok(silent_audits
        .chain(silent_exemptions)
        .chain(exempted_at_another_version(&configuration, &lock_file))
        .chain(not_allowed)
        .chain(organisations_not_trusted(&configuration))
        .chain(imported_beyond_the_trusted_audits(&imported))
        .collect())
}

fn exempted_at_another_version(
    configuration: &Table,
    lock_file: &Table,
) -> impl Iterator<Item = AuditFinding> {
    lock_file
        .get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|package| Some((text(package, "name")?, text(package, "version")?)))
        .filter(|(name, locked)| {
            let mut exempted = entries(configuration, "exemptions")
                .filter(|(exempted, _)| exempted == name)
                .map(|(_, exemption)| text(exemption, "version"))
                .peekable();
            exempted.peek().is_some() && !exempted.any(|version| version == Some(*locked))
        })
        .map(|(name, locked)| AuditFinding::ExemptedAtAnotherVersion {
            name: name.to_owned(),
            locked: locked.to_owned(),
        })
}

fn beyond(
    file: &'static str,
    table: &Table,
    allowed: &[&str],
) -> impl Iterator<Item = AuditFinding> {
    table
        .keys()
        .filter(|name| !allowed.contains(&name.as_str()))
        .map(move |name| AuditFinding::NotAllowed {
            file,
            table: name.clone(),
        })
}

fn organisations_not_trusted(configuration: &Table) -> impl Iterator<Item = AuditFinding> {
    let trusted = Table::from_iter(TRUSTED_ORGANISATIONS.map(|(name, address)| {
        let import = Table::from_iter([("url".to_owned(), Value::from(address))]);
        (name.to_owned(), Value::from(import))
    }));
    table_in(configuration, "imports")
        .filter(move |(name, import)| trusted.get(*name) != Some(*import))
        .map(|(name, _)| AuditFinding::OrganisationNotTrusted {
            name: name.to_owned(),
        })
}

fn imported_beyond_the_trusted_audits(imported: &Table) -> impl Iterator<Item = AuditFinding> {
    table_in(imported, "audits").flat_map(|(organisation, imported)| {
        let known = TRUSTED_ORGANISATIONS
            .iter()
            .any(|(name, _)| *name == organisation);
        let unknown = (!known).then(|| AuditFinding::OrganisationNotTrusted {
            name: organisation.to_owned(),
        });
        let more = imported
            .as_table()
            .into_iter()
            .flat_map(Table::keys)
            .filter(|kind| *kind != "audits")
            .map(move |kind| AuditFinding::NotAllowed {
                file: IMPORTED_AUDITS,
                table: format!("audits.{organisation}.{kind}"),
            });
        unknown.into_iter().chain(more)
    })
}

fn parsed(file: &'static str, contents: &str) -> Result<Table, AuditFileNotToml> {
    contents.parse().map_err(|error| AuditFileNotToml {
        file,
        reason: format!("{error}"),
    })
}

fn table_in<'table>(
    table: &'table Table,
    name: &str,
) -> impl Iterator<Item = (&'table str, &'table Value)> + use<'table> {
    table
        .get(name)
        .and_then(Value::as_table)
        .into_iter()
        .flatten()
        .map(|(name, value)| (name.as_str(), value))
}

fn entries<'table>(
    table: &'table Table,
    kind: &str,
) -> impl Iterator<Item = (&'table str, &'table Value)> + use<'table> {
    table_in(table, kind).flat_map(|(name, entries)| {
        entries
            .as_array()
            .into_iter()
            .flatten()
            .map(move |entry| (name, entry))
    })
}

fn says_something(entry: &Value) -> bool {
    text(entry, "notes").is_some_and(|notes| !notes.trim().is_empty())
}

fn text<'entry>(entry: &'entry Value, field: &str) -> Option<&'entry str> {
    entry.get(field).and_then(Value::as_str)
}
