#![forbid(unsafe_code)]

mod account_report;

use std::fmt;
use std::path::{Path, PathBuf};

use debar_clamav_signatures::{
    Account, DatabaseError, DatabaseFile, LONGEST_DETACHED_SIGNATURE_FILE, NamedAs, compile_within,
    is_a_detached_signature_file, named_as,
};
use debar_image::{
    BuildError, DetectsOnlyWith, Image, ImageBuilder, ImageError, LeftOutBecause,
    SignaturesLeftOut, first_and_how_many_more,
};
use debar_platform::filesystem::{
    BoundedReadError, FilesystemError, FolderOfFilesError, PreparedFile, read_file,
    read_file_of_at_most, regular_files_in,
};

pub use account_report::account_report;
pub use debar_clamav_signatures::{
    CertificateDatesRule, DatabaseValidityMoment, ExpiredCertificates,
};
pub use debar_image::ProgramProofBounds;

pub const CONFINEMENT_LINE_PREFIX: &str = "debar-compiler: confinement: ";
pub const INDICATORS_LINE_PREFIX: &str = "indicators: ";
pub const WARNING_LINE_PREFIX: &str = "warning: ";
pub const NEVER_RUN_LINE_PREFIX: &str = "only programs that never run: ";
pub const OUTPUTS_LEFT: &str = "its unfinished outputs are left for whoever ran it to remove: ";
pub const MOST_FILES_NAMED: usize = 10;

#[derive(Debug)]
pub enum CompileError {
    Filesystem(FilesystemError),
    Databases(FolderOfFilesError),
    DetachedSignature(BoundedReadError),
    FileNameNotText(PathBuf),
    SameNameTwice(String),
    MisnamedDatabases(Vec<String>),
    Database(DatabaseError),
    Build(BuildError),
    BuiltImageUnreadable(ImageError),
    NoSignature {
        folders: Vec<PathBuf>,
        found: Vec<String>,
    },
    UnsupportedSignatures(Vec<SignaturesLeftOut>),
    LargerThanAllowed {
        path: PathBuf,
        bytes: u64,
        most_bytes: u64,
    },
    OutputsNotRemoved {
        error: Box<CompileError>,
        removal: FilesystemError,
    },
    OutputsLeft {
        error: Box<CompileError>,
        left: Vec<PathBuf>,
    },
}

impl fmt::Display for CompileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Filesystem(error) => write!(formatter, "{error}"),
            Self::DetachedSignature(error) => write!(formatter, "{error}"),
            Self::Databases(error) => write!(
                formatter,
                "{error}; give a folder that holds the database files themselves"
            ),
            Self::FileNameNotText(path) => {
                write!(formatter, "{} has a name that is not UTF-8", path.display())
            }
            Self::SameNameTwice(name) => {
                write!(formatter, "two of the folders hold a file named {name}")
            }
            Self::Database(error) => write!(formatter, "cannot compile the databases: {error}"),
            Self::Build(error) => write!(formatter, "cannot build the image: {error}"),
            Self::BuiltImageUnreadable(error) => {
                write!(formatter, "the image just built does not open: {error}")
            }
            Self::MisnamedDatabases(names) => write!(
                formatter,
                "a database is read by the extension its name ends with, so these would be left out of every scan: {}; rename each, or move it out of the folder",
                first_and_how_many_more(names, MOST_FILES_NAMED)
            ),
            Self::NoSignature { folders, found } => {
                let folders: Vec<String> = folders
                    .iter()
                    .map(|folder| folder.display().to_string())
                    .collect();
                write!(
                    formatter,
                    "{} holds no signature, so every file would scan clean: ",
                    folders.join(" and ")
                )?;
                if found.is_empty() {
                    write!(formatter, "it holds no file")
                } else {
                    write!(
                        formatter,
                        "it holds {}",
                        first_and_how_many_more(found, MOST_FILES_NAMED)
                    )
                }
            }
            Self::UnsupportedSignatures(left_out) => {
                write!(
                    formatter,
                    "Debar does not support some of these signatures, and compiling without them would leave them out of every scan: {}; remove them, or accept that they are never matched with --skip-unsupported-signatures (update.skip-unsupported-signatures for debar update)",
                    first_and_how_many_more(left_out, MOST_FILES_NAMED)
                )
            }
            Self::LargerThanAllowed {
                path,
                bytes,
                most_bytes,
            } => write!(
                formatter,
                "{} would take {bytes} bytes, more than the {most_bytes} bytes this compile may write to one file",
                path.display()
            ),
            Self::OutputsNotRemoved { error, removal } => write!(
                formatter,
                "{error}; and its unfinished outputs could not be removed: {removal}"
            ),
            Self::OutputsLeft { error, left } => write!(
                formatter,
                "{error}; {OUTPUTS_LEFT}{}",
                unfinished_list(left)
            ),
        }
    }
}

impl std::error::Error for CompileError {}

impl CompileError {
    #[must_use]
    pub fn is_larger_than_allowed(&self) -> bool {
        match self {
            Self::LargerThanAllowed { .. } => true,
            Self::OutputsNotRemoved { error, .. } | Self::OutputsLeft { error, .. } => {
                error.is_larger_than_allowed()
            }
            Self::Filesystem(_)
            | Self::Databases(_)
            | Self::DetachedSignature(_)
            | Self::FileNameNotText(_)
            | Self::SameNameTwice(_)
            | Self::MisnamedDatabases(_)
            | Self::Database(_)
            | Self::Build(_)
            | Self::BuiltImageUnreadable(_)
            | Self::NoSignature { .. }
            | Self::UnsupportedSignatures(_) => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedSignatures {
    Refuse,
    Skip,
}

#[derive(Debug, Clone, Copy)]
pub struct CompileRules {
    pub proof_bounds: ProgramProofBounds,
    pub unsupported: UnsupportedSignatures,
    pub dates: CertificateDatesRule,
}

pub struct Compilation {
    pub image: Vec<u8>,
    pub account: Account,
    pub settings_every_signature_needs: Vec<&'static str>,
}

pub fn compile_directories(
    directories: &[&Path],
    rules: CompileRules,
) -> Result<Compilation, CompileError> {
    let mut contents: Vec<(String, Vec<u8>)> = Vec::new();
    for directory in directories {
        for path in regular_files_in(directory).map_err(CompileError::Databases)? {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| CompileError::FileNameNotText(path.clone()))?
                .to_owned();
            if contents.iter().any(|(held, _)| *held == name) {
                return Err(CompileError::SameNameTwice(name));
            }
            let read = read_database_or_signature(&name, &path)?;
            contents.push((name, read));
        }
    }
    refuse_misnamed_databases(contents.iter().map(|(name, _)| name.as_str()))?;
    let files: Vec<DatabaseFile<'_>> = contents
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    let account = compile_within(&files, &mut builder, rules.proof_bounds, rules.dates)
        .map_err(CompileError::Database)?;
    if rules.unsupported == UnsupportedSignatures::Refuse {
        refuse_the_operators_unsupported_signatures(&account)?;
    }
    let image = builder.finish().map_err(CompileError::Build)?;
    let (detects, needed) = Image::open(&image)
        .and_then(|image| {
            Ok((
                image.holds_a_signature()?,
                image.needed_by_every_signature()?,
            ))
        })
        .map_err(CompileError::BuiltImageUnreadable)?;
    if !detects {
        return Err(CompileError::NoSignature {
            folders: directories
                .iter()
                .map(|folder| folder.to_path_buf())
                .collect(),
            found: what_was_found(&account),
        });
    }
    Ok(Compilation {
        image,
        account,
        settings_every_signature_needs: needed.into_iter().map(setting_for).collect(),
    })
}

fn read_database_or_signature(name: &str, path: &Path) -> Result<Vec<u8>, CompileError> {
    if is_a_detached_signature_file(name) {
        read_file_of_at_most(path, LONGEST_DETACHED_SIGNATURE_FILE)
            .map_err(CompileError::DetachedSignature)
    } else {
        read_file(path).map_err(CompileError::Filesystem)
    }
}

fn refuse_misnamed_databases<'n>(names: impl Iterator<Item = &'n str>) -> Result<(), CompileError> {
    let misnamed: Vec<String> = names
        .filter(|name| named_as(name) == NamedAs::AMisnamedDatabase)
        .map(|name| format!("{name:?}"))
        .collect();
    if misnamed.is_empty() {
        Ok(())
    } else {
        Err(CompileError::MisnamedDatabases(misnamed))
    }
}

#[must_use]
pub fn files_not_read(account: &Account) -> Vec<&str> {
    account
        .not_databases
        .iter()
        .map(String::as_str)
        .filter(|name| named_as(name) != NamedAs::ADetachedSignature)
        .collect()
}

fn refuse_the_operators_unsupported_signatures(account: &Account) -> Result<(), CompileError> {
    let left_out: Vec<SignaturesLeftOut> = account
        .signatures_left_out()
        .into_iter()
        .filter(|left_out| {
            !left_out.signed_by_the_publisher && left_out.because == LeftOutBecause::NotSupported
        })
        .collect();
    if left_out.is_empty() {
        Ok(())
    } else {
        Err(CompileError::UnsupportedSignatures(left_out))
    }
}

const fn setting_for(needed: DetectsOnlyWith) -> &'static str {
    match needed {
        DetectsOnlyWith::PotentiallyUnwantedSignatures => "matching.potentially-unwanted",
        DetectsOnlyWith::UnsignedPrograms => "matching.unsigned-programs",
    }
}

fn what_was_found(account: &Account) -> Vec<String> {
    let databases = account
        .files
        .iter()
        .map(|file| format!("{} ({}, none that detects)", file.file, file.kind));
    let others = account
        .not_databases
        .iter()
        .map(|name| format!("{name} (not a database)"));
    databases.chain(others).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenUnfinished {
    RemoveThem,
    LeaveThem,
}

pub struct Outputs {
    image: PreparedFile,
    account: PreparedFile,
}

impl Outputs {
    pub fn prepare(image: &Path, account: &Path) -> Result<Self, CompileError> {
        let image = PreparedFile::read_only(image).map_err(CompileError::Filesystem)?;
        match PreparedFile::to_write(account) {
            Ok(account) => Ok(Self { image, account }),
            Err(error) => Err(abandoning(image.abandon(), CompileError::Filesystem(error))),
        }
    }

    fn still_replaceable(&self) -> Result<(), CompileError> {
        [&self.image, &self.account]
            .into_iter()
            .try_for_each(PreparedFile::refuse_unless_still_replaceable)
            .map_err(CompileError::Filesystem)
    }

    #[must_use]
    pub fn unfinished_files(&self) -> String {
        unfinished_list(&[
            self.image.unfinished().to_path_buf(),
            self.account.unfinished().to_path_buf(),
        ])
    }

    pub fn abandon(self) -> Result<(), FilesystemError> {
        self.image.abandon().and(self.account.abandon())
    }

    #[must_use]
    pub fn end_unfinished(self, when: WhenUnfinished, error: CompileError) -> CompileError {
        ending_unfinished(vec![self.image, self.account], when, error)
    }
}

pub fn compile_to_files(
    databases: &[&Path],
    rules: CompileRules,
    outputs: Outputs,
    most_file_bytes: Option<u64>,
    when: WhenUnfinished,
) -> Result<Compilation, CompileError> {
    let compiled = compiled_within(databases, rules, &outputs, most_file_bytes)
        .and_then(|compiled| outputs.still_replaceable().map(|()| compiled));
    let (compilation, report) = match compiled {
        Ok(compiled) => compiled,
        Err(error) => return Err(outputs.end_unfinished(when, error)),
    };
    let Outputs { mut image, account } = outputs;
    if let Err(error) = image.move_into_place(&compilation.image) {
        return Err(ending_unfinished(
            vec![image, account],
            when,
            CompileError::Filesystem(error),
        ));
    }
    if let Err(error) = image.sync_its_folder() {
        return Err(ending_unfinished(
            vec![account],
            when,
            CompileError::Filesystem(error),
        ));
    }
    publish_or_end_unfinished(account, report.as_bytes(), when)?;
    Ok(compilation)
}

fn compiled_within(
    databases: &[&Path],
    rules: CompileRules,
    outputs: &Outputs,
    most_file_bytes: Option<u64>,
) -> Result<(Compilation, String), CompileError> {
    let compilation = compile_directories(databases, rules)?;
    let report = account_report(&compilation.account, &compilation.image)
        .map_err(CompileError::BuiltImageUnreadable)?
        .to_string();
    if let Some(most_bytes) = most_file_bytes {
        refuse_past(outputs.image.path(), &compilation.image, most_bytes)?;
        refuse_past(outputs.account.path(), report.as_bytes(), most_bytes)?;
    }
    Ok((compilation, report))
}

fn publish_or_end_unfinished(
    mut file: PreparedFile,
    contents: &[u8],
    when: WhenUnfinished,
) -> Result<(), CompileError> {
    if let Err(error) = file.move_into_place(contents) {
        return Err(ending_unfinished(
            vec![file],
            when,
            CompileError::Filesystem(error),
        ));
    }
    file.sync_its_folder().map_err(CompileError::Filesystem)
}

fn ending_unfinished(
    files: Vec<PreparedFile>,
    when: WhenUnfinished,
    error: CompileError,
) -> CompileError {
    match when {
        WhenUnfinished::RemoveThem => abandoning(
            files
                .into_iter()
                .map(PreparedFile::abandon)
                .fold(Ok(()), Result::and),
            error,
        ),
        WhenUnfinished::LeaveThem => CompileError::OutputsLeft {
            error: Box::new(error),
            left: files
                .iter()
                .map(|file| file.unfinished().to_path_buf())
                .collect(),
        },
    }
}

#[must_use]
pub fn unfinished_list(left: &[PathBuf]) -> String {
    left.iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<String>>()
        .join(", ")
}

fn abandoning(abandoned: Result<(), FilesystemError>, error: CompileError) -> CompileError {
    match abandoned {
        Ok(()) => error,
        Err(removal) => CompileError::OutputsNotRemoved {
            error: Box::new(error),
            removal,
        },
    }
}

fn refuse_past(path: &Path, contents: &[u8], most_bytes: u64) -> Result<(), CompileError> {
    let bytes = u64::try_from(contents.len()).unwrap_or(u64::MAX);
    if bytes > most_bytes {
        return Err(CompileError::LargerThanAllowed {
            path: path.to_path_buf(),
            bytes,
            most_bytes,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_clamav_signatures::{FileAccount, LineOutcome, ProgramNeed};

    use super::*;

    fn account_leaving_out_a_line(signed: bool) -> Account {
        Account {
            files: vec![FileAccount {
                file: "daily.cvd".to_owned(),
                member: Some("daily.ldb".to_owned()),
                kind: "logical signatures",
                lines: vec![LineOutcome::Compiled, LineOutcome::NotYetCompiled],
                signed,
                needs: Vec::new(),
            }],
            ..Account::default()
        }
    }

    #[test]
    fn a_signature_its_publisher_signed_never_refuses_the_compile_and_is_accounted_as_theirs() {
        let account = account_leaving_out_a_line(true);

        assert!(refuse_the_operators_unsupported_signatures(&account).is_ok());
        let left_out = account.signatures_left_out();
        assert!(left_out[0].signed_by_the_publisher);
        assert_eq!(
            left_out[0].to_string(),
            "daily.ldb in daily.cvd (logical signatures, 1 line)"
        );
    }

    #[test]
    fn a_program_debar_cannot_run_refuses_the_compile_only_when_its_publisher_did_not_sign_it() {
        const NAMED: &str = "1.cbc in bytecode.cvd (signature programs, 8 lines, not built yet: the call a_call_of_no_known_name)";
        let account = |signed| Account {
            files: vec![FileAccount {
                file: "bytecode.cvd".to_owned(),
                member: Some("1.cbc".to_owned()),
                kind: "signature programs",
                lines: vec![LineOutcome::NotYetCompiled; 8],
                signed,
                needs: vec![ProgramNeed::HostCall("a_call_of_no_known_name")],
            }],
            ..Account::default()
        };

        let publishers = account(true);
        assert!(refuse_the_operators_unsupported_signatures(&publishers).is_ok());
        assert_eq!(publishers.signatures_left_out()[0].to_string(), NAMED);
        let refused = refuse_the_operators_unsupported_signatures(&account(false)).unwrap_err();
        assert!(refused.to_string().contains(NAMED), "{refused}");
    }

    #[test]
    fn a_signature_in_an_unsigned_container_refuses_the_compile() {
        let account = account_leaving_out_a_line(false);

        assert!(matches!(
            refuse_the_operators_unsupported_signatures(&account),
            Err(CompileError::UnsupportedSignatures(left_out)) if left_out.len() == 1
        ));
    }
}
