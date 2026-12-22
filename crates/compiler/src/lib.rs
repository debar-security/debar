#![forbid(unsafe_code)]

mod account_report;

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use debar_clamav_signatures::{
    Account, DatabaseError, DatabaseFile, DetectedBy, LineOutcome, NamedAs, compile_within,
    named_as,
};
use debar_image::{
    BuildError, Image, ImageBuilder, ImageError, ProgramProofBounds, SignaturesLeftOut,
    first_and_how_many_more,
};
use debar_platform::filesystem::{
    FilesystemError, FolderOfFilesError, PreparedFile, read_file, regular_files_in,
};

pub use account_report::account_report;

pub const CONFINEMENT_LINE_PREFIX: &str = "debar-compiler: confinement: ";
pub const OUTPUTS_LEFT: &str = "its unfinished outputs are left for whoever ran it to remove: ";
pub const MOST_FILES_NAMED: usize = 10;

#[derive(Debug)]
pub enum CompileError {
    Filesystem(FilesystemError),
    Databases(FolderOfFilesError),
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
}

pub struct Compilation {
    pub image: Vec<u8>,
    pub account: Account,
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
            contents.push((name, read_file(&path).map_err(CompileError::Filesystem)?));
        }
    }
    refuse_misnamed_databases(contents.iter().map(|(name, _)| name.as_str()))?;
    let files: Vec<DatabaseFile<'_>> = contents
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    let account =
        compile_within(&files, &mut builder, rules.proof_bounds).map_err(CompileError::Database)?;
    if rules.unsupported == UnsupportedSignatures::Refuse {
        refuse_the_operators_unsupported_signatures(&account)?;
    }
    let image = builder.finish().map_err(CompileError::Build)?;
    let detects = Image::open(&image)
        .and_then(|image| image.holds_a_signature())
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
    Ok(Compilation { image, account })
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
        .filter(|left_out| !left_out.signed_by_the_publisher)
        .collect();
    if left_out.is_empty() {
        Ok(())
    } else {
        Err(CompileError::UnsupportedSignatures(left_out))
    }
}

#[must_use]
pub fn settings_every_detection_needs(account: &Account) -> Option<Vec<&'static str>> {
    let mut needed = BTreeSet::new();
    let detecting = account
        .files
        .iter()
        .filter(|file| file.count(LineOutcome::Compiled) > 0);
    for file in detecting {
        match file.detects {
            Some(DetectedBy::APotentiallyUnwantedSignature) => {
                needed.insert("matching.potentially-unwanted");
            }
            Some(DetectedBy::ASignatureProgram) if !file.signed => {
                needed.insert("matching.unsigned-programs");
            }
            Some(DetectedBy::ASignature | DetectedBy::ASignatureProgram) => return None,
            None => {}
        }
    }
    (!needed.is_empty()).then(|| needed.into_iter().collect())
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
    let compiled = compiled_within(databases, rules, &outputs, most_file_bytes);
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

    use debar_clamav_signatures::FileAccount;

    use super::*;

    fn account_leaving_out_a_line(signed: bool) -> Account {
        Account {
            files: vec![FileAccount {
                file: "daily.cvd".to_owned(),
                member: Some("daily.ldb".to_owned()),
                kind: "logical signatures",
                lines: vec![LineOutcome::Compiled, LineOutcome::NotYetCompiled],
                signed,
                matched_by_scans: true,
                detects: Some(DetectedBy::ASignature),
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
    fn a_signature_in_an_unsigned_container_refuses_the_compile() {
        let account = account_leaving_out_a_line(false);

        assert!(matches!(
            refuse_the_operators_unsupported_signatures(&account),
            Err(CompileError::UnsupportedSignatures(left_out)) if left_out.len() == 1
        ));
    }

    fn compiled(file: &str, detects: Option<DetectedBy>, signed: bool) -> FileAccount {
        FileAccount {
            file: file.to_owned(),
            member: None,
            kind: "",
            lines: vec![LineOutcome::Compiled],
            signed,
            matched_by_scans: true,
            detects,
        }
    }

    #[test]
    fn a_folder_is_warned_of_only_when_every_signature_in_it_needs_a_setting() {
        let unwanted = compiled(
            "own.ndu",
            Some(DetectedBy::APotentiallyUnwantedSignature),
            false,
        );
        let program = compiled("own.cbc", Some(DetectedBy::ASignatureProgram), false);
        let signed_program = compiled("bytecode.cvd", Some(DetectedBy::ASignatureProgram), true);
        let plain = compiled("own.ndb", Some(DetectedBy::ASignature), false);
        let types = compiled("own.ftm", None, false);
        let needed = |files: &[&FileAccount]| {
            settings_every_detection_needs(&Account {
                files: files.iter().copied().cloned().collect(),
                ..Account::default()
            })
        };

        assert_eq!(
            needed(&[&unwanted, &program, &types]).unwrap(),
            [
                "matching.potentially-unwanted",
                "matching.unsigned-programs"
            ]
        );
        assert_eq!(
            needed(&[&unwanted]).unwrap(),
            ["matching.potentially-unwanted"]
        );
        assert_eq!(needed(&[&unwanted, &plain]), None);
        assert_eq!(needed(&[&unwanted, &signed_program]), None);
        assert_eq!(needed(&[&types]), None);
    }
}
