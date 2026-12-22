#![forbid(unsafe_code)]

mod account_report;

use std::fmt;
use std::path::{Path, PathBuf};

use debar_clamav_signatures::{Account, DatabaseError, DatabaseFile, FileAccount, compile_within};
use debar_image::{
    BuildError, Image, ImageBuilder, ImageError, ProgramProofBounds, SignaturesLeftOut,
};
use debar_platform::filesystem::{FilesystemError, PreparedFile, read_file, regular_files_in};

pub use account_report::account_report;

pub const CONFINEMENT_LINE_PREFIX: &str = "debar-compiler: confinement: ";
pub const PUBLISHERS_SIGNATURES_LEFT_OUT_LINE_PREFIX: &str =
    "debar-compiler: the publisher's signatures left out: ";
const MOST_FILES_NAMED: usize = 10;

#[derive(Debug)]
pub enum CompileError {
    Filesystem(FilesystemError),
    FileNameNotText(PathBuf),
    SameNameTwice(String),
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
                    write!(formatter, "it holds {}", first_named(found))
                }
            }
            Self::UnsupportedSignatures(left_out) => {
                let files: Vec<String> = left_out.iter().map(left_out_text).collect();
                write!(
                    formatter,
                    "Debar does not support some of these signatures, and compiling without them would leave them out of every scan: {}; remove them, or accept that they are never matched with --skip-unsupported-signatures (update.skip-unsupported-signatures for debar update)",
                    first_named(&files)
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
                "{error}; its unfinished outputs are left for whoever ran it to remove: {}",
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
            | Self::FileNameNotText(_)
            | Self::SameNameTwice(_)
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
        for path in regular_files_in(directory).map_err(CompileError::Filesystem)? {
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

fn refuse_the_operators_unsupported_signatures(account: &Account) -> Result<(), CompileError> {
    let left_out: Vec<SignaturesLeftOut> = account
        .files
        .iter()
        .filter(|file| !file.signed)
        .filter_map(FileAccount::signatures_left_out)
        .collect();
    if left_out.is_empty() {
        Ok(())
    } else {
        Err(CompileError::UnsupportedSignatures(left_out))
    }
}

#[must_use]
pub fn publishers_signatures_left_out(account: &Account) -> Option<String> {
    let files: Vec<String> = account
        .files
        .iter()
        .filter(|file| file.signed)
        .filter_map(FileAccount::signatures_left_out)
        .map(|left_out| left_out_text(&left_out))
        .collect();
    (!files.is_empty()).then(|| first_named(&files))
}

fn left_out_text(left_out: &SignaturesLeftOut) -> String {
    let place = match &left_out.member {
        Some(member) => format!("{member} in {}", left_out.file),
        None => left_out.file.clone(),
    };
    let lines = if left_out.lines == 1 { "line" } else { "lines" };
    format!("{place} ({}, {} {lines})", left_out.holds, left_out.lines)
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

fn first_named(files: &[String]) -> String {
    let first: Vec<&str> = files
        .iter()
        .take(MOST_FILES_NAMED)
        .map(String::as_str)
        .collect();
    let unnamed = files.len().saturating_sub(first.len());
    if unnamed == 0 {
        first.join(", ")
    } else {
        format!("{} and {unnamed} more", first.join(", "))
    }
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

fn unfinished_list(left: &[PathBuf]) -> String {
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
    use debar_clamav_signatures::LineOutcome;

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
            }],
            ..Account::default()
        }
    }

    #[test]
    fn a_signature_its_publisher_signed_never_refuses_the_compile_and_is_named() {
        let account = account_leaving_out_a_line(true);

        assert!(refuse_the_operators_unsupported_signatures(&account).is_ok());
        assert_eq!(
            publishers_signatures_left_out(&account).as_deref(),
            Some("daily.ldb in daily.cvd (logical signatures, 1 line)")
        );
    }

    #[test]
    fn a_signature_in_an_unsigned_container_refuses_the_compile() {
        let account = account_leaving_out_a_line(false);

        assert!(matches!(
            refuse_the_operators_unsupported_signatures(&account),
            Err(CompileError::UnsupportedSignatures(left_out)) if left_out.len() == 1
        ));
        assert_eq!(publishers_signatures_left_out(&account), None);
    }

    #[test]
    fn a_long_list_of_files_names_the_first_and_counts_the_rest() {
        let files: Vec<String> = (0..12).map(|file| format!("{file}.yara")).collect();

        assert!(first_named(&files).ends_with("9.yara and 2 more"));
    }
}
