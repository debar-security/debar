#![forbid(unsafe_code)]

mod account_report;

use std::fmt;
use std::path::{Path, PathBuf};

use debar_clamav_signatures::{Account, DatabaseError, DatabaseFile, compile_within};
use debar_image::{BuildError, Image, ImageBuilder, ImageError, ProgramProofBounds};
use debar_platform::filesystem::{FilesystemError, PreparedFile, read_file, regular_files_in};

pub use account_report::account_report;

pub const CONFINEMENT_LINE_PREFIX: &str = "debar-compiler: confinement: ";

#[derive(Debug)]
pub enum CompileError {
    Filesystem(FilesystemError),
    FileNameNotText(PathBuf),
    SameNameTwice(String),
    Database(DatabaseError),
    Build(BuildError),
    BuiltImageUnreadable(ImageError),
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
            | Self::BuiltImageUnreadable(_) => false,
        }
    }
}

pub struct Compilation {
    pub image: Vec<u8>,
    pub account: Account,
}

pub fn compile_directory(directory: &Path) -> Result<Compilation, CompileError> {
    compile_directories(&[directory], ProgramProofBounds::DEFAULT)
}

pub fn compile_directories(
    directories: &[&Path],
    proof_bounds: ProgramProofBounds,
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
        compile_within(&files, &mut builder, proof_bounds).map_err(CompileError::Database)?;
    let image = builder.finish().map_err(CompileError::Build)?;
    Image::open(&image).map_err(CompileError::BuiltImageUnreadable)?;
    Ok(Compilation { image, account })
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
    proof_bounds: ProgramProofBounds,
    outputs: Outputs,
    most_file_bytes: Option<u64>,
    when: WhenUnfinished,
) -> Result<Compilation, CompileError> {
    let compiled = compiled_within(databases, proof_bounds, &outputs, most_file_bytes);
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
    proof_bounds: ProgramProofBounds,
    outputs: &Outputs,
    most_file_bytes: Option<u64>,
) -> Result<(Compilation, String), CompileError> {
    let compilation = compile_directories(databases, proof_bounds)?;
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
