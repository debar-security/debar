#![forbid(unsafe_code)]

mod account_report;

use std::fmt;
use std::path::{Path, PathBuf};

use debar_clamav_signatures::{Account, DatabaseError, DatabaseFile, compile};
use debar_image::{BuildError, Image, ImageBuilder, ImageError};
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
        }
    }
}

impl std::error::Error for CompileError {}

pub struct Compilation {
    pub image: Vec<u8>,
    pub account: Account,
}

pub fn compile_directory(directory: &Path) -> Result<Compilation, CompileError> {
    compile_directories(&[directory])
}

pub fn compile_directories(directories: &[&Path]) -> Result<Compilation, CompileError> {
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
    let account = compile(&files, &mut builder).map_err(CompileError::Database)?;
    let image = builder.finish().map_err(CompileError::Build)?;
    Image::open(&image).map_err(CompileError::BuiltImageUnreadable)?;
    Ok(Compilation { image, account })
}

pub struct Outputs {
    image: PreparedFile,
    account: PreparedFile,
}

impl Outputs {
    pub fn prepare(image: &Path, account: &Path) -> Result<Self, CompileError> {
        Ok(Self {
            image: PreparedFile::read_only(image).map_err(CompileError::Filesystem)?,
            account: PreparedFile::to_write(account).map_err(CompileError::Filesystem)?,
        })
    }
}

pub fn compile_to_files(
    databases: &[&Path],
    outputs: Outputs,
    most_file_bytes: Option<u64>,
) -> Result<Compilation, CompileError> {
    let compilation = compile_directories(databases)?;
    let report = account_report(&compilation.account, &compilation.image)
        .map_err(CompileError::BuiltImageUnreadable)?;
    let report = report.to_string();
    if let Some(most_bytes) = most_file_bytes {
        refuse_past(outputs.image.path(), &compilation.image, most_bytes)?;
        refuse_past(outputs.account.path(), report.as_bytes(), most_bytes)?;
    }
    outputs
        .image
        .publish(&compilation.image)
        .map_err(CompileError::Filesystem)?;
    outputs
        .account
        .publish(report.as_bytes())
        .map_err(CompileError::Filesystem)?;
    Ok(compilation)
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
