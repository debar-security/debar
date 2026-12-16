use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

pub const OWN_FUZZ_CORPUS_SETTING: &str = "DEBAR_FUZZ_CORPUS";
const SHARED_FUZZ_CORPUS_DIRECTORY: &str = "fuzz-corpus";

#[derive(Debug, PartialEq, Eq)]
pub struct FuzzCorpusRefused(PathBuf);

impl fmt::Display for FuzzCorpusRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{OWN_FUZZ_CORPUS_SETTING} must be an absolute path, not `{}`",
            self.0.display()
        )
    }
}

pub fn fuzz_corpus_directory(
    git_common_directory: &Path,
    own: Option<OsString>,
) -> Result<PathBuf, FuzzCorpusRefused> {
    match own.filter(|own| !own.is_empty()).map(PathBuf::from) {
        Some(own) if own.is_absolute() => Ok(own),
        Some(own) => Err(FuzzCorpusRefused(own)),
        None => Ok(git_common_directory.join(SHARED_FUZZ_CORPUS_DIRECTORY)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_corpus_is_shared_by_every_worktree_through_the_git_directory() {
        assert_eq!(
            fuzz_corpus_directory(Path::new("/repository/.git"), None),
            Ok(PathBuf::from("/repository/.git/fuzz-corpus"))
        );
    }

    #[test]
    fn an_empty_setting_names_no_corpus() {
        assert_eq!(
            fuzz_corpus_directory(Path::new("/repository/.git"), Some(OsString::new())),
            Ok(PathBuf::from("/repository/.git/fuzz-corpus"))
        );
    }

    #[test]
    fn the_setting_replaces_the_shared_corpus() {
        assert_eq!(
            fuzz_corpus_directory(
                Path::new("/repository/.git"),
                Some(OsString::from("/somewhere/corpus"))
            ),
            Ok(PathBuf::from("/somewhere/corpus"))
        );
    }

    #[test]
    fn a_relative_setting_is_refused_by_name() {
        let refused = fuzz_corpus_directory(
            Path::new("/repository/.git"),
            Some(OsString::from("corpus")),
        )
        .map_err(|refused| refused.to_string());

        assert_eq!(
            refused,
            Err("DEBAR_FUZZ_CORPUS must be an absolute path, not `corpus`".to_owned())
        );
    }
}
