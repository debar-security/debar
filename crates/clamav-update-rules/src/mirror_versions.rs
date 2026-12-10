use crate::header::{HeaderError, read_header};
use crate::whole_databases::{RELEASE_FLOORS, WHOLE_DATABASE_SUFFIX};

pub const VERSION_ANSWER_LENGTH: u64 = 512;

pub fn mirrored_databases() -> impl Iterator<Item = &'static str> {
    RELEASE_FLOORS.iter().map(|(database, _)| *database)
}

#[must_use]
pub fn whole_database_file(database: &str) -> String {
    format!("{database}{WHOLE_DATABASE_SUFFIX}")
}

pub fn version_answer(answer: &[u8]) -> Result<u32, HeaderError> {
    read_header(answer).map(|header| header.version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::HEADER_LENGTH;

    fn header(text: &str) -> Vec<u8> {
        let mut header = text.as_bytes().to_vec();
        header.resize(HEADER_LENGTH, b' ');
        header
    }

    #[test]
    fn a_mirror_states_a_database_s_version_in_the_header_it_answers_a_range_with() {
        let answer =
            header("ClamAV-VDB:01 Jan 2026 00-00 +0000:28200:1:234:md5:sig:builder:1767225600");
        assert_eq!(version_answer(&answer), Ok(28_200));
    }

    #[test]
    fn an_answer_shorter_than_a_header_or_not_a_header_is_refused() {
        assert_eq!(
            version_answer(b"ClamAV-VDB:x:1"),
            Err(HeaderError::TooShort)
        );
        assert_eq!(
            version_answer(&header("<html>not found</html>")),
            Err(HeaderError::NotAContainer)
        );
    }

    #[test]
    fn a_version_answer_is_one_header_long() {
        assert_eq!(usize::try_from(VERSION_ANSWER_LENGTH), Ok(HEADER_LENGTH));
    }

    #[test]
    fn every_database_the_format_lists_is_asked_for_by_its_whole_file() {
        let files: Vec<String> = mirrored_databases().map(whole_database_file).collect();
        assert_eq!(files, ["bytecode.cvd", "daily.cvd", "main.cvd"]);
    }
}
