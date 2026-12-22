use std::fs;
use std::path::{Path, PathBuf};

use crate::Outcome;
use crate::scan_speed::{SliceRandom, slice_file, vocabulary};

const SWAP_COST_CORPUS_SEED: u64 = 0x7377_6170_5f63_6f73;
const TEXT_FILE_LENGTHS: [usize; 4] = [928, 28_007, 34_402, 58_343];

pub fn write_swap_cost_corpus(into: &Path) -> Outcome<Vec<PathBuf>> {
    let mut random = SliceRandom(SWAP_COST_CORPUS_SEED);
    let words = vocabulary(&mut random);
    TEXT_FILE_LENGTHS
        .iter()
        .map(|length| {
            let path = into.join(format!("swap-cost-corpus-{length:08}.txt"));
            fs::write(&path, slice_file("text", &mut random, &words, *length))?;
            Ok(path)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use sha2::{Digest as _, Sha256};

    use super::write_swap_cost_corpus;
    use crate::lowercase_hex;

    fn digest_of_the_corpus_written_into(directory: &std::path::Path) -> String {
        fs::create_dir_all(directory).unwrap();
        let mut hasher = Sha256::new();
        for path in write_swap_cost_corpus(directory).unwrap() {
            hasher.update(fs::read(path).unwrap());
        }
        lowercase_hex(&hasher.finalize())
    }

    #[test]
    fn the_corpus_is_the_same_bytes_wherever_and_whenever_it_is_written() {
        let scratch = std::env::temp_dir().join("debar-swap-cost-corpus-test");
        let first = digest_of_the_corpus_written_into(&scratch.join("first"));
        let second = digest_of_the_corpus_written_into(&scratch.join("second"));
        fs::remove_dir_all(&scratch).unwrap();

        assert_eq!(first, second);
        assert_eq!(first, EXPECTED_DIGEST);
    }

    const EXPECTED_DIGEST: &str =
        "92a73ec7d1d56502d1fd98f367fc770954ef37dfd9a69ff395dbc0d85cf971e7";
}
