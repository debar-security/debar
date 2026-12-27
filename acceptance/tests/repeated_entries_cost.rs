#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::fmt::Write as _;
use std::path::Path;

use acceptance::{instruction_counter, release_binaries, run, scratch_directory, write_file};

const FEW: usize = 1_000;
const TIMES_AS_MANY: usize = 8;
const MOST_TIMES_THE_WORK: u64 = 14;
const HASH: &str = "1406c5a2e10274a12df22ddb34300600";
const HASH_BEHIND_ITS_LEADING_WORD: &str = "e10274a12df22ddb34300600";
const LOADED_BESIDE_THEM: &[u8] = b"Own.Mark:0:*:5a5a5a51\n";

type DatabaseOf = fn(usize) -> String;

fn lines(count: usize, line: impl Fn(usize) -> String) -> String {
    (0..count).fold(String::new(), |mut text, number| {
        writeln!(text, "{}", line(number)).unwrap();
        text
    })
}

fn hash_read_as(leading_word: usize) -> String {
    let word = u32::try_from(leading_word).unwrap().swap_bytes();
    format!("{word:08x}{HASH_BEHIND_ITS_LEADING_WORD}")
}

fn certificate(trusted: usize, subject: usize, serial: &str, not_before: usize) -> String {
    format!(
        "Own.Rule;{trusted};{subject:040x};{serial};{};010001;1;1;1;{not_before};;",
        "cd".repeat(16)
    )
}

fn url_digest(kind: char, number: usize) -> String {
    format!("S:{kind}:{number:064x}")
}

const REPEATED: [(&str, &str, DatabaseOf); 14] = [
    ("one hash", "own.hdb", |count| {
        lines(count, |number| format!("{HASH}:57:Own.{number}"))
    }),
    ("one hash of any size", "own.hsb", |count| {
        lines(count, |number| format!("{HASH}:*:Own.{number}:73"))
    }),
    ("one section hash", "own.mdb", |count| {
        lines(count, |number| format!("57:{HASH}:Own.{number}"))
    }),
    ("one trusted hash", "own.fp", |count| {
        lines(count, |number| format!("{HASH}:57:Own.{number}"))
    }),
    ("each hash twice", "own.hdb", |count| {
        lines(count, |number| {
            format!(
                "{}:57:Own.{number}",
                hash_read_as(number * 7_919 % (count / 2))
            )
        })
    }),
    ("two hashes in turn", "own.hdb", |count| {
        lines(count, |number| {
            format!("{}:57:Own.{number}", hash_read_as(number % 2))
        })
    }),
    ("rising hashes, the last twice", "own.hdb", |count| {
        lines(count, |number| {
            format!("{}:57:Own.{number}", hash_read_as(number.min(count - 2)))
        })
    }),
    ("falling hashes, the last twice", "own.hdb", |count| {
        lines(count, |number| {
            format!("{}:57:Own.{number}", hash_read_as((count - number).max(2)))
        })
    }),
    ("one hash twice at each size", "own.mdb", |count| {
        lines(count, |number| {
            format!("{}:{HASH}:Own.{number}", number / 2 + 1)
        })
    }),
    ("one blocked certificate", "own.crb", |count| {
        lines(count, |_| certificate(0, 1, "", 0))
    }),
    ("blocked certificates", "own.crb", |count| {
        lines(count, |number| certificate(0, number, "", 0))
    }),
    (
        "one trusted certificate from ever earlier dates",
        "own.crb",
        |count| lines(count, |number| certificate(1, 1, "", count - number)),
    ),
    (
        "one trusted certificate under each serial",
        "own.crb",
        |count| {
            lines(count, |number| {
                certificate(1, 1, &format!("{number:040x}"), 0)
            })
        },
    ),
    ("digests of addresses", "own.gdb", |count| {
        lines(count, |number| url_digest('F', number))
    }),
];

fn instructions_to_compile(databases: &[(&str, String)], directory: &Path) -> u64 {
    let folder = directory.join("databases");
    std::fs::create_dir_all(&folder).unwrap();
    write_file(&folder.join("beside.ndb"), LOADED_BESIDE_THEM).unwrap();
    for (name, contents) in databases {
        write_file(&folder.join(name), contents.as_bytes()).unwrap();
    }
    let profile = directory.join("callgrind.out");
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().compiler)
        .arg("--databases")
        .arg(&folder)
        .arg("--image")
        .arg(directory.join("image"))
        .arg("--account")
        .arg(directory.join("account")))
    .unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

#[test]
fn compiling_entries_that_repeat_one_another_takes_work_that_grows_as_they_do() {
    let directory = scratch_directory("repeated-entries-cost").unwrap();
    let with_none = instructions_to_compile(&[], &directory);
    let mut growing_faster = Vec::new();
    for (repeated, name, database) in REPEATED {
        let added = |count| {
            instructions_to_compile(&[(name, database(count))], &directory)
                .saturating_sub(with_none)
        };
        let (few, many) = (added(FEW), added(FEW * TIMES_AS_MANY));
        println!("{repeated}: {few} instructions, {many} for {TIMES_AS_MANY} times as many");
        if many > few * MOST_TIMES_THE_WORK {
            growing_faster.push(repeated);
        }
    }
    assert!(growing_faster.is_empty(), "{growing_faster:?}");
}
