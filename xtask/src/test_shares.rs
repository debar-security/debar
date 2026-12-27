use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use serde_json::Value;

use crate::shard::Shard;

pub const TEST_SECONDS: &str = "xtask/test-seconds.json";
pub const BUILT_WITH_ACCEPTANCE: [&str; 4] = [
    "acceptance",
    "cost-search",
    "debar-platform",
    "debar-updater",
];
const THE_LIST: &str = "nextest's list of the tests";
const SECONDS_OF_A_TEST_NOT_LISTED: f64 = 0.1;
const SECONDS_OF_A_TEST_IN_A_PROGRAM_NEVER_MEASURED: f64 = 10.0;
const HIGHEST_PRIORITY: usize = 100;

#[derive(Debug)]
pub struct Unreadable(&'static str);

impl fmt::Display for Unreadable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} is not in the form it is read in", self.0)
    }
}

struct ListedProgram {
    path: String,
    tests: BTreeSet<String>,
}

impl ListedProgram {
    fn read(program: &Value) -> Option<Self> {
        let mut tests = BTreeSet::new();
        for (name, test) in program.get("testcases")?.as_object()? {
            if !test.get("ignored")?.as_bool()? {
                tests.insert(name.clone());
            }
        }
        Some(Self {
            path: program.get("binary-path")?.as_str()?.to_owned(),
            tests,
        })
    }
}

pub struct ListedTests(BTreeMap<String, ListedProgram>);

impl ListedTests {
    pub fn parse(listing: &str) -> Result<Self, Unreadable> {
        serde_json::from_str(listing)
            .ok()
            .and_then(|listing: Value| {
                listing
                    .get("rust-suites")?
                    .as_object()?
                    .iter()
                    .map(|(name, program)| Some((name.clone(), ListedProgram::read(program)?)))
                    .collect::<Option<_>>()
            })
            .map(Self)
            .ok_or(Unreadable(THE_LIST))
    }

    #[must_use]
    pub fn path_of(&self, program: &str) -> Option<&str> {
        self.0.get(program).map(|program| program.path.as_str())
    }
}

pub struct TestSeconds(Value);

impl TestSeconds {
    pub fn parse(measured: &str) -> Result<Self, Unreadable> {
        serde_json::from_str(measured)
            .ok()
            .filter(|measured: &Value| {
                measured.as_object().is_some_and(|programs| {
                    programs.values().all(|tests| {
                        tests
                            .as_object()
                            .is_some_and(|tests| tests.values().all(Value::is_number))
                    })
                })
            })
            .map(Self)
            .ok_or(Unreadable(TEST_SECONDS))
    }

    fn of(&self, program: &str, test: &str) -> Option<f64> {
        self.0.get(program).map_or(
            Some(SECONDS_OF_A_TEST_IN_A_PROGRAM_NEVER_MEASURED),
            |tests| tests.get(test)?.as_f64(),
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Part<'a> {
    Test(&'a str, &'a str),
    EveryTestBut(&'a str, Vec<&'a str>),
}

impl Part<'_> {
    fn filter(&self) -> String {
        match self {
            Self::Test(program, test) => format!("(binary_id(={program}) & test(={test}))"),
            Self::EveryTestBut(program, others) => {
                let mut filter = format!("(binary_id(={program})");
                for other in others {
                    let _ = write!(filter, " - test(={other})");
                }
                filter.push(')');
                filter
            }
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct TestShare<'a>(Vec<(f64, Part<'a>)>);

impl<'a> TestShare<'a> {
    #[must_use]
    pub fn of(listed: &'a ListedTests, measured: &TestSeconds, shard: Shard) -> Self {
        let mut parts = Vec::new();
        for (name, program) in &listed.0 {
            let mut apart = Vec::new();
            let mut seconds_of_the_rest = 0.0;
            let mut rest = false;
            for test in &program.tests {
                if let Some(seconds) = measured.of(name, test) {
                    parts.push((seconds, Part::Test(name, test)));
                    apart.push(test.as_str());
                } else {
                    seconds_of_the_rest += SECONDS_OF_A_TEST_NOT_LISTED;
                    rest = true;
                }
            }
            if rest {
                parts.push((seconds_of_the_rest, Part::EveryTestBut(name, apart)));
            }
        }
        Self(shard.takes(parts))
    }

    #[must_use]
    pub fn filter(&self) -> String {
        if self.0.is_empty() {
            return "none()".to_owned();
        }
        let parts: Vec<String> = self.0.iter().map(|(_, part)| part.filter()).collect();
        parts.join(" | ")
    }

    #[must_use]
    pub fn longest_first(&self) -> String {
        let mut settings = String::new();
        let tests = self
            .0
            .iter()
            .filter(|(_, part)| matches!(part, Part::Test(..)));
        for (priority, (_, test)) in (1..=HIGHEST_PRIORITY).rev().zip(tests) {
            let _ = write!(
                settings,
                "[[profile.default.overrides]]\nfilter = \"{}\"\npriority = {priority}\n\n",
                test.filter()
            );
        }
        settings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = r#"{"rust-build-meta": {}, "test-count": 6, "rust-suites": {
        "scan": {"binary-path": "/work/target/debug/deps/scan-1", "testcases": {
            "quick": {"ignored": false}, "quicker": {"ignored": false},
            "slow": {"ignored": false}, "left_out": {"ignored": true}}},
        "scan::limits": {"binary-path": "/work/target/debug/deps/limits-2", "testcases": {
            "slowest": {"ignored": false}}},
        "scan::nothing": {"binary-path": "/work/target/debug/deps/nothing-3", "testcases": {}}
    }}"#;
    const MEASURED: &str =
        r#"{"scan": {"slow": 20.5, "gone": 90}, "scan::limits": {"slowest": 30}}"#;

    fn share<'a>(listed: &'a ListedTests, shard: &str) -> TestShare<'a> {
        TestShare::of(
            listed,
            &TestSeconds::parse(MEASURED).unwrap(),
            Shard::parse(shard).unwrap(),
        )
    }

    fn tests_of<'a>(listed: &'a ListedTests, share: &TestShare<'a>) -> Vec<(&'a str, &'a str)> {
        let mut tests = Vec::new();
        for (_, part) in &share.0 {
            match part {
                Part::Test(program, test) => tests.push((*program, *test)),
                Part::EveryTestBut(program, others) => {
                    tests.extend(
                        listed.0[*program]
                            .tests
                            .iter()
                            .map(String::as_str)
                            .filter(|test| !others.contains(test))
                            .map(|test| (*program, test)),
                    );
                }
            }
        }
        tests
    }

    #[test]
    fn every_test_is_in_one_share_however_many_there_are() {
        let listed = ListedTests::parse(LISTING).unwrap();
        for of in 1..=7 {
            let mut tests: Vec<(&str, &str)> = (1..=of)
                .flat_map(|number| tests_of(&listed, &share(&listed, &format!("{number}/{of}"))))
                .collect();

            tests.sort_unstable();
            assert_eq!(
                tests,
                [
                    ("scan", "quick"),
                    ("scan", "quicker"),
                    ("scan", "slow"),
                    ("scan::limits", "slowest"),
                ],
                "{of} shares"
            );
        }
    }

    #[test]
    fn a_share_names_its_long_tests_and_leaves_them_out_of_the_rest() {
        let listed = ListedTests::parse(LISTING).unwrap();

        assert_eq!(
            share(&listed, "1/2").filter(),
            "(binary_id(=scan::limits) & test(=slowest))"
        );
        assert_eq!(
            share(&listed, "2/2").filter(),
            "(binary_id(=scan) & test(=slow)) | (binary_id(=scan) - test(=slow))"
        );
        assert_eq!(share(&listed, "7/7").filter(), "none()");
    }

    #[test]
    fn a_share_starts_its_longest_tests_first() {
        let listed = ListedTests::parse(LISTING).unwrap();

        assert_eq!(
            share(&listed, "1/1").longest_first(),
            "[[profile.default.overrides]]\nfilter = \"(binary_id(=scan::limits) & test(=slowest))\"\npriority = 100\n\n\
             [[profile.default.overrides]]\nfilter = \"(binary_id(=scan) & test(=slow))\"\npriority = 99\n\n"
        );
    }

    #[test]
    fn a_program_never_measured_is_counted_as_long_and_a_test_new_to_a_measured_one_as_short() {
        let listed = ListedTests::parse(
            r#"{"rust-suites": {
                "scan": {"binary-path": "scan", "testcases": {"quick": {"ignored": false}}},
                "costs": {"binary-path": "costs", "testcases": {
                    "one": {"ignored": false}, "other": {"ignored": false}}}}}"#,
        )
        .unwrap();

        assert_eq!(
            share(&listed, "1/1").0,
            [
                (10.0, Part::Test("costs", "one")),
                (10.0, Part::Test("costs", "other")),
                (0.1, Part::EveryTestBut("scan", vec![])),
            ]
        );
    }

    #[test]
    fn a_test_program_is_found_by_its_name() {
        let listed = ListedTests::parse(LISTING).unwrap();

        assert_eq!(
            listed.path_of("scan::limits"),
            Some("/work/target/debug/deps/limits-2")
        );
        assert_eq!(listed.path_of("limits"), None);
    }

    #[test]
    fn what_cannot_be_read_is_refused_by_name() {
        for listing in [
            "",
            "{}",
            r#"{"rust-suites": {"scan": {"testcases": {}}}}"#,
            r#"{"rust-suites": {"scan": {"binary-path": "scan", "testcases": {"quick": {}}}}}"#,
        ] {
            assert_eq!(
                ListedTests::parse(listing).err().unwrap().to_string(),
                "nextest's list of the tests is not in the form it is read in",
                "{listing}"
            );
        }
        for measured in ["", "[]", r#"{"scan": 1}"#, r#"{"scan": {"quick": "1"}}"#] {
            assert_eq!(
                TestSeconds::parse(measured).err().unwrap().to_string(),
                "xtask/test-seconds.json is not in the form it is read in",
                "{measured}"
            );
        }
    }
}
