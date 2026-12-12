use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LibraryVersion {
    major: u64,
    minor: u64,
    patch: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct NotAPlainVersion(pub String);

impl fmt::Display for NotAPlainVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} is not a plain MAJOR.MINOR.PATCH version",
            self.0
        )
    }
}

impl LibraryVersion {
    pub fn parse(written: &str) -> Result<Self, NotAPlainVersion> {
        let refused = || NotAPlainVersion(written.to_owned());
        let mut numbers = written.split('.').map(|number| {
            let plain = !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
            plain.then(|| number.parse::<u64>().ok()).flatten()
        });
        let (Some(Some(major)), Some(Some(minor)), Some(Some(patch)), None) = (
            numbers.next(),
            numbers.next(),
            numbers.next(),
            numbers.next(),
        ) else {
            return Err(refused());
        };
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for LibraryVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReleaseCheck {
    AsAPatch,
    AsTheVersionChangeSays,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VersionLowered {
    pub then: LibraryVersion,
    pub now: LibraryVersion,
}

impl fmt::Display for VersionLowered {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "debar's version went down from {} to {}; a version only ever rises",
            self.then, self.now
        )
    }
}

pub fn release_check(
    then: LibraryVersion,
    now: LibraryVersion,
) -> Result<ReleaseCheck, VersionLowered> {
    match now.cmp(&then) {
        std::cmp::Ordering::Less => Err(VersionLowered { then, now }),
        std::cmp::Ordering::Equal => Ok(ReleaseCheck::AsAPatch),
        std::cmp::Ordering::Greater => Ok(ReleaseCheck::AsTheVersionChangeSays),
    }
}

pub struct Revisions {
    pub head: String,
    pub main: Option<String>,
    pub merge_base: Option<String>,
    pub first_parent: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NoBaseline {
    MainMissing,
    NoMergeBase,
    FirstParentMissing,
}

impl fmt::Display for NoBaseline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MainMissing => write!(
                formatter,
                "the semantic-version check compares debar with where this change left origin/main, and origin/main is not in this checkout; fetch it (git fetch origin main)"
            ),
            Self::NoMergeBase => write!(
                formatter,
                "the semantic-version check compares debar with where this change left origin/main, and this checkout holds no commit both share; fetch more history (git fetch --unshallow origin)"
            ),
            Self::FirstParentMissing => write!(
                formatter,
                "on origin/main the semantic-version check compares debar with HEAD's first parent, which is not in this checkout; fetch at least two commits"
            ),
        }
    }
}

pub fn semantic_version_baseline(revisions: Revisions) -> Result<String, NoBaseline> {
    let main = revisions.main.ok_or(NoBaseline::MainMissing)?;
    if main == revisions.head {
        return revisions.first_parent.ok_or(NoBaseline::FirstParentMissing);
    }
    revisions.merge_base.ok_or(NoBaseline::NoMergeBase)
}
