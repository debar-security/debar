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

pub const RELEASE_TAG_PREFIX: &str = "v";

#[derive(Debug, PartialEq, Eq)]
pub struct PublishedRelease {
    pub tag: String,
    pub version: LibraryVersion,
}

#[must_use]
pub fn last_release(
    tags_reaching_head: &[String],
    tags_at_head: &[String],
) -> Option<PublishedRelease> {
    tags_reaching_head
        .iter()
        .filter(|tag| !tags_at_head.contains(tag))
        .filter_map(|tag| {
            let written = tag.strip_prefix(RELEASE_TAG_PREFIX)?;
            let version = LibraryVersion::parse(written).ok()?;
            Some(PublishedRelease {
                tag: tag.clone(),
                version,
            })
        })
        .max_by_key(|release| release.version)
}
