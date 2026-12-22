use std::fmt;

use debar_platform::threads;
use debar_platform::walk;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Continue {
    Next,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    Link,
    NotAFile,
    Excluded,
    OtherFilesystem,
    Loop,
    TheScansOwnSpillDirectory,
}

#[derive(Debug)]
pub struct ThreadsError(threads::ThreadsError);

impl Continue {
    pub(crate) const fn for_the_walk(self) -> threads::Continue {
        match self {
            Self::Next => threads::Continue::Next,
            Self::Stop => threads::Continue::Stop,
        }
    }
}

impl SkipReason {
    pub(crate) const fn from_the_walk(reason: walk::SkipReason) -> Self {
        match reason {
            walk::SkipReason::Link => Self::Link,
            walk::SkipReason::NotAFile => Self::NotAFile,
            walk::SkipReason::Excluded => Self::Excluded,
            walk::SkipReason::OtherFilesystem => Self::OtherFilesystem,
            walk::SkipReason::Loop => Self::Loop,
            walk::SkipReason::TheScansOwnSpillDirectory => Self::TheScansOwnSpillDirectory,
        }
    }
}

impl ThreadsError {
    pub(crate) const fn from_the_gate(error: threads::ThreadsError) -> Self {
        Self(error)
    }
}

impl fmt::Display for ThreadsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for ThreadsError {}
