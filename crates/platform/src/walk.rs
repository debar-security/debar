use std::fmt;
use std::fs::{File, OpenOptions, ReadDir};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

const OPEN_DESCRIPTORS: &str = "/proc/self/fd";

pub struct OpenedFile {
    pub(crate) file: File,
    pub(crate) path: PathBuf,
}

impl OpenedFile {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug)]
pub enum WalkFailure {
    Unopenable(io::Error),
    UnreadableDirectory(io::Error),
    DeeperThanAllowed { deepest_level: u64 },
    NotAFile,
}

impl fmt::Display for WalkFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unopenable(reason) => write!(formatter, "cannot open it: {reason}"),
            Self::UnreadableDirectory(reason) => {
                write!(formatter, "cannot read the directory: {reason}")
            }
            Self::NotAFile => write!(
                formatter,
                "it is neither a regular file nor a directory, so it is not read"
            ),
            Self::DeeperThanAllowed { deepest_level } => write!(
                formatter,
                "it lies more than {deepest_level} levels below the path named, so it is not walked"
            ),
        }
    }
}

#[derive(Debug)]
pub struct Unwalked {
    pub path: PathBuf,
    pub failure: WalkFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    Link,
    NotAFile,
}

pub enum Walked {
    File(OpenedFile),
    Skipped { path: PathBuf, reason: SkipReason },
    Unwalked(Unwalked),
}

pub struct Walk {
    named: std::vec::IntoIter<PathBuf>,
    open_directories: Vec<OpenDirectory>,
    deepest_level: u64,
}

struct OpenDirectory {
    handle: File,
    entries: ReadDir,
    path: PathBuf,
    level: u64,
}

#[must_use]
pub fn walk(named: Vec<PathBuf>, deepest_level: u64) -> Walk {
    Walk {
        named: named.into_iter(),
        open_directories: Vec::new(),
        deepest_level,
    }
}

fn unwalked(path: PathBuf, failure: WalkFailure) -> Walked {
    Walked::Unwalked(Unwalked { path, failure })
}

impl Iterator for Walk {
    type Item = Walked;

    fn next(&mut self) -> Option<Walked> {
        loop {
            let Some(directory) = self.open_directories.last_mut() else {
                let path = self.named.next()?;
                if let Some(walked) = self.enter_named(path) {
                    return Some(walked);
                }
                continue;
            };
            let Some(entry) = directory.entries.next() else {
                self.open_directories.pop();
                continue;
            };
            let level = directory.level.saturating_add(1);
            let entry = match entry {
                Ok(entry) => entry,
                Err(reason) => {
                    let path = directory.path.clone();
                    self.open_directories.pop();
                    return Some(unwalked(path, WalkFailure::UnreadableDirectory(reason)));
                }
            };
            let path = directory.path.join(entry.file_name());
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(reason) => return Some(unwalked(path, WalkFailure::Unopenable(reason))),
            };
            if kind.is_symlink() {
                return Some(Walked::Skipped {
                    path,
                    reason: SkipReason::Link,
                });
            }
            if !kind.is_file() && !kind.is_dir() {
                return Some(Walked::Skipped {
                    path,
                    reason: SkipReason::NotAFile,
                });
            }
            if kind.is_dir() && level > self.deepest_level {
                return Some(self.too_deep(path));
            }
            let through_handle = PathBuf::from(format!(
                "{OPEN_DESCRIPTORS}/{}",
                directory.handle.as_raw_fd()
            ))
            .join(entry.file_name());
            let opened = match open_not_following(&through_handle) {
                Ok(opened) => opened,
                Err(reason) if reason.raw_os_error() == Some(libc::ELOOP) => {
                    return Some(Walked::Skipped {
                        path,
                        reason: SkipReason::Link,
                    });
                }
                Err(reason) => return Some(unwalked(path, WalkFailure::Unopenable(reason))),
            };
            match opened.metadata() {
                Ok(metadata) if metadata.is_file() => {
                    return Some(Walked::File(OpenedFile { file: opened, path }));
                }
                Ok(metadata) if metadata.is_dir() => {
                    if level > self.deepest_level {
                        return Some(self.too_deep(path));
                    }
                    if let Err(failure) = self.enter_directory(opened, path, level) {
                        return Some(Walked::Unwalked(failure));
                    }
                }
                Ok(_) => {
                    return Some(Walked::Skipped {
                        path,
                        reason: SkipReason::NotAFile,
                    });
                }
                Err(reason) => return Some(unwalked(path, WalkFailure::Unopenable(reason))),
            }
        }
    }
}

impl Walk {
    fn too_deep(&self, path: PathBuf) -> Walked {
        unwalked(
            path,
            WalkFailure::DeeperThanAllowed {
                deepest_level: self.deepest_level,
            },
        )
    }

    fn enter_named(&mut self, path: PathBuf) -> Option<Walked> {
        let opened = match open_without_waiting(&path) {
            Ok(opened) => opened,
            Err(reason) => return Some(unwalked(path, WalkFailure::Unopenable(reason))),
        };
        match opened.metadata() {
            Ok(metadata) if metadata.is_dir() => self
                .enter_directory(opened, path, 0)
                .err()
                .map(Walked::Unwalked),
            Ok(metadata) if metadata.is_file() => {
                Some(Walked::File(OpenedFile { file: opened, path }))
            }
            Ok(_) => Some(unwalked(path, WalkFailure::NotAFile)),
            Err(reason) => Some(unwalked(path, WalkFailure::Unopenable(reason))),
        }
    }

    fn enter_directory(&mut self, handle: File, path: PathBuf, level: u64) -> Result<(), Unwalked> {
        let through_handle = format!("{OPEN_DESCRIPTORS}/{}", handle.as_raw_fd());
        match std::fs::read_dir(through_handle) {
            Ok(entries) => {
                self.open_directories.push(OpenDirectory {
                    handle,
                    entries,
                    path,
                    level,
                });
                Ok(())
            }
            Err(reason) => Err(Unwalked {
                path,
                failure: WalkFailure::UnreadableDirectory(reason),
            }),
        }
    }
}

fn open_without_waiting(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

fn open_not_following(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("debar-walk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    struct Reached {
        files: Vec<PathBuf>,
        skipped: Vec<(PathBuf, SkipReason)>,
        unwalked: Vec<PathBuf>,
    }

    fn reached(named: Vec<PathBuf>, deepest_level: u64) -> Reached {
        let mut reached = Reached {
            files: Vec::new(),
            skipped: Vec::new(),
            unwalked: Vec::new(),
        };
        for walked in walk(named, deepest_level) {
            match walked {
                Walked::File(file) => reached.files.push(file.path),
                Walked::Skipped { path, reason } => reached.skipped.push((path, reason)),
                Walked::Unwalked(failure) => reached.unwalked.push(failure.path),
            }
        }
        reached.files.sort();
        reached.skipped.sort_by(|left, right| left.0.cmp(&right.0));
        reached.unwalked.sort();
        reached
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_walk_reaches_every_regular_file_and_follows_no_link_inside() {
        let root = scratch("links");
        std::fs::create_dir_all(root.join("tree/inner")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::fs::write(root.join("tree/a"), b"a").unwrap();
        std::fs::write(root.join("tree/inner/b"), b"b").unwrap();
        std::fs::write(root.join("outside/c"), b"c").unwrap();
        std::os::unix::fs::symlink(root.join("outside"), root.join("tree/to-outside")).unwrap();
        std::os::unix::fs::symlink(root.join("outside/c"), root.join("tree/to-c")).unwrap();

        let reached = reached(vec![root.join("tree")], 8);

        assert_eq!(
            reached.files,
            [root.join("tree/a"), root.join("tree/inner/b")]
        );
        assert_eq!(
            reached.skipped,
            [
                (root.join("tree/to-c"), SkipReason::Link),
                (root.join("tree/to-outside"), SkipReason::Link),
            ]
        );
        assert_eq!(reached.unwalked, Vec::<PathBuf>::new());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_entry_swapped_for_a_link_after_listing_is_skipped_as_a_link() {
        let root = scratch("swapped");
        std::fs::create_dir_all(root.join("tree")).unwrap();
        std::fs::write(root.join("secret"), b"secret").unwrap();
        std::fs::write(root.join("tree/first"), b"first").unwrap();
        std::fs::write(root.join("tree/second"), b"second").unwrap();
        let mut walking = walk(vec![root.join("tree")], 8);
        let Some(Walked::File(first)) = walking.next() else {
            panic!("the first entry is a file");
        };
        let other = if first.path.ends_with("first") {
            "second"
        } else {
            "first"
        };
        std::fs::remove_file(root.join("tree").join(other)).unwrap();
        std::os::unix::fs::symlink(root.join("secret"), root.join("tree").join(other)).unwrap();

        let swapped = walking.next();

        assert!(
            matches!(
                &swapped,
                Some(Walked::Skipped { path, reason: SkipReason::Link }) if path.ends_with(other)
            ),
            "the swapped entry is skipped as a link"
        );
        assert!(walking.next().is_none());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_directory_beyond_the_deepest_level_is_reported_and_not_walked() {
        let root = scratch("depth");
        std::fs::create_dir_all(root.join("one/two")).unwrap();
        std::fs::write(root.join("one/two/deep"), b"deep").unwrap();
        std::fs::write(root.join("one/shallow"), b"shallow").unwrap();

        let reached = reached(vec![root.clone()], 1);

        assert_eq!(reached.files, [root.join("one/shallow")]);
        assert_eq!(reached.unwalked, [root.join("one/two")]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_named_fifo_without_a_writer_is_refused_at_once() {
        let root = scratch("named-fifo");
        let fifo = root.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());

        let walked: Vec<Walked> = walk(vec![fifo.clone()], 8).collect();

        assert!(matches!(
            walked.as_slice(),
            [Walked::Unwalked(Unwalked { path, failure: WalkFailure::NotAFile })] if *path == fifo
        ));
    }
}
