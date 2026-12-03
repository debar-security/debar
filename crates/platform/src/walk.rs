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
}

impl fmt::Display for WalkFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unopenable(reason) => write!(formatter, "cannot open it: {reason}"),
            Self::UnreadableDirectory(reason) => {
                write!(formatter, "cannot read the directory: {reason}")
            }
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

pub type Walked = Result<OpenedFile, Unwalked>;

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
            let parent_level = directory.level;
            let entry = match entry {
                Ok(entry) => entry,
                Err(reason) => {
                    let path = directory.path.clone();
                    self.open_directories.pop();
                    return Some(Err(Unwalked {
                        path,
                        failure: WalkFailure::UnreadableDirectory(reason),
                    }));
                }
            };
            let path = directory.path.join(entry.file_name());
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(reason) => {
                    return Some(Err(Unwalked {
                        path,
                        failure: WalkFailure::Unopenable(reason),
                    }));
                }
            };
            if !kind.is_file() && !kind.is_dir() {
                continue;
            }
            let through_handle = PathBuf::from(format!(
                "{OPEN_DESCRIPTORS}/{}",
                directory.handle.as_raw_fd()
            ))
            .join(entry.file_name());
            let opened = match open_not_following(&through_handle) {
                Ok(opened) => opened,
                Err(reason) if reason.raw_os_error() == Some(libc::ELOOP) => continue,
                Err(reason) => {
                    return Some(Err(Unwalked {
                        path,
                        failure: WalkFailure::Unopenable(reason),
                    }));
                }
            };
            match opened.metadata() {
                Ok(metadata) if metadata.is_file() => {
                    return Some(Ok(OpenedFile { file: opened, path }));
                }
                Ok(metadata) if metadata.is_dir() => {
                    let level = parent_level.saturating_add(1);
                    if level > self.deepest_level {
                        return Some(Err(Unwalked {
                            path,
                            failure: WalkFailure::DeeperThanAllowed {
                                deepest_level: self.deepest_level,
                            },
                        }));
                    }
                    if let Err(unwalked) = self.enter_directory(opened, path, level) {
                        return Some(Err(unwalked));
                    }
                }
                Ok(_) => {}
                Err(reason) => {
                    return Some(Err(Unwalked {
                        path,
                        failure: WalkFailure::Unopenable(reason),
                    }));
                }
            }
        }
    }
}

impl Walk {
    fn enter_named(&mut self, path: PathBuf) -> Option<Walked> {
        let opened = match File::open(&path) {
            Ok(opened) => opened,
            Err(reason) => {
                return Some(Err(Unwalked {
                    path,
                    failure: WalkFailure::Unopenable(reason),
                }));
            }
        };
        match opened.metadata() {
            Ok(metadata) if metadata.is_dir() => {
                self.enter_directory(opened, path, 0).err().map(Err)
            }
            Ok(_) => Some(Ok(OpenedFile { file: opened, path })),
            Err(reason) => Some(Err(Unwalked {
                path,
                failure: WalkFailure::Unopenable(reason),
            })),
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

    fn walked_paths(named: Vec<PathBuf>, deepest_level: u64) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let mut files = Vec::new();
        let mut unwalked = Vec::new();
        for walked in walk(named, deepest_level) {
            match walked {
                Ok(file) => files.push(file.path),
                Err(failure) => unwalked.push(failure.path),
            }
        }
        files.sort();
        unwalked.sort();
        (files, unwalked)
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

        let (files, unwalked) = walked_paths(vec![root.join("tree")], 8);

        assert_eq!(files, [root.join("tree/a"), root.join("tree/inner/b")]);
        assert_eq!(unwalked, Vec::<PathBuf>::new());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_link_swapped_in_after_listing_is_not_followed() {
        let root = scratch("swapped");
        std::fs::create_dir_all(root.join("tree")).unwrap();
        std::fs::write(root.join("secret"), b"secret").unwrap();
        std::fs::write(root.join("tree/file"), b"file").unwrap();
        let handle = File::open(root.join("tree")).unwrap();
        std::fs::remove_file(root.join("tree/file")).unwrap();
        std::os::unix::fs::symlink(root.join("secret"), root.join("tree/file")).unwrap();
        let through_handle =
            PathBuf::from(format!("{OPEN_DESCRIPTORS}/{}", handle.as_raw_fd())).join("file");

        let refused = open_not_following(&through_handle).unwrap_err();

        assert_eq!(refused.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_directory_beyond_the_deepest_level_is_reported_and_not_walked() {
        let root = scratch("depth");
        std::fs::create_dir_all(root.join("one/two")).unwrap();
        std::fs::write(root.join("one/two/deep"), b"deep").unwrap();
        std::fs::write(root.join("one/shallow"), b"shallow").unwrap();

        let (files, unwalked) = walked_paths(vec![root.clone()], 1);

        assert_eq!(files, [root.join("one/shallow")]);
        assert_eq!(unwalked, [root.join("one/two")]);
    }
}
