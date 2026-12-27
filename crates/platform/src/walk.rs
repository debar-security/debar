use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use regex_automata::meta::Regex;

use crate::directory_descriptor::{DirectoryDescriptor, KindAndIdentity};
use crate::directory_listing::DirectoryListing;
use crate::filesystem::{FileIdentity, FilesystemIdentity};

const OPEN_DESCRIPTORS: &str = "/proc/self/fd";

#[derive(Clone)]
pub struct ExcludedPaths {
    pattern: String,
    matcher: Regex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedPathsError {
    pub reason: String,
}

impl fmt::Display for ExcludedPathsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "it is not a regular expression: {}", self.reason)
    }
}

impl ExcludedPaths {
    pub fn new(pattern: &str) -> Result<Self, ExcludedPathsError> {
        Regex::new(pattern)
            .map(|matcher| Self {
                pattern: pattern.to_owned(),
                matcher,
            })
            .map_err(|error| ExcludedPathsError {
                reason: error.to_string(),
            })
    }

    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    fn excludes(&self, path: &Path) -> bool {
        self.matcher.is_match(path.as_os_str().as_bytes())
    }
}

impl PartialEq for ExcludedPaths {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for ExcludedPaths {}

impl fmt::Debug for ExcludedPaths {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ExcludedPaths")
            .field(&self.pattern)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkRules {
    pub deepest_level: u64,
    pub most_entries: Option<u64>,
    pub one_filesystem: bool,
    pub follow_file_links: bool,
    pub follow_directory_links: bool,
    pub excluded: Option<ExcludedPaths>,
}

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

pub struct LocatedFile {
    located: File,
    path: PathBuf,
}

impl LocatedFile {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn open_for_reading(self) -> Result<OpenedFile, Unwalked> {
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(handle_path(&self.located));
        match opened {
            Ok(file) => Ok(OpenedFile {
                file,
                path: self.path,
            }),
            Err(reason) => Err(Unwalked {
                path: self.path,
                failure: WalkFailure::Unopenable(reason),
            }),
        }
    }
}

#[derive(Debug)]
pub enum WalkFailure {
    Unopenable(io::Error),
    UnreadableDirectory(io::Error),
    DeeperThanAllowed { deepest_level: u64 },
    MoreEntriesThanAllowed { most_entries: u64 },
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
            Self::MoreEntriesThanAllowed { most_entries } => write!(
                formatter,
                "the walk listed its most entries, {most_entries}, before it was walked in full, so what is left of it is not walked"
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
    Excluded,
    TheScansOwnSpillDirectory,
    OtherFilesystem,
    Loop,
}

pub enum Walked {
    File(LocatedFile),
    Skipped { path: PathBuf, reason: SkipReason },
    Unwalked(Unwalked),
}

pub struct Walk {
    named: std::vec::IntoIter<PathBuf>,
    begun: Vec<PathBegun>,
    open_directories: Vec<OpenDirectory>,
    inside: HashSet<FileIdentity>,
    rules: WalkRules,
    scans_own_directory: Option<ScansOwnDirectory>,
    entries_listed: u64,
    entries_spent: Option<u64>,
    named_filesystem: Option<FilesystemIdentity>,
}

struct PathBegun {
    path: PathBuf,
    reached_a_file: bool,
    left_an_entry_out_as_excluded: bool,
}

pub struct ScansOwnDirectory {
    _held_so_its_identity_stays_its_own: File,
    identity: FileIdentity,
}

impl ScansOwnDirectory {
    pub(crate) fn held(held: File) -> io::Result<Self> {
        let identity = FileIdentity::of(&held.metadata()?);
        Ok(Self {
            _held_so_its_identity_stays_its_own: held,
            identity,
        })
    }
}

struct OpenDirectory {
    descriptor: DirectoryDescriptor,
    listing: DirectoryListing,
    identity: FileIdentity,
    path: PathBuf,
    level: u64,
}

struct DirectoryToEnter {
    descriptor: DirectoryDescriptor,
    identity: FileIdentity,
    path: PathBuf,
    level: u64,
}

enum Reached {
    Walked(Walked),
    Directory(DirectoryToEnter),
}

#[must_use]
pub fn walk(
    named: Vec<PathBuf>,
    rules: WalkRules,
    scans_own_directory: Option<ScansOwnDirectory>,
) -> Walk {
    Walk {
        named: named.into_iter(),
        begun: Vec::new(),
        open_directories: Vec::new(),
        inside: HashSet::new(),
        rules,
        scans_own_directory,
        entries_listed: 0,
        entries_spent: None,
        named_filesystem: None,
    }
}

fn unwalked(path: PathBuf, failure: WalkFailure) -> Walked {
    Walked::Unwalked(Unwalked { path, failure })
}

fn skipped(path: PathBuf, reason: SkipReason) -> Reached {
    Reached::Walked(Walked::Skipped { path, reason })
}

fn unopenable(path: PathBuf, reason: io::Error) -> Reached {
    Reached::Walked(unwalked(path, WalkFailure::Unopenable(reason)))
}

impl Iterator for Walk {
    type Item = Walked;

    fn next(&mut self) -> Option<Walked> {
        let walked = self.next_walked()?;
        if let Some(begun) = self.begun.last_mut() {
            match &walked {
                Walked::File(_) => begun.reached_a_file = true,
                Walked::Skipped {
                    reason: SkipReason::Excluded,
                    ..
                } => begun.left_an_entry_out_as_excluded = true,
                Walked::Skipped { .. } | Walked::Unwalked(_) => {}
            }
        }
        Some(walked)
    }
}

impl Walk {
    #[must_use]
    pub fn reached_a_file(&self) -> bool {
        self.begun.iter().any(|begun| begun.reached_a_file)
    }

    #[must_use]
    pub fn named_paths_exclusion_left_no_file_under(&self) -> Vec<PathBuf> {
        self.begun
            .iter()
            .filter(|begun| begun.left_an_entry_out_as_excluded && !begun.reached_a_file)
            .map(|begun| begun.path.clone())
            .collect()
    }

    fn next_walked(&mut self) -> Option<Walked> {
        loop {
            if let Some(most_entries) = self.entries_spent {
                return self.next_left_unwalked(most_entries);
            }
            let Some(directory) = self.open_directories.last_mut() else {
                let path = self.named.next()?;
                self.begun.push(PathBegun {
                    path: path.clone(),
                    reached_a_file: false,
                    left_an_entry_out_as_excluded: false,
                });
                if let Some(walked) = self.enter_named(path) {
                    return Some(walked);
                }
                continue;
            };
            let name = match directory.listing.next() {
                None => {
                    self.leave_directory();
                    continue;
                }
                Some(Err(reason)) => {
                    let path = directory.path.clone();
                    self.leave_directory();
                    return Some(unwalked(path, WalkFailure::UnreadableDirectory(reason)));
                }
                Some(Ok(name)) => name,
            };
            self.entries_listed = self.entries_listed.saturating_add(1);
            if let Some(most_entries) = self
                .rules
                .most_entries
                .filter(|most_entries| self.entries_listed > *most_entries)
            {
                self.entries_spent = Some(most_entries);
                continue;
            }
            let reached = reached(
                directory,
                &name,
                &self.rules,
                &self.inside,
                self.named_filesystem,
                self.scans_own_directory.as_ref(),
            );
            match reached {
                Reached::Walked(walked) => return Some(walked),
                Reached::Directory(directory) => {
                    if let Some(failed) = self.enter_directory(directory) {
                        return Some(failed);
                    }
                }
            }
        }
    }

    fn next_left_unwalked(&mut self, most_entries: u64) -> Option<Walked> {
        let failure = WalkFailure::MoreEntriesThanAllowed { most_entries };
        if let Some(directory) = self.open_directories.pop() {
            self.inside.remove(&directory.identity);
            return Some(unwalked(directory.path, failure));
        }
        self.named.next().map(|path| unwalked(path, failure))
    }
}

fn reached(
    directory: &OpenDirectory,
    name: &OsString,
    rules: &WalkRules,
    inside: &HashSet<FileIdentity>,
    named_filesystem: Option<FilesystemIdentity>,
    scans_own_directory: Option<&ScansOwnDirectory>,
) -> Reached {
    let path = directory.path.join(name);
    let level = directory.level.saturating_add(1);
    if rules
        .excluded
        .as_ref()
        .is_some_and(|excluded| excluded.excludes(&path))
    {
        return skipped(path, SkipReason::Excluded);
    }
    let (pinned, found) = match pinned_and_told_apart(directory.descriptor.pin_child(name)) {
        Ok(pinned) => pinned,
        Err(reason) => return unopenable(path, reason),
    };
    let (pinned, found) = if found.is_link() {
        match rules.followed(&directory.descriptor, name) {
            Ok(Some(followed)) => followed,
            Ok(None) => return skipped(path, SkipReason::Link),
            Err(reason) => return unopenable(path, reason),
        }
    } else {
        (pinned, found)
    };
    let identity = found.identity();
    if scans_own_directory.is_some_and(|own| own.identity == identity) {
        return skipped(path, SkipReason::TheScansOwnSpillDirectory);
    }
    if rules.one_filesystem && Some(identity.filesystem()) != named_filesystem {
        return skipped(path, SkipReason::OtherFilesystem);
    }
    if found.is_file() {
        return Reached::Walked(Walked::File(LocatedFile {
            located: pinned.into_held(),
            path,
        }));
    }
    if !found.is_directory() {
        return skipped(path, SkipReason::NotAFile);
    }
    if inside.contains(&identity) {
        return skipped(path, SkipReason::Loop);
    }
    if level > rules.deepest_level {
        return Reached::Walked(rules.too_deep(path));
    }
    Reached::Directory(DirectoryToEnter {
        descriptor: pinned,
        identity,
        path,
        level,
    })
}

impl WalkRules {
    fn followed(
        &self,
        directory: &DirectoryDescriptor,
        name: &OsString,
    ) -> io::Result<Option<(DirectoryDescriptor, KindAndIdentity)>> {
        if !self.follow_file_links && !self.follow_directory_links {
            return Ok(None);
        }
        let (target, found) = pinned_and_told_apart(directory.pin_child_following(name))?;
        let followed = if found.is_file() {
            self.follow_file_links
        } else if found.is_directory() {
            self.follow_directory_links
        } else {
            true
        };
        Ok(followed.then_some((target, found)))
    }

    fn too_deep(&self, path: PathBuf) -> Walked {
        unwalked(
            path,
            WalkFailure::DeeperThanAllowed {
                deepest_level: self.deepest_level,
            },
        )
    }
}

impl Walk {
    fn enter_named(&mut self, path: PathBuf) -> Option<Walked> {
        let (pinned, found) = match pinned_and_told_apart(DirectoryDescriptor::pin(&path)) {
            Ok(pinned) => pinned,
            Err(reason) => return Some(unwalked(path, WalkFailure::Unopenable(reason))),
        };
        let identity = found.identity();
        self.named_filesystem = Some(identity.filesystem());
        if found.is_directory() {
            return self.enter_directory(DirectoryToEnter {
                descriptor: pinned,
                identity,
                path,
                level: 0,
            });
        }
        if found.is_file() {
            return Some(Walked::File(LocatedFile {
                located: pinned.into_held(),
                path,
            }));
        }
        Some(unwalked(path, WalkFailure::NotAFile))
    }

    fn enter_directory(&mut self, directory: DirectoryToEnter) -> Option<Walked> {
        match directory.descriptor.listing() {
            Ok(listing) => {
                self.inside.insert(directory.identity);
                self.open_directories.push(OpenDirectory {
                    descriptor: directory.descriptor,
                    listing,
                    identity: directory.identity,
                    path: directory.path,
                    level: directory.level,
                });
                None
            }
            Err(reason) => Some(unwalked(
                directory.path,
                WalkFailure::UnreadableDirectory(reason),
            )),
        }
    }

    fn leave_directory(&mut self) {
        if let Some(directory) = self.open_directories.pop() {
            self.inside.remove(&directory.identity);
        }
    }
}

fn pinned_and_told_apart(
    pinned: io::Result<DirectoryDescriptor>,
) -> io::Result<(DirectoryDescriptor, KindAndIdentity)> {
    let pinned = pinned?;
    let found = pinned.kind_and_identity_without_waiting_for_its_filesystem()?;
    Ok((pinned, found))
}

fn handle_path(handle: &File) -> String {
    format!("{OPEN_DESCRIPTORS}/{}", handle.as_raw_fd())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(deepest_level: u64) -> WalkRules {
        WalkRules {
            deepest_level,
            most_entries: None,
            one_filesystem: false,
            follow_file_links: false,
            follow_directory_links: false,
            excluded: None,
        }
    }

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

    fn reached_passing_over(
        named: Vec<PathBuf>,
        walk_rules: WalkRules,
        passed_over: Option<ScansOwnDirectory>,
    ) -> Reached {
        let mut reached = Reached {
            files: Vec::new(),
            skipped: Vec::new(),
            unwalked: Vec::new(),
        };
        for walked in walk(named, walk_rules, passed_over) {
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

    fn reached(named: Vec<PathBuf>, deepest_level: u64) -> Reached {
        reached_passing_over(named, rules(deepest_level), None)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_walk_skips_the_scan_s_own_directory_at_every_depth_and_says_so() {
        let root = scratch("own-directory");
        std::fs::create_dir_all(root.join("tree/spill/own")).unwrap();
        std::fs::create_dir_all(root.join("tree/spill/another")).unwrap();
        std::fs::write(root.join("tree/spill/own/lock"), b"").unwrap();
        std::fs::write(root.join("tree/spill/another/lock"), b"").unwrap();
        std::fs::write(root.join("tree/a"), b"a").unwrap();
        let own = || {
            Some(ScansOwnDirectory::held(File::open(root.join("tree/spill/own")).unwrap()).unwrap())
        };
        let skipped_own = [(
            root.join("tree/spill/own"),
            SkipReason::TheScansOwnSpillDirectory,
        )];

        let at_the_default = reached_passing_over(vec![root.join("tree")], rules(8), own());
        assert_eq!(
            at_the_default.files,
            [root.join("tree/a"), root.join("tree/spill/another/lock")]
        );
        assert_eq!(at_the_default.skipped, skipped_own);
        assert_eq!(at_the_default.unwalked, Vec::<PathBuf>::new());

        let named_itself = reached_passing_over(vec![root.join("tree/spill")], rules(0), own());
        assert_eq!(named_itself.files, Vec::<PathBuf>::new());
        assert_eq!(named_itself.skipped, skipped_own);
        assert_eq!(named_itself.unwalked, [root.join("tree/spill/another")]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_scan_s_own_directory_is_told_after_exclusions_and_before_other_filesystems() {
        let root = scratch("own-directory-order");
        let on_shared_memory =
            Path::new("/dev/shm").join(format!("debar-walk-own-{}", std::process::id()));
        std::fs::create_dir_all(&on_shared_memory).unwrap();
        let link = root.join("own");
        std::os::unix::fs::symlink(&on_shared_memory, &link).unwrap();
        let filesystem_of =
            |path: &Path| FileIdentity::of(&std::fs::metadata(path).unwrap()).filesystem();
        assert_ne!(filesystem_of(&root), filesystem_of(&on_shared_memory));
        let own = || Some(ScansOwnDirectory::held(File::open(&on_shared_memory).unwrap()).unwrap());
        let across_a_link_on_one_filesystem = WalkRules {
            one_filesystem: true,
            follow_directory_links: true,
            ..rules(8)
        };
        let excluding_it = WalkRules {
            excluded: Some(ExcludedPaths::new("/own$").unwrap()),
            ..across_a_link_on_one_filesystem.clone()
        };

        let skipped = |walk_rules: WalkRules, own: Option<ScansOwnDirectory>| {
            reached_passing_over(vec![root.clone()], walk_rules, own).skipped
        };
        let own_elsewhere = skipped(across_a_link_on_one_filesystem.clone(), own());
        let another_elsewhere = skipped(across_a_link_on_one_filesystem, None);
        let own_excluded = skipped(excluding_it, own());
        let own_behind_a_link_not_followed = skipped(rules(8), own());
        std::fs::remove_dir_all(&on_shared_memory).unwrap();

        assert_eq!(
            own_elsewhere,
            [(link.clone(), SkipReason::TheScansOwnSpillDirectory)]
        );
        assert_eq!(
            another_elsewhere,
            [(link.clone(), SkipReason::OtherFilesystem)]
        );
        assert_eq!(own_excluded, [(link.clone(), SkipReason::Excluded)]);
        assert_eq!(own_behind_a_link_not_followed, [(link, SkipReason::Link)]);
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
        let mut walking = walk(vec![root.join("tree")], rules(8), None);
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
    fn a_named_socket_is_refused_as_not_a_file_without_being_opened() {
        let root = scratch("named-socket");
        let socket = root.join("socket");
        let _listening = std::os::unix::net::UnixListener::bind(&socket).unwrap();

        let walked: Vec<Walked> = walk(vec![socket.clone()], rules(8), None).collect();

        assert!(matches!(
            walked.as_slice(),
            [Walked::Unwalked(Unwalked { path, failure: WalkFailure::NotAFile })] if *path == socket
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn an_entry_swapped_for_a_socket_after_listing_is_skipped_as_not_a_file() {
        let root = scratch("swapped-socket");
        std::fs::create_dir_all(root.join("tree")).unwrap();
        std::fs::write(root.join("tree/first"), b"first").unwrap();
        std::fs::write(root.join("tree/second"), b"second").unwrap();
        let mut walking = walk(vec![root.join("tree")], rules(8), None);
        let Some(Walked::File(first)) = walking.next() else {
            panic!("the first entry is a file");
        };
        let other = if first.path.ends_with("first") {
            "second"
        } else {
            "first"
        };
        std::fs::remove_file(root.join("tree").join(other)).unwrap();
        let _listening =
            std::os::unix::net::UnixListener::bind(root.join("tree").join(other)).unwrap();

        let swapped = walking.next();

        assert!(
            matches!(
                &swapped,
                Some(Walked::Skipped { path, reason: SkipReason::NotAFile }) if path.ends_with(other)
            ),
            "the swapped entry is skipped as not a file"
        );
        assert!(walking.next().is_none());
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

        let walked: Vec<Walked> = walk(vec![fifo.clone()], rules(8), None).collect();

        assert!(matches!(
            walked.as_slice(),
            [Walked::Unwalked(Unwalked { path, failure: WalkFailure::NotAFile })] if *path == fifo
        ));
    }
}
