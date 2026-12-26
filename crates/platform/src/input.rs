use std::cell::Cell;
use std::fmt;
use std::fs::File;
use std::fs::Metadata;
use std::io::{self, Read};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use crate::spill::SpillReadError;
use crate::walk::OpenedFile;

#[derive(Debug)]
pub enum InputError {
    Unopenable {
        path: PathBuf,
        reason: io::Error,
    },
    Directory {
        path: PathBuf,
    },
    NotARegularFile {
        path: PathBuf,
    },
    StreamTooLarge {
        largest: u64,
        length_read: u64,
    },
    StreamCutShort {
        announced: u64,
        arrived: u64,
    },
    StreamLongerThanAnnounced {
        announced: u64,
    },
    Unreadable {
        offset: u64,
        reason: io::Error,
    },
    ChangedWhileScanned(FileChange),
    LongerThanStated {
        stated: u64,
    },
    StateUnreadable {
        reason: io::Error,
    },
    BeyondTheEnd {
        offset: u64,
        wanted: u64,
        length: u64,
    },
    AllowanceSpent {
        allowance: u64,
    },
    WorkSpent,
    SpillUnreadable(SpillReadError),
}

impl InputError {
    #[must_use]
    pub const fn ends_only_the_object_read(&self) -> bool {
        match self {
            Self::BeyondTheEnd { .. } => true,
            Self::Unopenable { .. }
            | Self::Directory { .. }
            | Self::NotARegularFile { .. }
            | Self::StreamTooLarge { .. }
            | Self::StreamCutShort { .. }
            | Self::StreamLongerThanAnnounced { .. }
            | Self::Unreadable { .. }
            | Self::ChangedWhileScanned { .. }
            | Self::LongerThanStated { .. }
            | Self::StateUnreadable { .. }
            | Self::AllowanceSpent { .. }
            | Self::WorkSpent
            | Self::SpillUnreadable(_) => false,
        }
    }
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unopenable { path, reason } => {
                write!(
                    formatter,
                    "cannot open {} to scan it: {reason}",
                    path.display()
                )
            }
            Self::Directory { path } => {
                write!(formatter, "{} is a directory, not a file", path.display())
            }
            Self::NotARegularFile { path } => write!(
                formatter,
                "{} is not a regular file, so it is not read",
                path.display()
            ),
            Self::StreamTooLarge { largest, .. } => write!(
                formatter,
                "the scanned stream is longer than the {largest} bytes Debar holds of a stream"
            ),
            Self::StreamCutShort { announced, arrived } => write!(
                formatter,
                "the scanned stream ended after {arrived} of the {announced} bytes announced"
            ),
            Self::StreamLongerThanAnnounced { announced } => write!(
                formatter,
                "the scanned stream holds more than the {announced} bytes announced"
            ),
            Self::Unreadable { offset, reason } => {
                write!(
                    formatter,
                    "cannot read the scanned file at {offset}: {reason}"
                )
            }
            Self::ChangedWhileScanned(FileChange::EndedBeforeItsLength {
                length_when_opened,
                ended_at,
            }) => write!(
                formatter,
                "the scanned file changed while it was scanned: it was {length_when_opened} bytes when opened and ended at {ended_at}"
            ),
            Self::ChangedWhileScanned(FileChange::StateDiffers(part)) => write!(
                formatter,
                "the scanned file changed while it was scanned: its {} is not what it was when it was opened",
                part.name()
            ),
            Self::ChangedWhileScanned(FileChange::ContentDiffers {
                offset: Some(offset),
                length,
            }) => write!(
                formatter,
                "the scanned file changed while it was scanned: the {length} bytes at {offset} read again differ from when they were scanned"
            ),
            Self::ChangedWhileScanned(FileChange::ContentDiffers {
                offset: None,
                length,
            }) => write!(
                formatter,
                "the scanned file changed while it was scanned: the {length} bytes of a part regenerated from it, read again, differ from when they were scanned"
            ),
            Self::ChangedWhileScanned(FileChange::ProducedAgainAtAnotherLength {
                measured,
                produced_again,
            }) => write!(
                formatter,
                "the scanned file changed while it was scanned: a part produced from it was {measured} bytes when first read and {produced_again} bytes when produced again"
            ),
            Self::LongerThanStated { stated } => write!(
                formatter,
                "the scanned file holds more than the {stated} bytes it stated when it was opened, and what lies past them was not scanned"
            ),
            Self::StateUnreadable { reason } => write!(
                formatter,
                "cannot check that the scanned file is unchanged and ends at the size it stated: {reason}"
            ),
            Self::BeyondTheEnd {
                offset,
                wanted,
                length,
            } => write!(
                formatter,
                "a read of {wanted} bytes at {offset} reaches beyond the {length} bytes of the object"
            ),
            Self::AllowanceSpent { allowance } => write!(
                formatter,
                "scanning read more than the {allowance} bytes this scan is allowed to read"
            ),
            Self::WorkSpent => write!(
                formatter,
                "the scan's work budget ran out while an object's bytes were being produced"
            ),
            Self::SpillUnreadable(error) => write!(
                formatter,
                "cannot read back produced bytes from the scan's spill: {error}"
            ),
        }
    }
}

impl std::error::Error for InputError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChange {
    EndedBeforeItsLength {
        length_when_opened: u64,
        ended_at: u64,
    },
    StateDiffers(PartOfTheFileState),
    ContentDiffers {
        offset: Option<u64>,
        length: u64,
    },
    ProducedAgainAtAnotherLength {
        measured: u64,
        produced_again: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartOfTheFileState {
    Size,
    ModificationTime,
    ChangeTime,
    Device,
    Inode,
}

impl PartOfTheFileState {
    const fn name(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::ModificationTime => "modification time",
            Self::ChangeTime => "change time",
            Self::Device => "device",
            Self::Inode => "inode",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileState {
    size: u64,
    modification_time: (i64, i64),
    change_time: (i64, i64),
    device: u64,
    inode: u64,
}

impl FileState {
    fn of(metadata: &Metadata) -> Self {
        Self {
            size: metadata.size(),
            modification_time: (metadata.mtime(), metadata.mtime_nsec()),
            change_time: (metadata.ctime(), metadata.ctime_nsec()),
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    fn still_so_once<T>(
        &self,
        read: impl FnOnce() -> Result<T, InputError>,
        file: &File,
    ) -> Result<T, InputError> {
        let read = read()?;
        let now = file
            .metadata()
            .map_err(|reason| InputError::StateUnreadable { reason })?;
        match self.first_difference_from(&Self::of(&now)) {
            Some(part) => Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
                part,
            ))),
            None => Ok(read),
        }
    }

    fn first_difference_from(&self, now: &Self) -> Option<PartOfTheFileState> {
        [
            (self.size != now.size, PartOfTheFileState::Size),
            (
                self.modification_time != now.modification_time,
                PartOfTheFileState::ModificationTime,
            ),
            (
                self.change_time != now.change_time,
                PartOfTheFileState::ChangeTime,
            ),
            (self.device != now.device, PartOfTheFileState::Device),
            (self.inode != now.inode, PartOfTheFileState::Inode),
        ]
        .into_iter()
        .find_map(|(differs, part)| differs.then_some(part))
    }
}

pub trait ObjectBytes {
    fn length(&self) -> u64;

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError>;

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_at(offset, into)
    }

    fn pieces_a_read_crosses(&self, _offset: u64, _length: u64) -> u64 {
        0
    }

    fn bytes_held_to_join_it(&self) -> u64 {
        0
    }

    fn start_over(&self) {}

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        None
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        Ok(())
    }
}

impl ObjectBytes for [u8] {
    fn length(&self) -> u64 {
        u64::try_from(self.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let held = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(into.len())?))
            .ok_or(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: ObjectBytes::length(self),
            })?;
        into.copy_from_slice(held);
        Ok(())
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        Some(self)
    }
}

impl<T: ObjectBytes + ?Sized> ObjectBytes for &T {
    fn length(&self) -> u64 {
        T::length(self)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        T::read_at(self, offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        T::read_again_at(self, offset, into)
    }

    fn pieces_a_read_crosses(&self, offset: u64, length: u64) -> u64 {
        T::pieces_a_read_crosses(self, offset, length)
    }

    fn bytes_held_to_join_it(&self) -> u64 {
        T::bytes_held_to_join_it(self)
    }

    fn start_over(&self) {
        T::start_over(self);
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        T::bytes_in_memory(self)
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        T::as_stated_when_opened(self)
    }
}

impl ObjectBytes for ScannedFile {
    fn length(&self) -> u64 {
        ScannedFile::length(self)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        ScannedFile::read_at(self, offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        ScannedFile::read_again_at(self, offset, into)
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        ScannedFile::as_stated_when_opened(self)
    }
}

pub const LARGEST_STREAM_HELD: u64 = 16 * 1024 * 1024;

enum Content {
    File {
        file: File,
        opened_as: FileState,
        ends_as_stated: Cell<bool>,
    },
    HeldStream(Vec<u8>),
}

pub struct ScannedFile {
    content: Content,
    length: u64,
    remaining_allowance: Cell<u64>,
    allowance: u64,
    bytes_read_again: Cell<u64>,
}

impl ScannedFile {
    pub fn open(path: &Path, allowance: u64) -> Result<Self, InputError> {
        let unopenable = |reason| InputError::Unopenable {
            path: path.to_path_buf(),
            reason,
        };
        let file = File::open(path).map_err(unopenable)?;
        Self::from_open(file, path, allowance)
    }

    pub fn from_walk(opened: OpenedFile, allowance: u64) -> Result<Self, InputError> {
        Self::from_open(opened.file, &opened.path, allowance)
    }

    pub fn from_opened_regular_file(
        descriptor: OwnedFd,
        path: &Path,
        allowance: u64,
    ) -> Result<Self, InputError> {
        let file = File::from(descriptor);
        let metadata = file.metadata().map_err(|reason| InputError::Unopenable {
            path: path.to_path_buf(),
            reason,
        })?;
        if !metadata.is_file() {
            return Err(InputError::NotARegularFile {
                path: path.to_path_buf(),
            });
        }
        Self::from_open(file, path, allowance)
    }

    pub fn from_stream(
        stream: &mut dyn Read,
        allowance: u64,
        passes_the_file_size_at: Option<u64>,
    ) -> Result<Self, InputError> {
        let held = held_stream(
            stream,
            LARGEST_STREAM_HELD,
            passes_the_file_size_at,
            allowance,
        )?;
        let length = u64::try_from(held.len()).unwrap_or(u64::MAX);
        Ok(Self {
            content: Content::HeldStream(held),
            length,
            remaining_allowance: Cell::new(allowance),
            allowance,
            bytes_read_again: Cell::new(0),
        })
    }

    pub fn from_announced_stream(
        stream: &mut dyn Read,
        announced: u64,
        allowance: u64,
        passes_the_file_size_at: Option<u64>,
    ) -> Result<Self, InputError> {
        if passes_the_file_size_at.is_some_and(|passes_at| announced >= passes_at)
            || announced > LARGEST_STREAM_HELD
        {
            return Err(InputError::StreamTooLarge {
                largest: LARGEST_STREAM_HELD,
                length_read: announced,
            });
        }
        let held = exactly_the_announced_bytes(stream, announced)?;
        Ok(Self {
            content: Content::HeldStream(held),
            length: announced,
            remaining_allowance: Cell::new(allowance),
            allowance,
            bytes_read_again: Cell::new(0),
        })
    }

    fn from_open(mut file: File, path: &Path, allowance: u64) -> Result<Self, InputError> {
        let unopenable = |reason| InputError::Unopenable {
            path: path.to_path_buf(),
            reason,
        };
        let metadata = file.metadata().map_err(unopenable)?;
        if metadata.is_dir() {
            return Err(InputError::Directory {
                path: path.to_path_buf(),
            });
        }
        let (content, length) = if metadata.is_file() {
            let opened_as = FileState::of(&metadata);
            let content = Content::File {
                file,
                opened_as,
                ends_as_stated: Cell::new(false),
            };
            (content, metadata.len())
        } else {
            let largest = allowance.min(LARGEST_STREAM_HELD);
            let held = held_stream(&mut file, largest, None, 0)?;
            let length = u64::try_from(held.len()).unwrap_or(u64::MAX);
            (Content::HeldStream(held), length)
        };
        Ok(Self {
            content,
            length,
            remaining_allowance: Cell::new(allowance),
            allowance,
            bytes_read_again: Cell::new(0),
        })
    }

    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.allowance
            .saturating_sub(self.remaining_allowance.get())
    }

    #[inline(never)]
    pub fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = self.within_the_length(offset, into.len())?;
        let remaining = self.remaining_allowance.get().checked_sub(wanted).ok_or(
            InputError::AllowanceSpent {
                allowance: self.allowance,
            },
        )?;
        self.remaining_allowance.set(remaining);
        self.read_content(offset, into)
    }

    #[inline(never)]
    pub fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = self.within_the_length(offset, into.len())?;
        self.bytes_read_again
            .set(self.bytes_read_again.get().saturating_add(wanted));
        self.read_content(offset, into)
    }

    #[must_use]
    pub fn bytes_read_again(&self) -> u64 {
        self.bytes_read_again.get()
    }

    pub fn as_stated_when_opened(&self) -> Result<(), InputError> {
        let Content::File {
            file,
            opened_as,
            ends_as_stated,
        } = &self.content
        else {
            return Ok(());
        };
        let ends = opened_as.still_so_once(
            || Ok(ends_as_stated.get() || self.gives_no_byte_past_its_length(file)?),
            file,
        )?;
        ends_as_stated.set(ends);
        if ends {
            Ok(())
        } else {
            Err(InputError::LongerThanStated {
                stated: self.length,
            })
        }
    }

    fn gives_no_byte_past_its_length(&self, file: &File) -> Result<bool, InputError> {
        read_through_interruptions(file, self.length, &mut [0])
            .map(|read| read == 0)
            .map_err(|reason| InputError::StateUnreadable { reason })
    }

    fn within_the_length(&self, offset: u64, wanted: usize) -> Result<u64, InputError> {
        let wanted = u64::try_from(wanted).unwrap_or(u64::MAX);
        offset
            .checked_add(wanted)
            .filter(|end| *end <= self.length)
            .ok_or(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            })?;
        Ok(wanted)
    }

    fn read_content(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let file = match &self.content {
            Content::File { file, .. } => file,
            Content::HeldStream(held) => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let held = held.get(start..start.saturating_add(into.len())).ok_or(
                    InputError::BeyondTheEnd {
                        offset,
                        wanted,
                        length: self.length,
                    },
                )?;
                into.copy_from_slice(held);
                return Ok(());
            }
        };
        let mut filled = 0usize;
        while let Some(unfilled) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let position = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
            match read_through_interruptions(file, position, unfilled) {
                Ok(0) => {
                    return Err(InputError::ChangedWhileScanned(
                        FileChange::EndedBeforeItsLength {
                            length_when_opened: self.length,
                            ended_at: position,
                        },
                    ));
                }
                Ok(read) => filled = filled.saturating_add(read),
                Err(reason) => {
                    return Err(InputError::Unreadable {
                        offset: position,
                        reason,
                    });
                }
            }
        }
        Ok(())
    }
}

fn read_through_interruptions(file: &File, position: u64, into: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read_at(into, position) {
            Err(reason) if reason.kind() == io::ErrorKind::Interrupted => {}
            read => return read,
        }
    }
}

fn held_stream(
    stream: &mut dyn Read,
    largest: u64,
    passes_the_file_size_at: Option<u64>,
    allowance_past_the_hold: u64,
) -> Result<Vec<u8>, InputError> {
    let mut chunk = vec![0_u8; STREAM_READ_CHUNK];
    let mut held = Vec::new();
    let past_the_hold = largest.saturating_add(1);
    let held_up_to =
        passes_the_file_size_at.map_or(past_the_hold, |passes_at| passes_at.min(past_the_hold));
    loop {
        let held_length = length_of(&held);
        if held_length >= held_up_to {
            break;
        }
        let read = read_some(
            stream,
            held_up_to.saturating_sub(held_length),
            &mut chunk,
            held_length,
        )?;
        if read.is_empty() {
            return Ok(held);
        }
        held.extend_from_slice(read);
    }
    let held_length = length_of(&held);
    let Some(passes_at) = passes_the_file_size_at else {
        return Err(InputError::StreamTooLarge {
            largest,
            length_read: held_length,
        });
    };
    let count_up_to = passes_at.min(
        held_length
            .saturating_add(allowance_past_the_hold)
            .saturating_add(1),
    );
    let mut length_read = held_length;
    while length_read < count_up_to {
        let read = read_some(
            stream,
            count_up_to.saturating_sub(length_read),
            &mut chunk,
            length_read,
        )?;
        if read.is_empty() {
            break;
        }
        length_read = length_read.saturating_add(length_of(read));
    }
    if length_read < passes_at && length_read.saturating_sub(held_length) > allowance_past_the_hold
    {
        return Err(InputError::AllowanceSpent {
            allowance: allowance_past_the_hold,
        });
    }
    Err(InputError::StreamTooLarge {
        largest,
        length_read,
    })
}

fn exactly_the_announced_bytes(
    stream: &mut dyn Read,
    announced: u64,
) -> Result<Vec<u8>, InputError> {
    let mut chunk = vec![0_u8; STREAM_READ_CHUNK];
    let mut held = Vec::new();
    while length_of(&held) < announced {
        let arrived = length_of(&held);
        let read = read_some(
            stream,
            announced.saturating_sub(arrived),
            &mut chunk,
            arrived,
        )?;
        if read.is_empty() {
            return Err(InputError::StreamCutShort { announced, arrived });
        }
        held.extend_from_slice(read);
    }
    let past_the_announced_length = read_some(stream, 1, &mut chunk, announced)?;
    if !past_the_announced_length.is_empty() {
        return Err(InputError::StreamLongerThanAnnounced { announced });
    }
    Ok(held)
}

pub struct StandardInput(File);

pub fn standard_input() -> io::Result<StandardInput> {
    let file = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    if is_the_null_device(&file.metadata()?)? {
        return Err(io::Error::other(
            "standard input is the null device, which the process is given in place of a standard input that is closed or a file open only for writing",
        ));
    }
    Ok(StandardInput(file))
}

fn is_the_null_device(metadata: &Metadata) -> io::Result<bool> {
    if !metadata.file_type().is_char_device() {
        return Ok(false);
    }
    Ok(std::fs::metadata(NULL_DEVICE)?.rdev() == metadata.rdev())
}

const NULL_DEVICE: &str = "/dev/null";

impl Read for StandardInput {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.0.read(into)
    }
}

const STREAM_READ_CHUNK: usize = 64 * 1024;
const MOST_INTERRUPTED_READS_IN_A_ROW: u32 = 64;

fn read_some<'chunk>(
    stream: &mut dyn Read,
    at_most: u64,
    chunk: &'chunk mut [u8],
    offset: u64,
) -> Result<&'chunk [u8], InputError> {
    let wanted = usize::try_from(at_most).map_or(chunk.len(), |at_most| at_most.min(chunk.len()));
    let Some(into) = chunk.get_mut(..wanted) else {
        return Err(unreadable_at(offset, "the read was given no room"));
    };
    read_into(stream, into, offset)
}

fn read_into<'into>(
    stream: &mut dyn Read,
    into: &'into mut [u8],
    offset: u64,
) -> Result<&'into [u8], InputError> {
    let mut interrupted = 0;
    loop {
        match stream.read(into) {
            Ok(read) => {
                let into: &'into [u8] = into;
                return into.get(..read).ok_or_else(|| {
                    unreadable_at(
                        offset,
                        "the stream reported more bytes than it was given room for",
                    )
                });
            }
            Err(reason)
                if reason.kind() == io::ErrorKind::Interrupted
                    && interrupted < MOST_INTERRUPTED_READS_IN_A_ROW =>
            {
                interrupted = interrupted.saturating_add(1);
            }
            Err(reason) => return Err(InputError::Unreadable { offset, reason }),
        }
    }
}

fn unreadable_at(offset: u64, what: &str) -> InputError {
    InputError::Unreadable {
        offset,
        reason: io::Error::other(what.to_owned()),
    }
}

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use std::cell::Cell;
    use std::io::{self, Read, Write as _};
    use std::path::Path;

    use super::{
        Content, FileChange, FileState, InputError, MOST_INTERRUPTED_READS_IN_A_ROW,
        PartOfTheFileState, STREAM_READ_CHUNK, ScannedFile, exactly_the_announced_bytes,
        held_stream,
    };

    fn stating(name: &str, contents: &[u8], stated: u64) -> ScannedFile {
        let directory = std::env::temp_dir().join(format!("debar-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("scanned");
        std::fs::write(&path, contents).unwrap();
        let mut file = ScannedFile::open(&path, u64::MAX).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        if let Content::File {
            file, opened_as, ..
        } = &mut file.content
        {
            *opened_as = FileState::of(&file.metadata().unwrap());
        }
        file.length = stated;
        file
    }

    #[test]
    fn a_file_giving_a_byte_past_the_size_it_stated_is_longer_than_stated_whatever_that_size() {
        for stated in [0, 1, 9] {
            let file = stating("longer-than-stated", b"0123456789", stated);
            for _ in 0..2 {
                assert!(
                    matches!(
                        file.as_stated_when_opened(),
                        Err(InputError::LongerThanStated { stated: named }) if named == stated
                    ),
                    "{stated}"
                );
            }
        }
        let exact = stating("as-long-as-stated", b"0123456789", 10);
        assert!(exact.as_stated_when_opened().is_ok());
        assert_eq!(exact.bytes_read(), 0);
        assert!(stating("empty", b"", 0).as_stated_when_opened().is_ok());
    }

    #[test]
    fn a_file_that_grew_is_changed_and_not_longer_than_stated() {
        let path = std::env::temp_dir().join(format!("debar-grew-{}", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        let opened = ScannedFile::open(Path::new(&path), u64::MAX).unwrap();
        std::fs::File::options()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"more")
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            opened.as_stated_when_opened(),
            Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
                PartOfTheFileState::Size
            )))
        ));
    }

    #[test]
    fn a_file_that_grows_after_its_end_was_read_is_changed_and_not_as_stated() {
        let path = std::env::temp_dir().join(format!("debar-grows-{}", std::process::id()));
        std::fs::write(&path, b"").unwrap();
        let opened = ScannedFile::open(&path, u64::MAX).unwrap();
        let Content::File {
            file, opened_as, ..
        } = &opened.content
        else {
            panic!("a regular file is not held as a stream");
        };
        let ends_then_grows = || {
            let ends = opened.gives_no_byte_past_its_length(file)?;
            std::fs::write(&path, b"more").unwrap();
            Ok(ends)
        };

        let judged = opened_as.still_so_once(ends_then_grows, file);

        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            judged,
            Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
                PartOfTheFileState::Size
            )))
        ));
    }

    const HOLD: u64 = 2 * 64 * 1024 + 1000;

    #[test]
    fn the_hold_these_tests_use_spans_several_read_chunks() {
        assert!(HOLD > 2 * u64::try_from(STREAM_READ_CHUNK).unwrap());
    }

    struct Endless<'counted> {
        bytes_read: &'counted Cell<u64>,
    }

    impl Read for Endless<'_> {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            into.fill(b'.');
            self.bytes_read
                .set(self.bytes_read.get() + u64::try_from(into.len()).unwrap());
            Ok(into.len())
        }
    }

    struct FailingAfter {
        remaining: u64,
        failure: io::ErrorKind,
        calls: u32,
        at_most_per_read: usize,
    }

    impl Read for FailingAfter {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.remaining == 0 {
                return Err(io::Error::from(self.failure));
            }
            let read = into
                .len()
                .min(self.at_most_per_read)
                .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
            self.remaining -= u64::try_from(read).unwrap();
            Ok(read)
        }
    }

    fn failing_after(bytes: u64, failure: io::ErrorKind) -> FailingAfter {
        FailingAfter {
            remaining: bytes,
            failure,
            calls: 0,
            at_most_per_read: usize::MAX,
        }
    }

    #[test]
    fn a_stream_that_never_ends_is_read_no_further_past_the_hold_than_its_read_allowance() {
        let bytes_read = Cell::new(0);
        let allowance = 4096;

        let held = held_stream(
            &mut Endless {
                bytes_read: &bytes_read,
            },
            HOLD,
            Some(u64::MAX),
            allowance,
        );

        assert!(
            matches!(held, Err(InputError::AllowanceSpent { allowance: spent }) if spent == allowance)
        );
        assert!(
            bytes_read.get() <= HOLD + 1 + allowance + 1,
            "{}",
            bytes_read.get()
        );
    }

    #[test]
    fn a_stream_counted_to_the_largest_count_with_the_largest_allowance_reports_its_length() {
        let mut stream = io::repeat(b'.').take(HOLD + 5);

        let held = held_stream(&mut stream, HOLD, Some(u64::MAX), u64::MAX);

        assert!(
            matches!(held, Err(InputError::StreamTooLarge { length_read, .. }) if length_read == HOLD + 5)
        );
    }

    #[test]
    fn a_stream_read_in_short_pieces_past_the_hold_is_counted_whole() {
        let mut stream = FailingAfter {
            at_most_per_read: 7,
            ..failing_after(HOLD + 100, io::ErrorKind::UnexpectedEof)
        };

        let held = held_stream(&mut stream, HOLD, Some(HOLD + 51), u64::MAX);

        assert!(
            matches!(held, Err(InputError::StreamTooLarge { length_read, .. }) if length_read == HOLD + 51)
        );
    }

    #[test]
    fn a_read_failing_past_the_hold_is_unreadable_where_it_failed_never_an_end() {
        let mut stream = failing_after(HOLD + 101, io::ErrorKind::ConnectionReset);

        let held = held_stream(&mut stream, HOLD, Some(u64::MAX), u64::MAX);

        assert!(matches!(held, Err(InputError::Unreadable { offset, .. }) if offset == HOLD + 101));
    }

    #[test]
    fn a_stream_interrupted_without_end_is_unreadable_after_a_bounded_number_of_tries() {
        let mut stream = failing_after(0, io::ErrorKind::Interrupted);

        let held = held_stream(&mut stream, HOLD, Some(u64::MAX), u64::MAX);

        assert!(matches!(
            held,
            Err(InputError::Unreadable { offset: 0, .. })
        ));
        assert_eq!(stream.calls, MOST_INTERRUPTED_READS_IN_A_ROW + 1);
    }

    #[test]
    fn a_stream_that_would_block_is_unreadable_at_once() {
        let mut stream = failing_after(10, io::ErrorKind::WouldBlock);

        let held = held_stream(&mut stream, HOLD, Some(u64::MAX), u64::MAX);

        assert!(matches!(
            held,
            Err(InputError::Unreadable { offset: 10, .. })
        ));
        assert_eq!(stream.calls, 2);
    }

    #[test]
    fn a_stream_reporting_more_bytes_than_it_was_given_room_for_is_unreadable() {
        struct Overstating;
        impl Read for Overstating {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                Ok(into.len() + 1)
            }
        }

        let held = held_stream(&mut Overstating, HOLD, Some(u64::MAX), u64::MAX);

        assert!(matches!(
            held,
            Err(InputError::Unreadable { offset: 0, .. })
        ));
    }

    #[test]
    fn a_count_is_checked_against_the_slice_handed_to_the_reader_not_its_chunk() {
        struct OneMore;
        impl Read for OneMore {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                Ok(if into.len() == 1 { 2 } else { into.len() })
            }
        }

        let held = held_stream(&mut OneMore, HOLD, Some(1), u64::MAX);

        assert!(matches!(
            held,
            Err(InputError::Unreadable { offset: 0, .. })
        ));
    }

    #[test]
    fn a_stream_passing_its_file_size_is_read_no_further_whatever_follows() {
        let mut within_the_hold = failing_after(10, io::ErrorKind::ConnectionReset);
        let mut past_the_hold = failing_after(HOLD + 10, io::ErrorKind::ConnectionReset);

        let held_within = held_stream(&mut within_the_hold, HOLD, Some(5), u64::MAX);
        let held_past = held_stream(&mut past_the_hold, HOLD, Some(HOLD + 5), u64::MAX);

        assert!(
            matches!(
                held_within,
                Err(InputError::StreamTooLarge { length_read: 5, .. })
            ),
            "{:?}",
            held_within.err()
        );
        assert!(
            matches!(held_past, Err(InputError::StreamTooLarge { length_read, .. }) if length_read == HOLD + 5),
            "{:?}",
            held_past.err()
        );
    }

    #[test]
    fn a_stream_with_no_file_size_is_read_no_further_than_its_hold() {
        let bytes_read = Cell::new(0);

        let held = held_stream(
            &mut Endless {
                bytes_read: &bytes_read,
            },
            HOLD,
            None,
            u64::MAX,
        );

        assert!(
            matches!(held, Err(InputError::StreamTooLarge { length_read, .. }) if length_read == HOLD + 1)
        );
        assert!(bytes_read.get() <= HOLD + 1, "{}", bytes_read.get());
    }

    struct InterruptedBeforeEveryRead<'bytes> {
        left: &'bytes [u8],
        interrupted: bool,
    }

    impl Read for InterruptedBeforeEveryRead<'_> {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let one = into.len().min(1);
            self.left.read(&mut into[..one])
        }
    }

    #[test]
    fn an_announced_stream_of_exactly_its_length_is_held_whole() {
        let held = exactly_the_announced_bytes(&mut &b"announced"[..], 9);
        assert_eq!(held.unwrap(), b"announced");
    }

    #[test]
    fn an_announced_stream_ending_early_is_cut_short_where_it_ended() {
        let held = exactly_the_announced_bytes(&mut &b"abc"[..], 5);
        assert!(
            matches!(
                held,
                Err(InputError::StreamCutShort {
                    announced: 5,
                    arrived: 3
                })
            ),
            "{held:?}"
        );
    }

    #[test]
    fn an_announced_stream_with_bytes_after_its_length_is_longer_than_announced() {
        let held = exactly_the_announced_bytes(&mut &b"abcdef"[..], 3);
        assert!(
            matches!(
                held,
                Err(InputError::StreamLongerThanAnnounced { announced: 3 })
            ),
            "{held:?}"
        );
    }

    #[test]
    fn an_announced_stream_is_read_whole_through_interrupted_reads() {
        let mut stream = InterruptedBeforeEveryRead {
            left: b"interrupted",
            interrupted: false,
        };
        let held = exactly_the_announced_bytes(&mut stream, 11);
        assert_eq!(held.unwrap(), b"interrupted");
    }

    #[test]
    fn an_announced_stream_failing_to_read_is_unreadable_where_it_failed() {
        let mut stream = failing_after(2, io::ErrorKind::ConnectionReset);
        let held = exactly_the_announced_bytes(&mut stream, 10);
        assert!(
            matches!(held, Err(InputError::Unreadable { offset: 2, ref reason }) if reason.kind() == io::ErrorKind::ConnectionReset),
            "{held:?}"
        );
    }
}
