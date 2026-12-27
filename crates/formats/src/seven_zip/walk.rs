use debar_matching::SevenZipHeaderWork;

use crate::seven_zip::archive_header::{ArchiveHeader, StreamsOfFolders};
use crate::seven_zip::header_meter::HeaderMeter;
use crate::seven_zip::header_reader::{Bits, ChecksPassed, Unread};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRecord {
    pub index: u32,
    pub content: Content,
    pub place: Option<FolderPlace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    Directory,
    EmptyFile,
    Stream {
        size: u64,
        size_recorded: bool,
        check: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderPlace {
    pub folder: u32,
    pub offset: u64,
}

impl FileRecord {
    pub const fn size(&self) -> u64 {
        match self.content {
            Content::Stream { size, .. } => size,
            Content::Directory | Content::EmptyFile => 0,
        }
    }

    pub const fn size_recorded(&self) -> bool {
        match self.content {
            Content::Stream { size_recorded, .. } => size_recorded,
            Content::Directory | Content::EmptyFile => true,
        }
    }

    pub const fn check(&self) -> Option<u32> {
        match self.content {
            Content::Stream { check, .. } => check,
            Content::Directory | Content::EmptyFile => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Walk {
    meter: HeaderMeter,
    checks_passed: ChecksPassed,
    index: u32,
    stream_index: u32,
    empty_stream_index: u32,
    folder: u32,
    stream_in_folder: u32,
    offset_in_folder: u64,
}

impl Walk {
    pub fn paid_through(meter: HeaderMeter) -> Self {
        Self {
            meter,
            checks_passed: ChecksPassed::default(),
            index: 0,
            stream_index: 0,
            empty_stream_index: 0,
            folder: 0,
            stream_in_folder: 0,
            offset_in_folder: 0,
        }
    }

    pub fn take_every_file(
        mut self,
        header: &ArchiveHeader,
        streams_of_folders: &mut StreamsOfFolders,
    ) -> Result<(), Unread> {
        while let Some(file) = self.next_file(header)? {
            if matches!(file.content, Content::Stream { .. }) {
                streams_of_folders.taken();
            }
        }
        Ok(())
    }

    pub fn next_file(&mut self, header: &ArchiveHeader) -> Result<Option<FileRecord>, Unread> {
        let index = self.index;
        if index >= header.files.count {
            return Ok(None);
        }
        self.meter.pay(SevenZipHeaderWork::FileWalked)?;
        self.index = index.saturating_add(1);
        let content = self.content_of(header, index)?;
        let place = self.place_of(header, &content)?;
        Ok(Some(FileRecord {
            index,
            content,
            place,
        }))
    }

    fn content_of(&mut self, header: &ArchiveHeader, index: u32) -> Result<Content, Unread> {
        let files = &header.files;
        let has_stream = !flag(files.empty_streams.as_ref(), index);
        if has_stream {
            let streams = header
                .streams
                .unpack_streams
                .as_ref()
                .filter(|streams| streams.count != 0)
                .ok_or(Unread::Damaged)?;
            if self.stream_index >= streams.count {
                return Err(Unread::Damaged);
            }
            let size = streams.size(self.stream_index);
            let content = Content::Stream {
                size: size.unwrap_or(0),
                size_recorded: size.is_some() && streams.sizes_listed,
                check: streams.next_check_if_of(self.stream_index, &mut self.checks_passed),
            };
            self.stream_index = self.stream_index.saturating_add(1);
            return Ok(content);
        }
        let empty_file = files.empty_files.is_some()
            && flag(files.empty_files.as_ref(), self.empty_stream_index);
        self.empty_stream_index = self.empty_stream_index.saturating_add(1);
        Ok(if empty_file {
            Content::EmptyFile
        } else {
            Content::Directory
        })
    }

    fn place_of(
        &mut self,
        header: &ArchiveHeader,
        content: &Content,
    ) -> Result<Option<FolderPlace>, Unread> {
        let has_stream = matches!(content, Content::Stream { .. });
        if !has_stream && self.stream_in_folder == 0 {
            return Ok(None);
        }
        let folders = &header.streams.folders;
        if self.stream_in_folder == 0 {
            loop {
                let folder = folders.folder(self.folder).ok_or(Unread::Damaged)?;
                if folder.unpack_stream_count != 0 {
                    break;
                }
                self.meter
                    .pay(SevenZipHeaderWork::FoldersWalked { folders: 1 })?;
                self.folder = self.folder.saturating_add(1);
            }
            self.offset_in_folder = 0;
        }
        let place = FolderPlace {
            folder: self.folder,
            offset: self.offset_in_folder,
        };
        let size = match content {
            Content::Stream { size, .. } => *size,
            Content::Directory | Content::EmptyFile => 0,
        };
        self.offset_in_folder = self
            .offset_in_folder
            .saturating_add(size & u64::from(u32::MAX));
        if has_stream {
            self.stream_in_folder = self.stream_in_folder.saturating_add(1);
            let streams_of_the_folder = folders
                .folder(self.folder)
                .map_or(0, |folder| folder.unpack_stream_count);
            if self.stream_in_folder >= streams_of_the_folder {
                self.folder = self.folder.saturating_add(1);
                self.stream_in_folder = 0;
            }
        }
        Ok(Some(place))
    }
}

fn flag(flags: Option<&Bits>, index: u32) -> bool {
    flags.and_then(|flags| flags.get(index)).unwrap_or(false)
}
