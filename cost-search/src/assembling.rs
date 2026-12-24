use acceptance::cabinet::{self, cabinet};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::seven_zip_archive::{self, seven_zip_archive};
use acceptance::tar_archive::{self, tar_archive};
use acceptance::zip_archive::{self, zip_archive};

use crate::cpio_archive::{self, Variant, cpio_archive};
use crate::help_file_of_chunks::help_file_of_chunks;
use crate::help_file_of_intervals::help_file_of_intervals;
use crate::help_file_of_pages::{PagesKept, help_file_of_pages};
use crate::rar_archive::{self, Format, rar_archive};

const PATH_SEPARATOR: char = '/';
const DEEPEST_STORAGE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePart {
    pub name: Vec<u8>,
    pub contents: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Assembly {
    OneFile,
    ZipStored,
    ZipDeflated,
    Tar,
    Cpio,
    Cabinet,
    CabinetDeflated,
    SevenZipStored,
    SevenZipSolid,
    Rar4,
    Rar5,
    Ole2,
    HelpFile,
    HelpFileStored,
    HelpFileOfIntervals,
    HelpFileOfDirectoryChunks,
    SignaturesAndAnObject,
}

pub const EVERY_ASSEMBLY: [Assembly; 17] = [
    Assembly::OneFile,
    Assembly::ZipStored,
    Assembly::ZipDeflated,
    Assembly::Tar,
    Assembly::Cpio,
    Assembly::Cabinet,
    Assembly::CabinetDeflated,
    Assembly::SevenZipStored,
    Assembly::SevenZipSolid,
    Assembly::Rar4,
    Assembly::Rar5,
    Assembly::Ole2,
    Assembly::HelpFile,
    Assembly::HelpFileStored,
    Assembly::HelpFileOfIntervals,
    Assembly::HelpFileOfDirectoryChunks,
    Assembly::SignaturesAndAnObject,
];

impl Assembly {
    #[must_use]
    pub const fn decodes_far_more_than_is_written(self) -> bool {
        matches!(self, Self::HelpFileOfIntervals)
    }

    #[must_use]
    pub fn file(self, parts: &[FilePart]) -> Vec<u8> {
        match self {
            Self::OneFile | Self::SignaturesAndAnObject => parts
                .iter()
                .flat_map(|part| part.contents.iter().copied())
                .collect(),
            Self::ZipStored => zip(parts, zip_archive::Member::stored),
            Self::ZipDeflated => zip(parts, zip_archive::Member::deflated),
            Self::Tar => tar_archive(
                &parts
                    .iter()
                    .map(|part| tar_archive::Entry::file(&text(&part.name), &part.contents))
                    .collect::<Vec<_>>(),
            ),
            Self::Cpio => cpio_archive(
                Variant::Newc,
                &parts
                    .iter()
                    .map(|part| cpio_archive::Entry::file(&text(&part.name), &part.contents))
                    .chain([cpio_archive::Entry::trailer()])
                    .collect::<Vec<_>>(),
            ),
            Self::Cabinet => cabinet_of(parts, cabinet::Compression::Stored),
            Self::CabinetDeflated => cabinet_of(parts, cabinet::Compression::Mszip),
            Self::SevenZipStored => seven_zip(parts, seven_zip_archive::Method::Copy),
            Self::SevenZipSolid => seven_zip(parts, seven_zip_archive::Method::Lzma2),
            Self::Rar4 => rar(parts, Format::Rar4),
            Self::Rar5 => rar(parts, Format::Rar5),
            Self::Ole2 => ole2_document(&nodes(parts)),
            Self::HelpFile => help_file_of_pages(parts, PagesKept::Compressed),
            Self::HelpFileStored => help_file_of_pages(parts, PagesKept::Stored),
            Self::HelpFileOfIntervals => help_file_of_intervals(parts),
            Self::HelpFileOfDirectoryChunks => help_file_of_chunks(parts),
        }
    }
}

fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

fn zip(parts: &[FilePart], member: fn(&str, &[u8]) -> zip_archive::Member) -> Vec<u8> {
    zip_archive(
        &parts
            .iter()
            .map(|part| member(&text(&part.name), &part.contents))
            .collect::<Vec<_>>(),
    )
}

fn cabinet_of(parts: &[FilePart], compression: cabinet::Compression) -> Vec<u8> {
    let files = parts
        .iter()
        .map(|part| cabinet::File::new(&text(&part.name), &part.contents))
        .collect();
    cabinet(&[cabinet::Folder::of(compression, files)]).unwrap_or_default()
}

fn seven_zip(parts: &[FilePart], method: seven_zip_archive::Method) -> Vec<u8> {
    let entries = parts
        .iter()
        .map(|part| {
            if part.contents.is_empty() {
                seven_zip_archive::Entry::empty_file(&text(&part.name))
            } else {
                seven_zip_archive::Entry::file(&text(&part.name), &part.contents, 0)
            }
        })
        .collect();
    let archive =
        seven_zip_archive::Archive::new(&[seven_zip_archive::Folder::of(method)], entries);
    seven_zip_archive(&archive).map_or_default(|written| written.bytes)
}

fn rar(parts: &[FilePart], format: Format) -> Vec<u8> {
    rar_archive(
        format,
        &parts
            .iter()
            .map(|part| rar_archive::Entry::named(&part.name, &part.contents))
            .collect::<Vec<_>>(),
    )
}

fn nodes(parts: &[FilePart]) -> Vec<Node> {
    let mut roots = Vec::new();
    for part in parts {
        let name = text(&part.name);
        let steps: Vec<&str> = name.splitn(DEEPEST_STORAGE, PATH_SEPARATOR).collect();
        place(&mut roots, &steps, &part.contents);
    }
    roots
}

fn place(among: &mut Vec<Node>, steps: &[&str], contents: &[u8]) {
    match steps {
        [] => {}
        [stream] => among.push(Node::stream(stream, contents)),
        [storage, below @ ..] => {
            if let Some(Node::Storage { name, children }) = among.last_mut()
                && name == storage
            {
                place(children, below, contents);
            } else {
                let mut children = Vec::new();
                place(&mut children, below, contents);
                among.push(Node::storage(storage, children));
            }
        }
    }
}
