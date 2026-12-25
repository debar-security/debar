use std::io::Write as _;

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, adc_run, apple_disk_image,
};
use acceptance::bzip2_files::bzip2_file;
use acceptance::cabinet::{self, cabinet};
use acceptance::lzfse_stream::{BlockKind, lzfse_stream};
use acceptance::nullsoft_installers;
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::seven_zip_archive::{self, seven_zip_archive};
use acceptance::tar_archive::{self, tar_archive};
use acceptance::xz_files::{Check, compressed_xz_file};
use acceptance::zip_archive::{self, zip_archive};
use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::alz_archive::{self, alz_archive};
use crate::arj_archive::{self, arj_archive};
use crate::cpio_archive::{self, Variant, cpio_archive};
use crate::egg_archive::{self, egg_archive, solid_egg_archive};
use crate::help_file_of_chunks::help_file_of_chunks;
use crate::help_file_of_intervals::help_file_of_intervals;
use crate::help_file_of_pages::{PagesKept, help_file_of_pages};
use crate::lha_archive::{self, lha_archive};
use crate::rar_archive::{self, Format, rar_archive};

const PATH_SEPARATOR: char = '/';
const DEEPEST_STORAGE: usize = 256;
const BYTES_IN_AN_LZFSE_BLOCK: usize = 40_000;
const HOLDINGS: [Holding; 6] = [
    Holding::Zlib,
    Holding::Bzip2,
    Holding::Lzfse,
    Holding::Lzma,
    Holding::Adc,
    Holding::Stored,
];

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
    Egg,
    EggSolid,
    Alz,
    LhaStored,
    LhaCompressed,
    ArjStored,
    ArjCompressed,
    Ole2,
    HelpFile,
    HelpFileStored,
    HelpFileOfIntervals,
    HelpFileOfDirectoryChunks,
    DiskImage,
    DiskImageOfOnePartition,
    NsisByBlocks,
    NsisSolidBzip2,
    NsisSolidLzma,
    SignaturesAndAnObject,
}

pub const EVERY_ASSEMBLY: [Assembly; 29] = [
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
    Assembly::Egg,
    Assembly::EggSolid,
    Assembly::Alz,
    Assembly::LhaStored,
    Assembly::LhaCompressed,
    Assembly::ArjStored,
    Assembly::ArjCompressed,
    Assembly::Ole2,
    Assembly::HelpFile,
    Assembly::HelpFileStored,
    Assembly::HelpFileOfIntervals,
    Assembly::HelpFileOfDirectoryChunks,
    Assembly::DiskImage,
    Assembly::DiskImageOfOnePartition,
    Assembly::NsisByBlocks,
    Assembly::NsisSolidBzip2,
    Assembly::NsisSolidLzma,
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
            Self::Egg => egg_archive(
                &parts
                    .iter()
                    .map(|part| egg_archive::Entry::deflated(&text(&part.name), &part.contents))
                    .collect::<Vec<_>>(),
            ),
            Self::EggSolid => solid_egg(parts),
            Self::Alz => alz_archive(
                &parts
                    .iter()
                    .map(|part| alz_archive::Entry::deflated(&text(&part.name), &part.contents))
                    .collect::<Vec<_>>(),
            ),
            Self::LhaStored => lha_archive(
                &parts
                    .iter()
                    .map(|part| lha_archive::Entry::stored(&text(&part.name), &part.contents))
                    .collect::<Vec<_>>(),
            ),
            Self::LhaCompressed => lha_archive(
                &parts
                    .iter()
                    .zip(["-lh5-", "-lh1-"].into_iter().cycle())
                    .map(|(part, method)| {
                        lha_archive::Entry::compressed(&text(&part.name), method, &part.contents)
                    })
                    .collect::<Vec<_>>(),
            ),
            Self::ArjStored => arj_archive(
                &parts
                    .iter()
                    .map(|part| arj_archive::Entry::stored(&text(&part.name), &part.contents))
                    .collect::<Vec<_>>(),
            ),
            Self::ArjCompressed => arj_archive(
                &parts
                    .iter()
                    .zip([1, 4].into_iter().cycle())
                    .map(|(part, method)| {
                        arj_archive::Entry::compressed(&text(&part.name), method, &part.contents)
                    })
                    .collect::<Vec<_>>(),
            ),
            Self::Rar4 => rar(parts, Format::Rar4),
            Self::Rar5 => rar(parts, Format::Rar5),
            Self::Ole2 => ole2_document(&nodes(parts)),
            Self::HelpFile => help_file_of_pages(parts, PagesKept::Compressed),
            Self::HelpFileStored => help_file_of_pages(parts, PagesKept::Stored),
            Self::HelpFileOfIntervals => help_file_of_intervals(parts),
            Self::HelpFileOfDirectoryChunks => help_file_of_chunks(parts),
            Self::DiskImage => disk_image(parts),
            Self::DiskImageOfOnePartition => disk_image_of_one_partition(parts),
            Self::NsisByBlocks => nullsoft_installers::installer(
                &contents(parts),
                nullsoft_installers::Method::Deflate,
            )
            .unwrap_or_default(),
            Self::NsisSolidBzip2 => solid_nsis(parts, nullsoft_installers::Method::Bzip2),
            Self::NsisSolidLzma => solid_nsis(parts, nullsoft_installers::Method::USUAL_LZMA),
        }
    }
}

fn contents(parts: &[FilePart]) -> Vec<&[u8]> {
    parts.iter().map(|part| part.contents.as_slice()).collect()
}

fn solid_nsis(parts: &[FilePart], method: nullsoft_installers::Method) -> Vec<u8> {
    nullsoft_installers::solid_installer(&contents(parts), method).unwrap_or_default()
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

fn disk_image(parts: &[FilePart]) -> Vec<u8> {
    let partitions = runs(parts)
        .map(|(name, holding, sectors, packed)| {
            Partition::named(&name)
                .followed_by(holding, sectors, packed)
                .terminated()
        })
        .collect();
    apple_disk_image(&DiskImage::of(partitions)).bytes
}

fn disk_image_of_one_partition(parts: &[FilePart]) -> Vec<u8> {
    let whole = runs(parts).fold(
        Partition::named("whole"),
        |partition, (_, holding, sectors, packed)| partition.followed_by(holding, sectors, packed),
    );
    apple_disk_image(&DiskImage::of(vec![whole.terminated()])).bytes
}

fn runs(parts: &[FilePart]) -> impl Iterator<Item = (String, Holding, usize, Vec<u8>)> {
    parts
        .iter()
        .zip(HOLDINGS.iter().cycle())
        .map(|(part, holding)| {
            let mut contents = part.contents.clone();
            contents.resize(contents.len().next_multiple_of(SECTOR), 0);
            let sectors = contents.len().div_euclid(SECTOR);
            let packed = match holding {
                Holding::Zlib => zlib(&contents),
                Holding::Bzip2 => bzip2_file(&contents),
                Holding::Lzfse => lzfse_stream(
                    &contents,
                    &[BlockKind::PackedWeights, BlockKind::Lzvn],
                    BYTES_IN_AN_LZFSE_BLOCK,
                ),
                Holding::Lzma => compressed_xz_file(&contents, Check::Crc32).unwrap_or_default(),
                Holding::Adc => adc_run(&contents),
                _ => contents,
            };
            (text(&part.name), *holding, sectors, packed)
        })
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(contents)
        .and_then(|()| encoder.finish())
        .unwrap_or_default()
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

fn solid_egg(parts: &[FilePart]) -> Vec<u8> {
    let named: Vec<(String, &[u8])> = parts
        .iter()
        .map(|part| (text(&part.name), part.contents.as_slice()))
        .collect();
    let files: Vec<(&str, &[u8])> = named
        .iter()
        .map(|(name, contents)| (name.as_str(), *contents))
        .collect();
    let run = parts
        .iter()
        .flat_map(|part| part.contents.iter().copied())
        .collect::<Vec<_>>();
    solid_egg_archive(&files, &[egg_archive::Block::deflated(&run)])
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
