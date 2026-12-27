use std::fmt::Write as _;
use std::io::{self, Write as _};

use lzma_rust2::{LzmaOptions, LzmaWriter};

const MAGIC: &[u8] = b"xar!";
const VERSION: u16 = 1;
const SHA1: u32 = 1;
pub const HEADER_BYTES: u16 = 28;
const LZMA_PRESET: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Stored,
    Zlib,
    LzmaAlone,
    Bzip2,
    Xz,
}

impl Method {
    pub const ALL: [Self; 5] = [
        Self::Stored,
        Self::Zlib,
        Self::LzmaAlone,
        Self::Bzip2,
        Self::Xz,
    ];

    #[must_use]
    pub const fn style(self) -> &'static str {
        match self {
            Self::Stored => "application/octet-stream",
            Self::Zlib => "application/x-gzip",
            Self::LzmaAlone => "application/x-lzma",
            Self::Bzip2 => "application/x-bzip2",
            Self::Xz => "application/x-xz",
        }
    }

    pub fn packed(self, contents: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Stored => Ok(contents.to_vec()),
            Self::Zlib => zlib(contents),
            Self::LzmaAlone => lzma_alone(contents),
            Self::Bzip2 => Ok(crate::bzip2_files::bzip2_file(contents)),
            Self::Xz => {
                crate::xz_files::compressed_xz_file(contents, crate::xz_files::Check::Crc32)
            }
        }
    }
}

pub fn zlib(contents: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents)?;
    encoder.finish()
}

pub fn zlib_stored(contents: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
    encoder.write_all(contents)?;
    encoder.finish()
}

fn lzma_alone(contents: &[u8]) -> io::Result<Vec<u8>> {
    let mut writer = LzmaWriter::new_use_header(
        Vec::new(),
        &LzmaOptions::with_preset(LZMA_PRESET),
        Some(u64::try_from(contents.len()).unwrap_or(u64::MAX)),
    )?;
    writer.write_all(contents)?;
    writer.finish()
}

#[derive(Debug, Clone, Copy)]
pub struct Place {
    pub offset: usize,
    pub length: usize,
    pub size: usize,
}

#[must_use]
pub fn data(element: &str, place: Place, style: &str) -> String {
    let Place {
        offset,
        length,
        size,
    } = place;
    format!(
        "<{element}><length>{length}</length><offset>{offset}</offset><size>{size}</size>\
         <encoding style=\"{style}\"/></{element}>"
    )
}

#[must_use]
pub fn file(name: &str, inner: &str) -> String {
    format!("<file id=\"1\"><name>{name}</name><type>file</type>{inner}</file>")
}

#[must_use]
pub fn table_of_contents(files: &str) -> Vec<u8> {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar><toc>{files}</toc></xar>")
        .into_bytes()
}

#[must_use]
pub fn archive_around(packed_table: &[u8], unpacked_length: usize, heap: &[u8]) -> Vec<u8> {
    let long = |length: usize| u64::try_from(length).unwrap_or(u64::MAX).to_be_bytes();
    [
        MAGIC,
        &HEADER_BYTES.to_be_bytes(),
        &VERSION.to_be_bytes(),
        &long(packed_table.len()),
        &long(unpacked_length),
        &SHA1.to_be_bytes(),
        packed_table,
        heap,
    ]
    .concat()
}

pub fn archive(table: &[u8], heap: &[u8]) -> io::Result<Vec<u8>> {
    Ok(archive_around(&zlib(table)?, table.len(), heap))
}

#[derive(Debug, Default)]
pub struct Members {
    pub files: String,
    pub heap: Vec<u8>,
}

impl Members {
    pub fn add(&mut self, method: Method, contents: &[u8]) -> io::Result<()> {
        let packed = method.packed(contents)?;
        let place = Place {
            offset: self.heap.len(),
            length: packed.len(),
            size: contents.len(),
        };
        let _ = write!(
            self.files,
            "{}",
            file("a file", &data("data", place, method.style()))
        );
        self.heap.extend_from_slice(&packed);
        Ok(())
    }

    pub fn holding(members: &[(Method, &[u8])]) -> io::Result<Self> {
        let mut all = Self::default();
        for (method, contents) in members {
            all.add(*method, contents)?;
        }
        Ok(all)
    }

    pub fn archive(&self) -> io::Result<Vec<u8>> {
        archive(&table_of_contents(&self.files), &self.heap)
    }
}
