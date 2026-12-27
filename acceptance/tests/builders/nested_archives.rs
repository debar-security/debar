use acceptance::cabinet;
use acceptance::seven_zip_archive::{Archive, Branches, Entry, Folder, Method, seven_zip_archive};

use super::rar_archive::{Entry as RarEntry, Format, rar_archive};
use super::rar3_compression::{Block, FilterRecord, Token, compressed_blocks};

const ARCHIVES_NESTED: usize = 6;
const FOLDERS_BESIDE_A_NESTED_CABINET: u16 = 60_000;
const FILTERS_BESIDE_A_NESTED_RAR: u32 = 8_000;

pub fn nested(archive_holding: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    (0..ARCHIVES_NESTED).fold(b"innermost".to_vec(), |inner, _| archive_holding(&inner))
}

pub fn cabinet_of_records_holding(inner: &[u8]) -> Vec<u8> {
    let whole = cabinet::cabinet(&[cabinet::Folder::of(
        cabinet::Compression::Mszip,
        vec![
            cabinet::File::new("inner", inner),
            cabinet::File::new("after", b"after"),
        ],
    )])
    .unwrap();
    let number_at = |at: usize| u32::from_le_bytes(whole[at..at + 4].try_into().unwrap());
    let files_at = usize::try_from(number_at(16)).unwrap();
    let data_at = usize::try_from(number_at(36)).unwrap();
    let empty_folders = [0; 8].repeat(usize::from(FOLDERS_BESIDE_A_NESTED_CABINET));
    let empty_files: Vec<u8> = (1..=FOLDERS_BESIDE_A_NESTED_CABINET)
        .flat_map(|folder| {
            let [low, high] = folder.to_le_bytes();
            [0, 0, 0, 0, 0, 0, 0, 0, low, high, 0, 0, 0, 0, 0, 0, b'f', 0]
        })
        .collect();
    let moved = |by: usize, at: usize| u32::try_from(at + by).unwrap().to_le_bytes();
    let records = empty_folders.len() + empty_files.len();
    let mut cabinet = [
        &whole[..files_at],
        &empty_folders,
        &whole[files_at..data_at],
        &empty_files,
        &whole[data_at..],
    ]
    .concat();
    cabinet[8..12].copy_from_slice(&moved(records, whole.len()));
    cabinet[16..20].copy_from_slice(&moved(empty_folders.len(), files_at));
    cabinet[26..28].copy_from_slice(&(FOLDERS_BESIDE_A_NESTED_CABINET + 1).to_le_bytes());
    cabinet[28..30].copy_from_slice(&(FOLDERS_BESIDE_A_NESTED_CABINET + 2).to_le_bytes());
    cabinet[36..40].copy_from_slice(&moved(records, data_at));
    cabinet
}

pub fn seven_zip_holding(inner: &[u8]) -> Vec<u8> {
    let after = vec![b'a'; 3 * 1024 * 1024];
    let folder = Folder::with_branches(Method::Lzma2WithALargeDictionary, Branches::X86);
    seven_zip_archive(&Archive::new(
        &[folder],
        vec![
            Entry::file("inner", inner, 0),
            Entry::file("after", &after, 0),
        ],
    ))
    .unwrap()
    .bytes
}

pub fn rar_filling_its_filter_list_holding(inner: &[u8]) -> Vec<u8> {
    let mut tokens: Vec<Token> = (1..=FILTERS_BESIDE_A_NESTED_RAR)
        .map(|number| {
            Token::Filter(FilterRecord::new_program(vec![0; 8], 0x3_0000, 1).numbered(number))
        })
        .collect();
    tokens.push(Token::Literal(b'a'));
    rar_archive(
        Format::Rar4,
        &[
            RarEntry::file("filters", b"a").packed_as(compressed_blocks(&[Block::of(tokens)])),
            RarEntry::file("inner", inner),
        ],
    )
}
