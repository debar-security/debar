use acceptance::zip_archive::{Member, end_record};

pub const HOST_MARK: &str = "Debar.HostMark:0:64:504500004c010100\n";
const SECTOR: usize = 512;
const FAT_ENTRIES: usize = 128;
const FREE_SECTOR: u32 = 0xFFFF_FFFF;
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const FAT_SECTOR: u32 = 0xFFFF_FFFD;
const NO_SIBLING: u32 = 0xFFFF_FFFF;
const UNIX_CREATOR: u8 = 3;
const OWNER_READ_AND_WRITE: u32 = 0o600 << 16;
const EXTERNAL_ATTRIBUTES_AT: usize = 38;
const SMALL_EXECUTABLES_IN_A_STREAM: u8 = 11;
const SMALL_EXECUTABLES_IN_A_MEBIBYTE: u32 = 2047;

#[derive(Clone, Copy)]
pub struct Pe {
    pub size: usize,
    pub lfanew: u32,
    pub sections: u16,
    pub entry_point: u32,
    pub signature: [u8; 4],
    pub dos_magic: [u8; 2],
    pub header_bytes: u32,
    pub raw: u32,
    pub raw_size: u32,
    pub symbol_table: u32,
    pub marker: &'static [u8],
}

impl Default for Pe {
    fn default() -> Self {
        Self {
            size: 0x400,
            lfanew: 0x40,
            sections: 1,
            entry_point: 0x1000,
            signature: *b"PE\0\0",
            dos_magic: *b"MZ",
            header_bytes: 0x200,
            raw: 0x200,
            raw_size: 0x200,
            symbol_table: 0,
            marker: b"",
        }
    }
}

impl Pe {
    pub fn build(&self) -> Vec<u8> {
        let mut file = vec![0u8; self.size];
        file[0..2].copy_from_slice(&self.dos_magic);
        put_u32(&mut file, 0x3c, self.lfanew);
        let header = usize::try_from(self.lfanew).unwrap();
        file[header..header + 4].copy_from_slice(&self.signature);
        put_u16(&mut file, header + 4, 0x14c);
        put_u16(&mut file, header + 6, self.sections);
        put_u32(&mut file, header + 8, 0);
        put_u32(&mut file, header + 12, self.symbol_table);
        put_u32(&mut file, header + 16, 0);
        put_u16(&mut file, header + 20, 0xe0);
        put_u16(&mut file, header + 22, 0x0102);
        let optional = header + 24;
        put_u16(&mut file, optional, 0x10b);
        put_u32(&mut file, optional + 16, self.entry_point);
        put_u32(&mut file, optional + 32, 0x1000);
        put_u32(&mut file, optional + 36, 0x200);
        put_u32(&mut file, optional + 60, self.header_bytes);
        put_u16(&mut file, optional + 68, 2);
        put_u32(&mut file, optional + 92, 16);
        let table = optional + 0xe0;
        if self.sections != 0 {
            file[table..table + 5].copy_from_slice(b".text");
            put_u32(&mut file, table + 8, 0x1000);
            put_u32(&mut file, table + 12, 0x1000);
            put_u32(&mut file, table + 16, self.raw_size);
            put_u32(&mut file, table + 20, self.raw);
        }
        let raw = usize::try_from(self.raw).unwrap();
        if !self.marker.is_empty() && raw + self.marker.len() <= self.size {
            file[raw..raw + self.marker.len()].copy_from_slice(self.marker);
        }
        file
    }
}

pub struct Case {
    pub name: &'static str,
    pub sample: Vec<u8>,
    pub options: &'static [&'static str],
    pub inner: Vec<Vec<u8>>,
    pub databases: Vec<(&'static str, String)>,
}

pub fn put(file: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut changed = file.to_vec();
    changed[at..at + bytes.len()].copy_from_slice(bytes);
    changed
}

pub fn put_u16(file: &mut [u8], at: usize, value: u16) {
    file[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u32(file: &mut [u8], at: usize, value: u32) {
    file[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn joined(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

pub fn host() -> Vec<u8> {
    Pe::default().build()
}

pub fn embedded(marker: &'static [u8]) -> Vec<u8> {
    Pe {
        marker,
        ..Pe::default()
    }
    .build()
}

pub fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let member = Member::stored(name, data);
    let mut archive = member.local_record();
    let mut central = member.central_record(0);
    central[5] = UNIX_CREATOR;
    central[EXTERNAL_ATTRIBUTES_AT..EXTERNAL_ATTRIBUTES_AT + 4]
        .copy_from_slice(&OWNER_READ_AND_WRITE.to_le_bytes());
    let central_offset = u32::try_from(archive.len()).unwrap();
    archive.extend_from_slice(&central);
    archive.extend_from_slice(&end_record(1, &central, central_offset));
    archive
}

fn directory_entry(name: &str, entry_type: u8, child: u32, start: u32, size: u32) -> Vec<u8> {
    let mut encoded: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    encoded.extend_from_slice(&[0, 0]);
    let mut entry = vec![0u8; 64];
    entry[..encoded.len()].copy_from_slice(&encoded);
    entry.extend_from_slice(&u16::try_from(encoded.len()).unwrap().to_le_bytes());
    entry.extend_from_slice(&[entry_type, 1]);
    for value in [NO_SIBLING, NO_SIBLING, child] {
        entry.extend_from_slice(&value.to_le_bytes());
    }
    entry.extend_from_slice(&[0; 16 + 4 + 8 + 8]);
    for value in [start, size, 0] {
        entry.extend_from_slice(&value.to_le_bytes());
    }
    entry
}

pub fn ole2_one_stream(name: &str, data: &[u8]) -> Vec<u8> {
    assert!(data.len() >= 4096);
    let sectors = data.len().div_ceil(SECTOR);
    let directory_sector = u32::try_from(1 + sectors).unwrap();
    let mut fat = vec![FAT_SECTOR];
    for index in 0..sectors {
        fat.push(if index + 1 < sectors {
            u32::try_from(index + 2).unwrap()
        } else {
            END_OF_CHAIN
        });
    }
    fat.push(END_OF_CHAIN);
    fat.resize(FAT_ENTRIES, FREE_SECTOR);
    let mut directory = directory_entry("Root Entry", 5, 1, END_OF_CHAIN, 0);
    directory.extend(directory_entry(
        name,
        2,
        NO_SIBLING,
        1,
        u32::try_from(data.len()).unwrap(),
    ));
    let mut empty = vec![0u8; 64 + 2 + 2];
    empty.extend_from_slice(&[0xff; 12]);
    empty.extend_from_slice(&[0; 48]);
    directory.extend_from_slice(&empty);
    directory.extend_from_slice(&empty);
    let mut file = vec![0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
    file.extend_from_slice(&[0; 16]);
    for value in [0x3e_u16, 3, 0xfffe, 9, 6] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(&[0; 6]);
    for value in [
        0,
        1,
        directory_sector,
        0,
        4096,
        END_OF_CHAIN,
        0,
        END_OF_CHAIN,
        0,
        0,
    ] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(&[0xff; 4 * 108]);
    assert_eq!(file.len(), SECTOR);
    for value in fat {
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(data);
    file.resize(SECTOR * (2 + sectors), 0);
    file.extend_from_slice(&directory);
    file
}

fn ring(strays: usize) -> Vec<u8> {
    let mut x = Pe {
        size: 0x600,
        lfanew: 0x200,
        header_bytes: 0x400,
        raw: 0x400,
        raw_size: 0x200,
        marker: b"DEBARRINGX",
        ..Pe::default()
    }
    .build();
    for stray in 0..strays {
        x = put(&x, 0x80 + 0x10 * stray, b"MZ");
    }
    put_u32(&mut x, 0xc0 + 0x3c, 0x200 - 0xc0);
    joined(&[&host(), &x])
}

fn overlapping() -> Vec<u8> {
    let q = Pe {
        symbol_table: 0x30,
        ..Pe::default()
    }
    .build();
    joined(&[&host(), &put(&q, 0x10, b"MZ")])
}

fn small_executables(count: u8) -> Vec<u8> {
    let mut stream = host();
    for index in 0..count {
        let small = Pe {
            size: 0x200,
            entry_point: 0x100,
            ..Pe::default()
        }
        .build();
        let marker = format!("DEBARSMALL{index:02}");
        stream.extend(put(&small, 0x1f0, marker.as_bytes()));
    }
    stream
}

fn many_small() -> Vec<u8> {
    let mut many = host()[..0x200].to_vec();
    let small = Pe {
        size: 0x200,
        entry_point: 0x100,
        ..Pe::default()
    }
    .build();
    for index in 0..SMALL_EXECUTABLES_IN_A_MEBIBYTE {
        many.extend(put(&small, 0x1f0, &index.to_le_bytes()));
    }
    many
}

fn section_hash_executable(size: usize, sections: &[(u32, u32, u32, u32)], zero: bool) -> Vec<u8> {
    let mut file: Vec<u8> = (0..size)
        .map(|offset| {
            if zero || offset < 0x200 {
                0
            } else {
                u8::try_from(offset % 251).unwrap()
            }
        })
        .collect();
    file[0..2].copy_from_slice(b"MZ");
    put_u32(&mut file, 0x3c, 0x40);
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    put_u16(&mut file, 0x44, 0x14c);
    put_u16(&mut file, 0x46, u16::try_from(sections.len()).unwrap());
    put_u16(&mut file, 0x54, 0xe0);
    put_u16(&mut file, 0x56, 0x0102);
    let optional = 0x58;
    put_u16(&mut file, optional, 0x10b);
    put_u32(&mut file, optional + 16, 0x1010);
    put_u32(&mut file, optional + 32, 0x1000);
    put_u32(&mut file, optional + 36, 0x200);
    put_u32(&mut file, optional + 60, 0x200);
    put_u16(&mut file, optional + 68, 2);
    put_u32(&mut file, optional + 92, 16);
    let table = optional + 0xe0;
    for (index, (address, virtual_size, raw, raw_size)) in sections.iter().enumerate() {
        let entry = table + 40 * index;
        let name = format!(".s{index}");
        file[entry..entry + name.len()].copy_from_slice(name.as_bytes());
        put_u32(&mut file, entry + 8, *virtual_size);
        put_u32(&mut file, entry + 12, *address);
        put_u32(&mut file, entry + 16, *raw_size);
        put_u32(&mut file, entry + 20, *raw);
    }
    file
}

pub fn section_hash_line(executable: &[u8]) -> String {
    use md5::Digest as _;
    format!(
        "512:{}:M13_S0\n",
        acceptance::lowercase_hex(&md5::Md5::digest(&executable[0x200..0x400]))
    )
}

fn m13c() -> (Vec<u8>, String) {
    let executable = section_hash_executable(
        0x800,
        &[
            (0x1000, 0x1000, 0x200, 0x200),
            (0x2000, 0x1000, 0x400, 0x400),
        ],
        false,
    );
    let outer = section_hash_executable(0x400, &[(0x1000, 0x1000, 0x200, 0x200)], true);
    let line = section_hash_line(&executable);
    (joined(&[&outer, &executable]), line)
}

fn case(name: &'static str, sample: Vec<u8>, options: &'static [&'static str]) -> Case {
    Case {
        name,
        sample,
        options,
        inner: Vec::new(),
        databases: Vec::new(),
    }
}

fn with_inner(mut case: Case, inner: Vec<u8>) -> Case {
    case.inner.push(inner);
    case
}

fn with_database(mut case: Case, name: &'static str, contents: String) -> Case {
    case.databases.push((name, contents));
    case
}

const EVERY_MATCH: &[&str] = &["--every-match"];

fn h_p() -> Vec<u8> {
    joined(&[&host(), &embedded(b"DEBAREMBEDDEDPE1")])
}

fn h_p_p2() -> Vec<u8> {
    joined(&[
        &host(),
        &embedded(b"DEBAREMBEDDEDPE1"),
        &embedded(b"DEBAREMBEDDEDPE2"),
    ])
}

fn zeros_p() -> Vec<u8> {
    joined(&[&[0u8; 0x400], &embedded(b"DEBAREMBEDDEDPE1")])
}

fn after_the_host(pe: &Pe) -> Vec<u8> {
    joined(&[&host(), &pe.build()])
}

pub fn cases() -> Vec<Case> {
    let mut every = header_cases();
    every.extend(container_cases());
    every.extend(limit_cases());
    every.extend(host_cases());
    every.extend(mixed_cases());
    every
}

fn zip_marks(count: usize) -> Vec<u8> {
    let mut block = vec![0u8; 0x100];
    for index in 0..count {
        let at = 0x10 + 0x20 * index;
        block[at..at + 4].copy_from_slice(b"PK\x03\x04");
    }
    block
}

fn zips_then_small_executables() -> Vec<u8> {
    let mut zips: Vec<u8> = (0..8)
        .flat_map(|index| {
            stored_zip(
                &format!("z{index}.txt"),
                format!("DEBARZIPMEMBER{index}").as_bytes(),
            )
        })
        .collect();
    zips.resize(0x600, 0);
    let mut stream = joined(&[&host(), &zips]);
    for index in 0..3 {
        let small = Pe {
            size: 0x200,
            entry_point: 0x100,
            ..Pe::default()
        }
        .build();
        stream.extend(put(
            &small,
            0x1f0,
            format!("DEBARMIXED{index:02}").as_bytes(),
        ));
    }
    stream
}

fn mixed_cases() -> Vec<Case> {
    let files_three = &["--every-match", "--max-files", "3"];
    let stream = zips_then_small_executables();
    vec![
        case(
            "x01_zip_mark_then_pe",
            joined(&[&host(), &zip_marks(1), &embedded(b"DEBAREMBEDDEDPE1")]),
            files_three,
        ),
        case(
            "x02_zip_marks_two_then_pe",
            joined(&[&host(), &zip_marks(2), &embedded(b"DEBAREMBEDDEDPE1")]),
            files_three,
        ),
        with_inner(
            case(
                "x03_ole2_zips_then_pes",
                ole2_one_stream("S", &stream),
                EVERY_MATCH,
            ),
            stream,
        ),
    ]
}

fn header_cases() -> Vec<Case> {
    let e = EVERY_MATCH;
    vec![
        case("e01_pe_after_pe", h_p(), e),
        case("e02_two_pes", h_p_p2(), e),
        case(
            "e03_lfanew_zero",
            joined(&[&host(), &put(&Pe::default().build(), 0x3c, &[0; 4])]),
            e,
        ),
        case(
            "e03b_no_sections",
            after_the_host(&Pe {
                sections: 0,
                ..Pe::default()
            }),
            e,
        ),
        case(
            "e03c_ne_signature",
            joined(&[
                &host(),
                &put(
                    &Pe {
                        signature: *b"NE\0\0",
                        ..Pe::default()
                    }
                    .build(),
                    0x100,
                    b"PE\0\0",
                ),
            ]),
            e,
        ),
        case(
            "e04_truncated_ep_in_section",
            joined(&[&host(), &Pe::default().build()[..0x200]]),
            e,
        ),
        case(
            "e04b_truncated_ep_in_headers",
            joined(&[
                &host(),
                &Pe {
                    entry_point: 0x100,
                    ..Pe::default()
                }
                .build()[..0x200],
            ]),
            e,
        ),
        case("e05_overlapping", overlapping(), e),
        case(
            "e05b_stray_mz_before",
            joined(&[&put(&host(), 0x300, b"MZ"), &embedded(b"DEBAREMBEDDEDPE1")]),
            e,
        ),
        case("e06a_ring_eight", ring(8), e),
        case("e06b_ring_wrapped", ring(10), e),
    ]
}

fn container_cases() -> Vec<Case> {
    let e = EVERY_MATCH;
    let stream = after_the_host(&Pe {
        size: 0xc00,
        marker: b"DEBAREMBEDDEDPE3",
        ..Pe::default()
    });
    let stream_many = small_executables(SMALL_EXECUTABLES_IN_A_STREAM);
    vec![
        with_inner(
            case("e07_zip_member", stored_zip("a.exe", &h_p()), e),
            h_p(),
        ),
        with_inner(
            case("e07b_zip_member_binary", stored_zip("a.bin", &zeros_p()), e),
            zeros_p(),
        ),
        with_inner(
            case(
                "e07c_zip_member_depth",
                stored_zip("a.exe", &h_p()),
                &["--every-match", "--max-recursion", "2"],
            ),
            h_p(),
        ),
        with_inner(
            case("e08_ole2_stream", ole2_one_stream("S", &stream), e),
            stream,
        ),
        with_inner(
            case("e08b_ole2_eleven", ole2_one_stream("S", &stream_many), e),
            stream_many,
        ),
    ]
}

fn limit_cases() -> Vec<Case> {
    vec![
        case(
            "e10_depth_one",
            h_p(),
            &["--every-match", "--max-recursion", "1"],
        ),
        case(
            "e10b_depth_two",
            h_p(),
            &["--every-match", "--max-recursion", "2"],
        ),
        case(
            "e11_max_files_two",
            h_p_p2(),
            &["--every-match", "--max-files", "2"],
        ),
        case(
            "e11b_max_files_three",
            h_p_p2(),
            &["--every-match", "--max-files", "3"],
        ),
        case(
            "e12_max_embeddedpe",
            h_p_p2(),
            &["--every-match", "--max-embeddedpe", "1024"],
        ),
        with_database(
            case("e13_scan_pe_off", h_p(), EVERY_MATCH),
            "daily.cfg",
            "PE:0x0\n".to_owned(),
        ),
    ]
}

fn host_cases() -> Vec<Case> {
    let e = EVERY_MATCH;
    let (m13c, m13c_line) = m13c();
    vec![
        case("e14_binary_host", zeros_p(), e),
        case(
            "e15_mz_only_host",
            joined(&[b"MZ", &[0u8; 0x3fe], &embedded(b"DEBAREMBEDDEDPE1")]),
            e,
        ),
        case(
            "e16_far_lfanew",
            after_the_host(&Pe {
                size: 0x600,
                lfanew: 0x200,
                header_bytes: 0x400,
                raw: 0x400,
                ..Pe::default()
            }),
            e,
        ),
        with_database(
            case("e17_first_match_host_hit", h_p(), &[]),
            "host.ndb",
            HOST_MARK.to_owned(),
        ),
        with_database(
            case("e17b_allmatch_host_hit", h_p(), e),
            "host.ndb",
            HOST_MARK.to_owned(),
        ),
        case(
            "e18_zm_signature",
            after_the_host(&Pe {
                dos_magic: *b"ZM",
                ..Pe::default()
            }),
            e,
        ),
        with_database(case("m13c", m13c, e), "x.mdb", m13c_line),
        case("z01_many_small", many_small(), e),
    ]
}
