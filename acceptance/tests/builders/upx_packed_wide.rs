use super::upx_packed::{NrvStream, nrv_compressed};

pub const UNPACKED_AT: u32 = 0x1000;
pub const NEW_HEADER_AT: usize = 0x80;
const HEADERS_BYTES: usize = 0x400;
const FILE_ALIGNMENT: usize = 0x200;
const SECTION_ALIGNMENT: u32 = 0x1000;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const STORED_HEADER_BYTES: usize = 0x108;
const SECTION_ENTRY_BYTES: usize = 40;
const VERSION_TEXT: &[u8; 5] = b"4.24\0";
const ENTRY_CODE: [u8; 19] = [
    0x53, 0x56, 0x57, 0x55, 0x48, 0x8d, 0x35, 0, 0, 0, 0, 0x48, 0x8d, 0xbe, 0, 0, 0, 0, 0x57,
];
pub const FILTER_MARK: u8 = 0x05;
pub const CALLS_JUMPS_AND_CONDITIONAL_JUMPS: u8 = 0x49;

#[derive(Debug, Clone, Copy)]
pub enum WideMethod {
    Nrv(NrvStream),
    Lzma,
}

pub struct ProgramSection {
    pub address: u32,
    pub size_in_memory: u32,
    pub bytes: Vec<u8>,
}

pub struct WideUpxPacked {
    pub method: WideMethod,
    pub filter: u8,
    pub sections: Vec<ProgramSection>,
    pub code_length: u32,
    pub packed_replaced_by: Option<Vec<u8>>,
    pub stored_magic: u16,
    pub section_listed_past_the_data: bool,
}

impl WideUpxPacked {
    #[must_use]
    pub fn decoded(&self) -> Vec<u8> {
        let image_end = self
            .sections
            .iter()
            .map(|section| {
                section.address - UNPACKED_AT
                    + section.size_in_memory.next_multiple_of(SECTION_ALIGNMENT)
            })
            .max()
            .unwrap();
        let mut decoded = vec![0u8; usize::try_from(image_end).unwrap()];
        for section in &self.sections {
            let at = usize::try_from(section.address - UNPACKED_AT).unwrap();
            decoded[at..at + section.bytes.len()].copy_from_slice(&section.bytes);
        }
        decoded.extend(b"compressed imports and relocations".repeat(3));
        let header_at = decoded.len();
        decoded.extend(self.stored_header());
        decoded.extend(u32::try_from(header_at).unwrap().to_le_bytes());
        decoded
    }

    #[must_use]
    pub fn stored_header(&self) -> Vec<u8> {
        let mut header = vec![0u8; STORED_HEADER_BYTES];
        let mut put = |at: usize, field: &[u8]| header[at..at + field.len()].copy_from_slice(field);
        put(0, b"PE\0\0");
        put(4, &0x8664u16.to_le_bytes());
        let listed = self.sections.len() + usize::from(self.section_listed_past_the_data);
        put(6, &u16::try_from(listed).unwrap().to_le_bytes());
        put(20, &0xf0u16.to_le_bytes());
        put(22, &0x0022u16.to_le_bytes());
        let optional = 24;
        put(optional, &self.stored_magic.to_le_bytes());
        put(optional + 4, &self.code_length.to_le_bytes());
        put(optional + 16, &UNPACKED_AT.to_le_bytes());
        put(optional + 20, &UNPACKED_AT.to_le_bytes());
        put(optional + 24, &IMAGE_BASE.to_le_bytes());
        put(optional + 32, &SECTION_ALIGNMENT.to_le_bytes());
        put(
            optional + 36,
            &u32::try_from(FILE_ALIGNMENT).unwrap().to_le_bytes(),
        );
        put(
            optional + 60,
            &u32::try_from(HEADERS_BYTES).unwrap().to_le_bytes(),
        );
        put(optional + 68, &3u16.to_le_bytes());
        put(optional + 108, &16u32.to_le_bytes());
        let mut raw_at = u32::try_from(HEADERS_BYTES).unwrap();
        for (index, section) in self.sections.iter().enumerate() {
            let mut entry = vec![0u8; SECTION_ENTRY_BYTES];
            let raw_bytes =
                u32::try_from(section.bytes.len().next_multiple_of(FILE_ALIGNMENT)).unwrap();
            entry[..3].copy_from_slice(format!(".s{index}").as_bytes());
            entry[8..12].copy_from_slice(&section.size_in_memory.to_le_bytes());
            entry[12..16].copy_from_slice(&section.address.to_le_bytes());
            entry[16..20].copy_from_slice(&raw_bytes.to_le_bytes());
            entry[20..24].copy_from_slice(&raw_at.to_le_bytes());
            entry[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
            raw_at += raw_bytes;
            header.extend(entry);
        }
        if self.section_listed_past_the_data {
            let mut entry = vec![0u8; SECTION_ENTRY_BYTES];
            entry[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
            entry[12..16].copy_from_slice(&(UNPACKED_AT + 0x10_0000).to_le_bytes());
            header.extend(entry);
        }
        header
    }

    fn packed_data(&self) -> Vec<u8> {
        if let Some(replaced) = &self.packed_replaced_by {
            return replaced.clone();
        }
        let decoded = self.decoded();
        match self.method {
            WideMethod::Nrv(stream) => nrv_compressed(stream, &decoded),
            WideMethod::Lzma => lzma_with_its_properties(&decoded),
        }
    }

    fn pack_header(&self, packed_length: usize) -> [u8; 32] {
        let method: u8 = match self.method {
            WideMethod::Nrv(NrvStream::TwoB) => 2,
            WideMethod::Nrv(NrvStream::TwoD) => 5,
            WideMethod::Nrv(NrvStream::TwoE) => 8,
            WideMethod::Lzma => 14,
        };
        let mut header = [0u8; 32];
        header[..4].copy_from_slice(b"UPX!");
        header[4] = 13;
        header[5] = 36;
        header[6] = method;
        header[7] = 8;
        let decoded_length = u32::try_from(self.decoded().len()).unwrap();
        header[16..20].copy_from_slice(&decoded_length.to_le_bytes());
        header[20..24].copy_from_slice(&u32::try_from(packed_length).unwrap().to_le_bytes());
        header[24..28].copy_from_slice(&decoded_length.to_le_bytes());
        header[28] = self.filter;
        header[29] = FILTER_MARK;
        let summed: u32 = header[4..31].iter().map(|byte| u32::from(*byte)).sum();
        header[31] = u8::try_from(summed % 251).unwrap();
        header
    }

    #[must_use]
    pub fn room_in_memory(&self) -> u32 {
        u32::try_from(self.decoded().len())
            .unwrap()
            .next_multiple_of(SECTION_ALIGNMENT)
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let packed = self.packed_data();
        let mut data = VERSION_TEXT.to_vec();
        data.extend(self.pack_header(packed.len()));
        data.extend(&packed);
        let entry_at_in_data = data.len().next_multiple_of(16);
        data.resize(entry_at_in_data, 0);
        data.extend(ENTRY_CODE);
        data.resize(data.len().next_multiple_of(FILE_ALIGNMENT), 0);
        let raw = u32::try_from(data.len()).unwrap();
        let room = self.room_in_memory();
        let packed_at = UNPACKED_AT + room;
        let packed_room = raw.next_multiple_of(SECTION_ALIGNMENT);
        let entry_point = packed_at + u32::try_from(entry_at_in_data).unwrap();
        let mut file = vec![0u8; HEADERS_BYTES];
        let mut put = |at: usize, field: &[u8]| file[at..at + field.len()].copy_from_slice(field);
        put(0, b"MZ");
        put(0x3c, &u32::try_from(NEW_HEADER_AT).unwrap().to_le_bytes());
        put(0x40, b"a stub the program carried");
        put(NEW_HEADER_AT, b"PE\0\0");
        let file_header = NEW_HEADER_AT + 4;
        put(file_header, &0x8664u16.to_le_bytes());
        put(file_header + 2, &2u16.to_le_bytes());
        put(file_header + 16, &0xf0u16.to_le_bytes());
        put(file_header + 18, &0x0022u16.to_le_bytes());
        let optional = file_header + 20;
        put(optional, &0x20bu16.to_le_bytes());
        put(optional + 16, &entry_point.to_le_bytes());
        put(optional + 24, &IMAGE_BASE.to_le_bytes());
        put(optional + 32, &SECTION_ALIGNMENT.to_le_bytes());
        put(
            optional + 36,
            &u32::try_from(FILE_ALIGNMENT).unwrap().to_le_bytes(),
        );
        put(optional + 56, &(packed_at + packed_room).to_le_bytes());
        put(
            optional + 60,
            &u32::try_from(HEADERS_BYTES).unwrap().to_le_bytes(),
        );
        put(optional + 68, &3u16.to_le_bytes());
        put(optional + 108, &16u32.to_le_bytes());
        let table = optional + 0xf0;
        for (index, (name, virtual_size, address, raw_size, raw_at)) in [
            (b"UPX0", room, UNPACKED_AT, 0, 0),
            (
                b"UPX1",
                packed_room,
                packed_at,
                raw,
                u32::try_from(HEADERS_BYTES).unwrap(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let at = table + index * SECTION_ENTRY_BYTES;
            put(at, name);
            put(at + 8, &virtual_size.to_le_bytes());
            put(at + 12, &address.to_le_bytes());
            put(at + 16, &raw_size.to_le_bytes());
            put(at + 20, &raw_at.to_le_bytes());
            put(at + 36, &0xe000_0080u32.to_le_bytes());
        }
        file.extend(data);
        file
    }

    #[must_use]
    pub fn expected_image(&self, packed_file: &[u8]) -> Vec<u8> {
        let decoded = self.unfiltered(self.decoded());
        let mut image = packed_file[..NEW_HEADER_AT].to_vec();
        let table_at = image.len() + STORED_HEADER_BYTES;
        image.extend(self.stored_header());
        let mut image_end = 0;
        for (index, section) in self.sections.iter().enumerate() {
            let entry = table_at + index * SECTION_ENTRY_BYTES;
            let span = section.size_in_memory.next_multiple_of(SECTION_ALIGNMENT);
            image[entry + 16..entry + 20].copy_from_slice(&span.to_le_bytes());
            image[entry + 20..entry + 24].copy_from_slice(&section.address.to_le_bytes());
            image_end = image_end.max(section.address - UNPACKED_AT + span);
        }
        image.resize(usize::try_from(UNPACKED_AT).unwrap(), 0);
        image.extend(&decoded[..usize::try_from(image_end).unwrap()]);
        image
    }

    fn unfiltered(&self, mut decoded: Vec<u8>) -> Vec<u8> {
        if self.filter == 0 {
            return decoded;
        }
        let code = &mut decoded[..usize::try_from(self.code_length).unwrap()];
        let mut at = 0;
        let mut after_the_last = 0;
        while at + 5 < code.len() {
            let opcode = code[at];
            let conditional = at != after_the_last
                && at > 0
                && code[at - 1] == 0x0f
                && (0x80..=0x8f).contains(&opcode);
            if (opcode == 0xe8 || opcode == 0xe9 || conditional) && code[at + 1] == FILTER_MARK {
                let stored = u32::from_be_bytes(code[at + 1..at + 5].try_into().unwrap());
                let target = stored
                    .wrapping_sub(u32::try_from(at + 1).unwrap())
                    .wrapping_sub(u32::from(FILTER_MARK) << 24);
                code[at + 1..at + 5].copy_from_slice(&target.to_le_bytes());
                at += 5;
                after_the_last = at;
            } else {
                at += 1;
            }
        }
        decoded
    }
}

#[must_use]
pub fn filtered_operand(operand_at: usize, target: u32) -> [u8; 4] {
    (target
        .wrapping_add(u32::try_from(operand_at).unwrap())
        .wrapping_add(u32::from(FILTER_MARK) << 24))
    .to_be_bytes()
}

fn lzma_with_its_properties(plain: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut options = lzma_rust2::LzmaOptions::with_preset(6);
    options.dict_size = 1 << 16;
    options.lc = 3;
    options.lp = 0;
    options.pb = 2;
    let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, false).unwrap();
    writer.write_all(plain).unwrap();
    let mut packed = vec![(3 << 3) | 2, 3];
    packed.extend(writer.finish().unwrap());
    packed
}
