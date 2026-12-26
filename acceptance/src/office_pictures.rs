use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::ole2_document::Node;

pub const DRAWING_GROUP: u16 = 0x00eb;
pub const DRAWING: u16 = 0x00ec;
pub const PICTURE_OF_A_HEADER: u16 = 0x0866;
pub const FRAME: u16 = 0x1066;
pub const BYTES_BEFORE_THE_DELAYED_PICTURES: usize = 1024;
const CONTINUED: u16 = 0x003c;
const LARGEST_RECORD_PIECE: usize = 8224;
const BYTES_BEFORE_A_HEADERS_PICTURE: usize = 14;
const BEGINNING_OF_A_WORKBOOK: [u8; 20] = [
    0x09, 0x08, 0x10, 0, 0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const END_OF_A_WORKBOOK: [u8; 4] = [0x0a, 0, 0, 0];
const WORD_MARK: [u8; 4] = [0xec, 0xa5, 0xc1, 0];
const STORE_ENTRY: u16 = 0xf007;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetafileKind {
    pub record: u16,
    pub instance: u16,
    pub in_a_store: u8,
}

pub const ENHANCED: MetafileKind = MetafileKind {
    record: 0xf01a,
    instance: 0x3d4,
    in_a_store: 2,
};
pub const WINDOWS: MetafileKind = MetafileKind {
    record: 0xf01b,
    instance: 0x216,
    in_a_store: 3,
};
pub const MACINTOSH: MetafileKind = MetafileKind {
    record: 0xf01c,
    instance: 0x542,
    in_a_store: 4,
};
pub const METAFILE_KINDS: [MetafileKind; 3] = [ENHANCED, WINDOWS, MACINTOSH];

#[derive(Debug, Clone)]
pub struct Metafile {
    pub kind: MetafileKind,
    pub instance: u16,
    pub identifiers: usize,
    pub declared_length: u32,
    pub declared_compressed_length: u32,
    pub compression: u8,
    pub filter: u8,
    pub data: Vec<u8>,
    pub behind_the_data: Vec<u8>,
}

pub const DEFLATED: u8 = 0;
pub const STORED: u8 = 0xfe;

#[must_use]
pub fn deflated(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(contents)
        .and_then(|()| encoder.finish())
        .unwrap_or_default()
}

fn as_u32(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

impl Metafile {
    #[must_use]
    pub fn compressed(kind: MetafileKind, contents: &[u8]) -> Self {
        Self::holding(kind, contents, DEFLATED, deflated(contents))
    }

    #[must_use]
    pub fn stored(kind: MetafileKind, contents: &[u8]) -> Self {
        Self::holding(kind, contents, STORED, contents.to_vec())
    }

    fn holding(kind: MetafileKind, contents: &[u8], compression: u8, data: Vec<u8>) -> Self {
        Self {
            kind,
            instance: kind.instance,
            identifiers: 1,
            declared_length: as_u32(contents.len()),
            declared_compressed_length: as_u32(data.len()),
            compression,
            filter: 0xfe,
            data,
            behind_the_data: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_two_identifiers(self) -> Self {
        Self {
            instance: self.instance | 1,
            identifiers: 2,
            ..self
        }
    }

    #[must_use]
    pub fn bytes_behind_the_record_header(&self) -> Vec<u8> {
        let mut bytes = vec![0x11; self.identifiers.saturating_mul(16)];
        bytes.extend(self.declared_length.to_le_bytes());
        bytes.extend([0; 24]);
        bytes.extend(self.declared_compressed_length.to_le_bytes());
        bytes.extend([self.compression, self.filter]);
        bytes.extend(&self.data);
        bytes.extend(&self.behind_the_data);
        bytes
    }

    #[must_use]
    pub fn as_an_alternate(&self) -> Vec<u8> {
        let without_identifiers = Self {
            identifiers: self.identifiers.saturating_sub(1),
            ..self.clone()
        };
        [
            &self.instance.to_le_bytes()[..],
            &without_identifiers.bytes_behind_the_record_header(),
        ]
        .concat()
    }

    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        office_art(
            0,
            self.instance,
            self.kind.record,
            &self.bytes_behind_the_record_header(),
        )
    }
}

#[must_use]
pub fn office_art(version: u16, instance: u16, kind: u16, body: &[u8]) -> Vec<u8> {
    let mut record = (version | instance << 4).to_le_bytes().to_vec();
    record.extend(kind.to_le_bytes());
    record.extend(as_u32(body.len()).to_le_bytes());
    record.extend(body);
    record
}

#[derive(Debug, Clone)]
pub struct StoreEntry {
    pub in_a_store: u8,
    pub picture_bytes: u32,
    pub references: u32,
    pub delayed_to: u32,
    pub name: Vec<u8>,
    pub embedded: Vec<u8>,
}

impl StoreEntry {
    #[must_use]
    pub fn embedding(in_a_store: u8, picture: &[u8]) -> Self {
        Self {
            in_a_store,
            picture_bytes: as_u32(picture.len()),
            references: 1,
            delayed_to: 0,
            name: Vec::new(),
            embedded: picture.to_vec(),
        }
    }

    #[must_use]
    pub fn delaying(in_a_store: u8, picture: &[u8], delayed_to: u32) -> Self {
        Self {
            delayed_to,
            embedded: Vec::new(),
            ..Self::embedding(in_a_store, picture)
        }
    }

    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        let mut body = vec![self.in_a_store; 2];
        body.extend([0x11; 16]);
        body.extend(0xffu16.to_le_bytes());
        body.extend(self.picture_bytes.to_le_bytes());
        body.extend(self.references.to_le_bytes());
        body.extend(self.delayed_to.to_le_bytes());
        body.extend([0, u8::try_from(self.name.len()).unwrap_or(u8::MAX), 0, 0]);
        body.extend(&self.name);
        body.extend(&self.embedded);
        office_art(2, u16::from(self.in_a_store), STORE_ENTRY, &body)
    }
}

#[must_use]
pub fn drawing_group_holding(store: &[u8]) -> Vec<u8> {
    office_art(0xf, 0, 0xf000, &office_art(0xf, 1, 0xf001, store))
}

#[must_use]
pub fn workbook_with(record: u16, drawing: &[u8]) -> Vec<u8> {
    let mut workbook = BEGINNING_OF_A_WORKBOOK.to_vec();
    for (index, piece) in drawing.chunks(LARGEST_RECORD_PIECE).enumerate() {
        let before = if record == PICTURE_OF_A_HEADER && index == 0 {
            vec![0; BYTES_BEFORE_A_HEADERS_PICTURE]
        } else {
            Vec::new()
        };
        let opcode = if index == 0 { record } else { CONTINUED };
        let length = before.len().saturating_add(piece.len());
        workbook.extend(opcode.to_le_bytes());
        workbook.extend(u16::try_from(length).unwrap_or(u16::MAX).to_le_bytes());
        workbook.extend(before);
        workbook.extend(piece);
    }
    workbook.extend(END_OF_A_WORKBOOK);
    workbook
}

#[must_use]
pub fn word_document_streams(table: &[u8], data: &[u8], delayed: &[u8]) -> Vec<Node> {
    let mut text = WORD_MARK.to_vec();
    text.resize(BYTES_BEFORE_THE_DELAYED_PICTURES, 0);
    text.extend(delayed);
    [
        ("WordDocument", text.as_slice()),
        ("1Table", table),
        ("Data", data),
    ]
    .into_iter()
    .filter(|(_, stream)| !stream.is_empty())
    .map(|(name, stream)| Node::stream(name, stream))
    .collect()
}
