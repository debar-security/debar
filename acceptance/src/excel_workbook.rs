pub const BEGINNING_OF_FILE: u16 = 0x0809;
pub const END_OF_FILE: u16 = 0x000a;
pub const SHEET: u16 = 0x0085;
pub const DRAWING_GROUP: u16 = 0x00eb;
pub const CONTINUED: u16 = 0x003c;
const LARGEST_RECORD_PIECE: usize = 8224;
pub const BYTES_BEFORE_A_PNG_PICTURE: usize = 17;

#[must_use]
pub fn biff_record(opcode: u16, data: &[u8]) -> Vec<u8> {
    let mut record = opcode.to_le_bytes().to_vec();
    record.extend_from_slice(&u16::try_from(data.len()).unwrap_or(u16::MAX).to_le_bytes());
    record.extend_from_slice(data);
    record
}

#[must_use]
pub fn beginning_of_file() -> Vec<u8> {
    [0x0600u16, 0x0005, 0x1f2a, 0x07cd]
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .chain([0u8; 8])
        .collect()
}

#[must_use]
pub fn sheet(name: &[u8], state: u8, kind: u8) -> Vec<u8> {
    let mut data = vec![
        0,
        0,
        0,
        0,
        state,
        kind,
        u8::try_from(name.len()).unwrap_or(u8::MAX),
        0,
    ];
    data.extend_from_slice(name);
    data
}

#[must_use]
pub fn office_art(version: u16, instance: u16, kind: u16, body: &[u8]) -> Vec<u8> {
    let mut record = (version | instance << 4).to_le_bytes().to_vec();
    record.extend_from_slice(&kind.to_le_bytes());
    record.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_le_bytes());
    record.extend_from_slice(body);
    record
}

#[must_use]
pub fn picture_record(picture: &[u8]) -> Vec<u8> {
    let body = [&[0x11; 16][..], &[0xff], picture].concat();
    office_art(0, 0x6e0, 0xf01e, &body)
}

#[must_use]
pub fn workbook_with_pictures(store: &[u8]) -> Vec<u8> {
    let container = office_art(0xf, 0, 0xf000, &office_art(0xf, 1, 0xf001, store));
    let mut workbook = biff_record(BEGINNING_OF_FILE, &beginning_of_file());
    for (index, piece) in container.chunks(LARGEST_RECORD_PIECE).enumerate() {
        let opcode = if index == 0 { DRAWING_GROUP } else { CONTINUED };
        workbook.extend(biff_record(opcode, piece));
    }
    workbook.extend(biff_record(SHEET, &sheet(b"Sheet1", 0, 0)));
    workbook.extend(biff_record(END_OF_FILE, &[]));
    workbook
}
