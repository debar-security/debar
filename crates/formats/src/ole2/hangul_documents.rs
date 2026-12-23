use crate::little_endian::Fields;

pub const HANGUL_HEADER_STREAM: &str = "fileheader";
pub const HANGUL_HEADER_BYTES_READ: u64 = 40;
const SIGNATURE: &[u8] = b"HWP Document File";
const FLAGS_AT: usize = 36;
const COMPRESSED: u32 = 0x1;
const PASSWORD: u32 = 0x2;
const STREAMS_THE_REFERENCE_INFLATES: [&str; 6] = [
    "bin",
    "jscriptversion",
    "defaultjscript",
    "section",
    "viewtext",
    "docinfo",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HangulHeader {
    flags: u32,
}

impl HangulHeader {
    pub fn read_from(beginning: &[u8]) -> Option<Self> {
        beginning.starts_with(SIGNATURE).then(|| Self {
            flags: Fields::of(beginning).u32_at(FLAGS_AT),
        })
    }

    pub fn the_reference_inflates(self, name: Option<&str>) -> bool {
        self.flags & (COMPRESSED | PASSWORD) == COMPRESSED
            && name.is_some_and(|name| {
                STREAMS_THE_REFERENCE_INFLATES
                    .iter()
                    .any(|start| name.starts_with(start))
            })
    }

    pub const fn asks_for_a_password(self) -> bool {
        self.flags & PASSWORD != 0
    }
}
