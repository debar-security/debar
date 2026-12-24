use std::fmt::Write as _;

pub const DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
pub const WORD_MARK: &str = "<?mso-application progid=\"Word.Document\"?>";
pub const EXCEL_MARK: &str = "<?mso-application progid=\"Excel.Sheet\"?>";
pub const HANGUL_MARK: &str = "<HWPML";
pub const PACKAGE_MARK: &str = "<xdp:xdp";
const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BYTES_OF_A_LINE: usize = 57;
const LONGEST_STORED_BLOCK: usize = 0xffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Word,
    Excel,
    Hangul,
    Package,
}

pub const LANGUAGES: [Language; 4] = [
    Language::Word,
    Language::Excel,
    Language::Hangul,
    Language::Package,
];

impl Language {
    #[must_use]
    pub const fn mark(self) -> &'static str {
        match self {
            Self::Word => WORD_MARK,
            Self::Excel => EXCEL_MARK,
            Self::Hangul => HANGUL_MARK,
            Self::Package => PACKAGE_MARK,
        }
    }

    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Word => "CL_TYPE_XML_WORD",
            Self::Excel => "CL_TYPE_XML_XL",
            Self::Hangul => "CL_TYPE_XML_HWP",
            Self::Package => "CL_TYPE_XDP",
        }
    }

    #[must_use]
    pub fn document(self, body: &str) -> Vec<u8> {
        self.document_after("", body)
    }

    #[must_use]
    pub fn document_after(self, prolog: &str, body: &str) -> Vec<u8> {
        let (opens, closes) = match self {
            Self::Word => (
                format!(
                    "{WORD_MARK}\n{prolog}<w:wordDocument \
                     xmlns:w=\"http://schemas.microsoft.com/office/word/2003/wordml\">"
                ),
                "</w:wordDocument>",
            ),
            Self::Excel => (
                format!(
                    "{EXCEL_MARK}\n{prolog}<Workbook \
                     xmlns=\"urn:schemas-microsoft-com:office:spreadsheet\">"
                ),
                "</Workbook>",
            ),
            Self::Hangul => (
                format!("{prolog}{HANGUL_MARK} Version=\"2.8\" SubVersion=\"8.0.0.0\">"),
                "</HWPML>",
            ),
            Self::Package => (
                format!("{prolog}{PACKAGE_MARK} xmlns:xdp=\"http://ns.adobe.com/xdp/\">"),
                "</xdp:xdp>",
            ),
        };
        format!("{DECLARATION}{opens}{body}{closes}").into_bytes()
    }

    #[must_use]
    pub fn holding(self, bytes: &[u8]) -> String {
        let coded = base64_lines(bytes);
        match self {
            Self::Word => format!(
                "<w:pict><w:binData w:name=\"wordml://oledata.mso\">\n{coded}</w:binData></w:pict>"
            ),
            Self::Excel => format!("<BinData>\n{coded}</BinData>"),
            Self::Hangul => format!(
                "<TAIL><BINDATASTORAGE><BINDATA Encoding=\"Base64\">\n{coded}</BINDATA>\
                 </BINDATASTORAGE></TAIL>"
            ),
            Self::Package => format!(
                "<pdf xmlns=\"http://ns.adobe.com/xdp/pdf/\"><document><chunk>\n{coded}</chunk>\
                 </document></pdf>"
            ),
        }
    }

    #[must_use]
    pub fn document_holding(self, contents: &[&[u8]]) -> Vec<u8> {
        self.document(
            &contents
                .iter()
                .map(|bytes| self.holding(bytes))
                .collect::<String>(),
        )
    }
}

#[must_use]
pub fn file_types() -> String {
    LANGUAGES.iter().fold(String::new(), |mut lines, language| {
        let mark = language
            .mark()
            .bytes()
            .fold(String::new(), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            });
        let stands_at = match language {
            Language::Package => "*:",
            Language::Word | Language::Excel | Language::Hangul => "0:3c3f786d6c20*",
        };
        let _ = writeln!(
            lines,
            "1:{stands_at}{mark}:{language:?} document:CL_TYPE_ANY:{}",
            language.type_name()
        );
        lines
    })
}

#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    let digit = |value: u32| {
        DIGITS
            .get(usize::try_from(value & 63).unwrap_or(0))
            .copied()
            .map_or('A', char::from)
    };
    bytes
        .chunks(3)
        .flat_map(|group| {
            let value = (0..3).fold(0u32, |value, at| {
                (value << 8) | group.get(at).copied().map_or(0, u32::from)
            });
            [
                digit(value >> 18),
                digit(value >> 12),
                if group.len() > 1 {
                    digit(value >> 6)
                } else {
                    '='
                },
                if group.len() > 2 { digit(value) } else { '=' },
            ]
        })
        .collect()
}

#[must_use]
pub fn base64_lines(bytes: &[u8]) -> String {
    bytes
        .chunks(BYTES_OF_A_LINE)
        .map(|line| base64(line) + "\n")
        .collect()
}

#[must_use]
pub fn stored_deflate(bytes: &[u8]) -> Vec<u8> {
    let mut blocks = bytes.chunks(LONGEST_STORED_BLOCK).peekable();
    let mut packed = Vec::new();
    while let Some(block) = blocks.next() {
        packed.push(u8::from(blocks.peek().is_none()));
        let length = u16::try_from(block.len()).unwrap_or(u16::MAX);
        packed.extend(length.to_le_bytes());
        packed.extend((!length).to_le_bytes());
        packed.extend(block);
    }
    packed
}
