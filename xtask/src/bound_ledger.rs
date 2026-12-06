pub enum Basis {
    Format {
        fact: &'static str,
    },
    Reference {
        note: &'static str,
        claim: &'static str,
    },
    Security {
        risk: &'static str,
    },
    Unsettled {
        issue: u32,
    },
}

pub struct RecordedBound {
    pub path: &'static str,
    pub name: &'static str,
    pub basis: Basis,
}

pub const LEDGER: [RecordedBound; 66] = [
    RecordedBound {
        path: "crates/formats/src/bzip2_stream.rs",
        name: "LARGEST_LEVEL",
        basis: Basis::Format {
            fact: "the bzip2 header's block-size level is the digit 1 to 9",
        },
    },
    RecordedBound {
        path: "crates/formats/src/bzip2_stream.rs",
        name: "MOST_GROUPS",
        basis: Basis::Format {
            fact: "a bzip2 block has two to six coding tables",
        },
    },
    RecordedBound {
        path: "crates/formats/src/bzip2_stream.rs",
        name: "MOST_SELECTORS_KEPT",
        basis: Basis::Format {
            fact: "the bzip2 format allows 18,002 table selectors in one block",
        },
    },
    RecordedBound {
        path: "crates/formats/src/bzip2_stream.rs",
        name: "LONGEST_CODE",
        basis: Basis::Format {
            fact: "bzip2 code lengths run from 1 to 20 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/bzip2_stream.rs",
        name: "LONGEST_RUN_WEIGHT",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/prefix_codes.rs",
        name: "LONGEST_CODE",
        basis: Basis::Format {
            fact: "the longest code of any format using the shared prefix-code table is bzip2's 20 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/deflate64.rs",
        name: "MOST_LITERAL_LENGTH_CODES",
        basis: Basis::Format {
            fact: "Deflate64 defines 286 literal and length codes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/deflate64.rs",
        name: "MOST_DISTANCE_CODES",
        basis: Basis::Format {
            fact: "Deflate64 defines 32 distance codes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/shannon_fano.rs",
        name: "LONGEST_CODE",
        basis: Basis::Format {
            fact: "an imploded entry stores Shannon-Fano code lengths in four bits, so at most 16",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/imploded.rs",
        name: "LONGEST_LENGTH_SYMBOL",
        basis: Basis::Format {
            fact: "the implode length tree has 64 symbols, 0 to 63",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/filters/lzw.rs",
        name: "LONGEST_CODE",
        basis: Basis::Format {
            fact: "the PDF LZW filter's codes are at most 12 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/tokens.rs",
        name: "LARGEST_LONG",
        basis: Basis::Format {
            fact: "the largest 64-bit signed integer, the range a PDF integer token is read into",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/tokens.rs",
        name: "LARGEST_NEGATED_LONG",
        basis: Basis::Format {
            fact: "the magnitude of the smallest 64-bit signed integer",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xz/headers.rs",
        name: "LARGEST_VARIABLE_LENGTH_BYTES",
        basis: Basis::Format {
            fact: "an xz variable-length integer is at most nine bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/compressed_container.rs",
        name: "MOST_LENGTH_BITS",
        basis: Basis::Format {
            fact: "the compressed-container copy token's length field is at most 12 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/line_decoding.rs",
        name: "LONGEST_UUENCODED_LINE",
        basis: Basis::Format {
            fact: "a uuencoded line holds at most 45 bytes, which is 60 characters and a length character",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/message.rs",
        name: "MOST_HEADER_BYTES",
        basis: Basis::Reference {
            note: "knowledge/limit-alerts.md",
            claim: "EmailHeaderBytes: header bytes over 262,144",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/message.rs",
        name: "MOST_HEADERS",
        basis: Basis::Reference {
            note: "knowledge/limit-alerts.md",
            claim: "EmailHeaders: more than 1,024 headers",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/walk.rs",
        name: "MOST_PARTS_KEPT",
        basis: Basis::Reference {
            note: "knowledge/format-modules-text-and-mail.md",
            claim: "1,024 MIME parts in one message",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/headers.rs",
        name: "MOST_PARAMETERS_READ",
        basis: Basis::Reference {
            note: "knowledge/limit-alerts.md",
            claim: "EmailMIMEArguments: 256 arguments alert, 255 do not",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/stored.rs",
        name: "MOST_BLANK_LED_LINES_IN_A_ROW",
        basis: Basis::Reference {
            note: "knowledge/limit-alerts.md",
            claim: "EmailLineFoldCnt: 262,144 folded lines in a row",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/lines.rs",
        name: "MOST_BYTES_A_LINE_READ_TAKES",
        basis: Basis::Reference {
            note: "knowledge/format-modules-text-and-mail.md",
            claim: "Reading lines: at most 999 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/project_text.rs",
        name: "LONGEST_PROJECT_NAME",
        basis: Basis::Reference {
            note: "knowledge/format-modules-vba-xlm.md",
            claim: "PROJECTNAME size rule 1 to 128",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/project_text.rs",
        name: "LONGEST_DOCSTRING",
        basis: Basis::Reference {
            note: "knowledge/format-modules-vba-xlm.md",
            claim: "docstring at most 2000",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/project_text.rs",
        name: "LONGEST_HELP_FILE_PATH",
        basis: Basis::Reference {
            note: "knowledge/format-modules-vba-xlm.md",
            claim: "help file path at most 260",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/directory.rs",
        name: "LONGEST_DECODED_NAME_SOURCE",
        basis: Basis::Reference {
            note: "knowledge/format-modules-ole2.md",
            claim: "D4, names: a name size over 128 gives no name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/walk.rs",
        name: "DEEPEST_WALKED_LEVEL",
        basis: Basis::Reference {
            note: "knowledge/format-modules-ole2.md",
            claim: "D3, bounds and loops: recursion level over 100 stops the walk",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/walk.rs",
        name: "MOST_STREAMS_WALKED",
        basis: Basis::Reference {
            note: "knowledge/format-modules-ole2.md",
            claim: "D3, bounds and loops: more than 100,000 files stops the walk",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/header.rs",
        name: "LARGEST_SECTOR_SHIFT",
        basis: Basis::Reference {
            note: "knowledge/format-modules-ole2.md",
            claim: "B, the header: sector shift 6 to 28",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/header.rs",
        name: "LARGEST_DOCUMENT",
        basis: Basis::Reference {
            note: "knowledge/format-modules-ole2.md",
            claim: "B, the header: a file longer than INT32_MAX is damaged",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/sectors.rs",
        name: "LARGEST_OFFSET",
        basis: Basis::Reference {
            note: "knowledge/format-modules-ole2.md",
            claim: "C1: an offset past INT32_MAX less the size is clamped",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/objects.rs",
        name: "MOST_OBJECTS",
        basis: Basis::Reference {
            note: "knowledge/format-modules-documents.md",
            claim: "PDF: at most 65,536 objects",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/objects.rs",
        name: "MOST_FILTERS",
        basis: Basis::Reference {
            note: "knowledge/format-modules-documents.md",
            claim: "PDF: 64 filters in a list",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xz/unpacked.rs",
        name: "LARGEST_DICTIONARY",
        basis: Basis::Reference {
            note: "knowledge/format-modules-archives.md",
            claim: "xz exactly, memory: a dictionary over 1 GiB is refused",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xz/unpacked.rs",
        name: "LARGEST_DICTIONARY_PROPERTY",
        basis: Basis::Reference {
            note: "knowledge/format-modules-archives.md",
            claim: "xz exactly, memory: a property over 40 is unsupported",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_chunks.rs",
        name: "LONGEST_CHUNK",
        basis: Basis::Reference {
            note: "knowledge/normaliser-html.md",
            claim: "B1: a chunk of up to 8,191 non-NUL bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_NAME_BYTES",
        basis: Basis::Reference {
            note: "knowledge/normaliser-html.md",
            claim: "a 1,024-byte name buffer",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_VALUE_BYTES",
        basis: Basis::Reference {
            note: "knowledge/normaliser-html.md",
            claim: "a 1,024-byte value buffer",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_ENTITY_NAME_BYTES",
        basis: Basis::Reference {
            note: "knowledge/normaliser-html.md",
            claim: "an entity name of at most 1,024 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_GROUPED_HIGH_BYTES",
        basis: Basis::Reference {
            note: "knowledge/normaliser-html.md",
            claim: "high bytes grouped in threes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "LARGEST_SINGLE_BYTE_ENTITY",
        basis: Basis::Reference {
            note: "knowledge/normaliser-html.md",
            claim: "a numeric entity from 1 to 0xfe gives the single byte",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/script_tokeniser.rs",
        name: "LONGEST_OPERATOR",
        basis: Basis::Reference {
            note: "knowledge/normaliser-html.md",
            claim: "operators: the longest of the next 4, 3, 2 and 1 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/opening.rs",
        name: "LARGEST_ALLOCATION",
        basis: Basis::Reference {
            note: "knowledge/format-modules-archives.md",
            claim: "7z exactly, memory: an allocation over 1 GiB is refused",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/windows_executable.rs",
        name: "MOST_DATA_DIRECTORIES",
        basis: Basis::Reference {
            note: "knowledge/format-modules-executables.md",
            claim: "the smaller of NumberOfRvaAndSizes and 16",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/windows_executable.rs",
        name: "LARGEST_HASHED_SECTION",
        basis: Basis::Reference {
            note: "knowledge/format-modules-executables.md",
            claim: "a section over the allocation cap is not hashed",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/elf.rs",
        name: "MOST_PROGRAM_HEADERS",
        basis: Basis::Reference {
            note: "knowledge/format-modules-executables.md",
            claim: "e_phnum over 128 fails",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/elf.rs",
        name: "MOST_SECTIONS",
        basis: Basis::Reference {
            note: "knowledge/format-modules-executables.md",
            claim: "e_shnum over 256 fails",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/headers.rs",
        name: "LONGEST_NAME_TESTED",
        basis: Basis::Reference {
            note: "knowledge/format-modules-zip.md",
            claim: "the smaller of the name length and 255",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/office_open.rs",
        name: "MOST_STEPS",
        basis: Basis::Reference {
            note: "knowledge/format-modules-zip.md",
            claim: "K1: at most 32 iterations",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/catalogue.rs",
        name: "MOST_OVERLAPS_TOLERATED",
        basis: Basis::Reference {
            note: "knowledge/format-modules-zip.md",
            claim: "more than five overlapping entries fail the index",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/catalogue.rs",
        name: "LARGEST_RECORD_END",
        basis: Basis::Reference {
            note: "knowledge/format-modules-zip.md",
            claim: "C2: a record end past 2^32 is damaged",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail.rs",
        name: "DEEPEST_MIME_NESTING",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/mail/similarity.rs",
        name: "LONGEST_COMPARED",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/pulled.rs",
        name: "MOST_WINDOWS_READ_AGAIN",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/object_dictionary.rs",
        name: "LONGEST_NAME",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/filters.rs",
        name: "MOST_OUTPUT_PER_STEP",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/xz/headers.rs",
        name: "LARGEST_FILTER_PROPERTIES",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/archive_header.rs",
        name: "MOST_CODERS",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/archive_header.rs",
        name: "MOST_CODER_STREAMS",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/header_reader.rs",
        name: "LARGEST_COUNT",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/archive_header.rs",
        name: "LARGEST_PROPERTY_ID",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/archive_header.rs",
        name: "LARGEST_HEADER_TABLE",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/version_information.rs",
        name: "LONGEST_BLOCK",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/scan/src/settings.rs",
        name: "LARGEST_DECODER_HISTORY_TAKEN",
        basis: Basis::Unsettled { issue: 190 },
    },
    RecordedBound {
        path: "crates/scan/src/settings.rs",
        name: "DEEPEST_THE_CALL_STACK_HOLDS",
        basis: Basis::Security {
            risk: "a scan recurses once per level, so a setting past the depth the call stack holds would let a setting overflow the stack",
        },
    },
    RecordedBound {
        path: "crates/scan/src/scan.rs",
        name: "LARGEST_OBJECT_LEFT_UNSCANNED",
        basis: Basis::Reference {
            note: "knowledge/scan-limits.md",
            claim: "an object of 5 bytes or fewer is never scanned",
        },
    },
];
