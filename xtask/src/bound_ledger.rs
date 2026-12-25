#[derive(Debug, PartialEq, Eq)]
pub enum Basis {
    Format { fact: String },
    Observed { note: String },
    Security { risk: String },
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecordedBound {
    pub path: String,
    pub name: String,
    pub basis: Basis,
}

pub struct UnsettledBound {
    pub path: &'static str,
    pub name: &'static str,
}

pub const UNSETTLED_HELD_BY: u32 = 190;

pub const UNSETTLED: &[UnsettledBound] = &[
    UnsettledBound {
        path: "crates/formats/src/bzip2_stream.rs",
        name: "LONGEST_RUN_WEIGHT",
    },
    UnsettledBound {
        path: "crates/formats/src/mail.rs",
        name: "DEEPEST_MIME_NESTING",
    },
    UnsettledBound {
        path: "crates/formats/src/mail/similarity.rs",
        name: "LONGEST_COMPARED",
    },
    UnsettledBound {
        path: "crates/formats/src/pdf/object_dictionary.rs",
        name: "LONGEST_NAME",
    },
    UnsettledBound {
        path: "crates/formats/src/pdf/filters.rs",
        name: "MOST_OUTPUT_PER_STEP",
    },
    UnsettledBound {
        path: "crates/formats/src/xz/headers.rs",
        name: "LARGEST_FILTER_PROPERTIES",
    },
    UnsettledBound {
        path: "crates/formats/src/seven_zip/archive_header.rs",
        name: "MOST_CODERS",
    },
    UnsettledBound {
        path: "crates/formats/src/seven_zip/archive_header.rs",
        name: "MOST_CODER_STREAMS",
    },
    UnsettledBound {
        path: "crates/formats/src/seven_zip/header_reader.rs",
        name: "LARGEST_COUNT",
    },
    UnsettledBound {
        path: "crates/formats/src/seven_zip/archive_header.rs",
        name: "LARGEST_HEADER_TABLE",
    },
    UnsettledBound {
        path: "crates/formats/src/executable_layout/version_information.rs",
        name: "LONGEST_BLOCK",
    },
    UnsettledBound {
        path: "crates/scan/src/settings.rs",
        name: "LARGEST_DECODER_HISTORY_TAKEN",
    },
];
