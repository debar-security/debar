pub enum Basis {
    Format { fact: &'static str },
    Observed { note: &'static str },
    Security { risk: &'static str },
}

pub struct RecordedBound {
    pub path: &'static str,
    pub name: &'static str,
    pub basis: Basis,
}

pub const LEDGER: &[RecordedBound] = &[
    RecordedBound {
        path: "crates/formats/src/iso_9660/directory_records.rs",
        name: "LONGEST_NAME",
        basis: Basis::Format {
            fact: "a directory record stores the length of its name in one byte",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/beside_the_files.rs",
        name: "LARGEST_PARTITION_ENTRIES",
        basis: Basis::Format {
            fact: "writers of partition tables make 128 entries of 128 bytes; a longer table is not handed on and so named",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/directory_records.rs",
        name: "LONGEST_RECORD_READ",
        basis: Basis::Format {
            fact: "a directory record is 33 bytes and a name whose length is stored in one byte",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/placement.rs",
        name: "MOST_DESCRIPTORS_BEFORE_THE_PRIMARY_ONE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-disk-images.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/reference_reading.rs",
        name: "MOST_DIRECTORY_BLOCKS_THE_REFERENCE_READS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-disk-images.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/reference_reading.rs",
        name: "NEXT_DESCRIPTOR_WITHIN",
        basis: Basis::Observed {
            note: "knowledge/format-modules-disk-images.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/path_tables.rs",
        name: "LONGEST_ENTRY",
        basis: Basis::Format {
            fact: "ISO 9660 gives an entry of a path table 8 bytes, a name of up to 255 bytes, whose length is stated in one byte, and a byte of padding",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/rock_ridge.rs",
        name: "LONGEST_NAME",
        basis: Basis::Format {
            fact: "Rock Ridge states POSIX file names, whose longest X/Open gives as 255 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/rock_ridge.rs",
        name: "LONGEST_TARGET",
        basis: Basis::Format {
            fact: "Rock Ridge states POSIX links, whose longest path X/Open gives as 1,024 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/structures_used.rs",
        name: "LONGEST_HEADER_OF_A_FIELD",
        basis: Basis::Format {
            fact: "the System Use Sharing Protocol begins each field with four bytes: two of a signature, a length and a version",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/structures_used.rs",
        name: "LONGEST_PADDING_OF_A_FIELD",
        basis: Basis::Format {
            fact: "ISO 9660 pads a directory record to an even length, so with one byte at most",
        },
    },
    RecordedBound {
        path: "crates/formats/src/iso_9660/structures_used.rs",
        name: "LONGEST_LEFT_IN_A_STRUCTURE",
        basis: Basis::Format {
            fact: "the longest stretch between two fields Debar uses in a structure written once for each file is the 72 bytes of a UDF extended file entry that hold the size of the object, its blocks and its times",
        },
    },
    RecordedBound {
        path: "crates/formats/src/udf/partition_maps.rs",
        name: "MOST_TABLES",
        basis: Basis::Format {
            fact: "the map of a sparable partition has room for the places of four tables",
        },
    },
    RecordedBound {
        path: "crates/formats/src/udf/volume_descriptors.rs",
        name: "LARGEST_BLOCK_BYTES",
        basis: Basis::Format {
            fact: "a block of a UDF volume is a sector of its medium, a power of two from 512 to 32,768 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/encoding_names.rs",
        name: "LONGEST_ENCODING_NAME",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/entities.rs",
        name: "DEEPEST_ENTITY",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/entities.rs",
        name: "MOST_REFERENCES_TO_NO_ENTITY",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/entities.rs",
        name: "MOST_REFERENCES_FOR_EACH_BYTE_READ",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/entities.rs",
        name: "LONGEST_VALUE_OF_ANY_AMPLITUDE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/input.rs",
        name: "LONGEST_NAME",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/input.rs",
        name: "LONGEST_SYSTEM_LITERAL",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/input.rs",
        name: "LONGEST_PUBLIC_LITERAL",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/markup.rs",
        name: "DEEPEST_ELEMENT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/markup.rs",
        name: "DEEPEST_ENTITY_READ_AS_CONTENT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/parser.rs",
        name: "MOST_BYTES_WAITING",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/subset.rs",
        name: "MOST_OPEN_PARAMETERS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/fed_list/subset.rs",
        name: "DEEPEST_GROUP",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/image_of_runs.rs",
        name: "LARGEST_RUN_KEPT",
        basis: Basis::Security {
            risk: "a decoded block is kept in memory between reads, two at a time, so a setting would let a scan hold more than the memory counted for a disk image; a larger block is decoded again when it is read backwards, and that work is charged",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/image_of_runs.rs",
        name: "MOST_RUNS_KEPT",
        basis: Basis::Security {
            risk: "the decoded blocks kept in memory between reads are counted as this many of the largest kept, so a setting would let a scan hold more than the memory counted for a disk image; a block no longer kept is decoded again, and that work is charged",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/image_of_runs.rs",
        name: "LARGEST_BZIP2_BLOCK",
        basis: Basis::Format {
            fact: "a bzip2 stream states its block size as one digit of 100,000 bytes, and the largest digit is 9",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/listed_data.rs",
        name: "DEEPEST_ELEMENT_THE_REFERENCE_READS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/trailer.rs",
        name: "LONGEST_PROPERTY_LIST",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/unpacked_by_the_reference.rs",
        name: "MOST_SECTORS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/order_of_equal_runs.rs",
        name: "LONGEST_SORTED_BY_INSERTION",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/order_of_equal_runs.rs",
        name: "LONGEST_SPLIT_AT_ITS_MIDDLE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/order_of_equal_runs.rs",
        name: "LONGEST_SPLIT_AT_A_MEDIAN_OF_THREE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-dmg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/property_list.rs",
        name: "LONGEST_NAME_KEPT",
        basis: Basis::Format {
            fact: "of the names and values a property list is read for, the longest is `WINDOWS-125`, the start of an encoding's name, and a longer one is told apart by its length",
        },
    },
    RecordedBound {
        path: "crates/formats/src/apple_disk_image/property_list.rs",
        name: "MOST_PREFIXES_KEPT",
        basis: Basis::Security {
            risk: "each element's prefix is looked for among those declared, so a setting would let a scanned file set the work of every tag in it; while so many are declared every prefix counts as declared, so no element is passed over",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads.rs",
        name: "LARGEST_BLOCK",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads.rs",
        name: "MOST_LEAVES",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads/attributes.rs",
        name: "LONGEST_VALUE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads/decompression.rs",
        name: "LARGEST_IN_THE_ATTRIBUTE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads/decompression.rs",
        name: "LARGEST_TABLE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads/trees.rs",
        name: "LARGEST_NODE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads/trees.rs",
        name: "LONGEST_KEYS_OF_THE_CATALOG",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/as_the_reference_reads/trees.rs",
        name: "LONGEST_KEY_OF_THE_EXTENTS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-hfs-plus.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hfs_plus/beyond_the_reference.rs",
        name: "LARGEST_COMPRESSION_ATTRIBUTE",
        basis: Basis::Format {
            fact: "the attribute that says how a file is compressed is read from its record, which lies in one node of the attributes file, and a node's size is a 16-bit number; a larger one is named as damaged",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/links.rs",
        name: "MOST_SHOWN_BYTES",
        basis: Basis::Observed {
            note: "knowledge/links-in-mail.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/links.rs",
        name: "MOST_GROUPED_HIGH_BYTES",
        basis: Basis::Observed {
            note: "knowledge/links-in-mail.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/links.rs",
        name: "LONGEST_ADDRESS_IN_TEXT",
        basis: Basis::Observed {
            note: "knowledge/links-in-mail.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/inflater/end_of_block_check.rs",
        name: "LONGEST_CODE_LENGTH_CODE",
        basis: Basis::Format {
            fact: "a Deflate block gives each code of its code lengths in 3 bits, so the longest is 7 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail.rs",
        name: "LARGEST_TEXT_CHECKED_FOR_LINKS",
        basis: Basis::Observed {
            note: "knowledge/links-in-mail.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode.rs",
        name: "LONGEST_ALIGNMENT_AFTER_THE_SIGNATURE",
        basis: Basis::Format {
            fact: "the PE format aligns each attribute certificate to 8 bytes, so at most 7 bytes of padding follow one",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/digests.rs",
        name: "LONGEST_DIGEST",
        basis: Basis::Format {
            fact: "SHA-512, the longest digest Authenticode names that Debar supports, is 64 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzfse/block_header.rs",
        name: "LONGEST_PACKED_WEIGHT_BITS",
        basis: Basis::Format {
            fact: "the longest code of a weight in a bvx2 header has 14 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzfse/block_header.rs",
        name: "MOST_PACKED_WEIGHT_BYTES",
        basis: Basis::Format {
            fact: "a bvx2 header holds 360 weights of at most 14 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzfse/coded_matches.rs",
        name: "MOST_LITERALS",
        basis: Basis::Format {
            fact: "an LZFSE block holds at most 40,000 literals",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzfse/coded_matches.rs",
        name: "MOST_MATCHES",
        basis: Basis::Format {
            fact: "an LZFSE block holds at most 10,000 matches",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzfse/coded_matches.rs",
        name: "MOST_BITS_FOR_A_MATCH",
        basis: Basis::Format {
            fact: "an LZFSE match takes at most 14 bits for its literal run, 17 for its length and 23 for its distance",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzfse/coded_matches.rs",
        name: "MOST_PAYLOAD_BYTES",
        basis: Basis::Format {
            fact: "10,000 matches of 54 bits take 67,500 bytes, and one more byte may hold unused bits",
        },
    },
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
        path: "crates/formats/src/partition_tables/walk.rs",
        name: "MOST_PARTITIONS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-partition-tables.md",
        },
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
        path: "crates/formats/src/pdf/ciphers.rs",
        name: "MOST_OBJECT_KEY_BYTES",
        basis: Basis::Format {
            fact: "the PDF standard security handler keys an object with the first n + 5 bytes of its digest, at most 16",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/security_handler.rs",
        name: "MOST_RC4_KEY_BITS",
        basis: Basis::Format {
            fact: "the PDF standard security handler's RC4 key is 40 to 128 bits long",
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
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_MEDIA_TYPE_BYTES",
        basis: Basis::Observed {
            note: "knowledge/normaliser-html.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/message.rs",
        name: "MOST_HEADER_BYTES",
        basis: Basis::Observed {
            note: "knowledge/limit-alerts.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/message.rs",
        name: "MOST_HEADERS",
        basis: Basis::Observed {
            note: "knowledge/limit-alerts.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/typed_bounces.rs",
        name: "LONGEST_BOUNCE_START",
        basis: Basis::Observed {
            note: "knowledge/format-modules-text-and-mail.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/walk.rs",
        name: "MOST_PARTS_KEPT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-text-and-mail.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/headers.rs",
        name: "MOST_PARAMETERS_READ",
        basis: Basis::Observed {
            note: "knowledge/limit-alerts.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/stored.rs",
        name: "MOST_BLANK_LED_LINES_IN_A_ROW",
        basis: Basis::Observed {
            note: "knowledge/limit-alerts.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mail/lines.rs",
        name: "MOST_BYTES_A_LINE_READ_TAKES",
        basis: Basis::Observed {
            note: "knowledge/format-modules-text-and-mail.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/project_text.rs",
        name: "LONGEST_PROJECT_NAME",
        basis: Basis::Observed {
            note: "knowledge/format-modules-vba-xlm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/project_text.rs",
        name: "LONGEST_DOCSTRING",
        basis: Basis::Observed {
            note: "knowledge/format-modules-vba-xlm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/project_text.rs",
        name: "LONGEST_HELP_FILE_PATH",
        basis: Basis::Observed {
            note: "knowledge/format-modules-vba-xlm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/biff_records.rs",
        name: "LONGEST_RECORD",
        basis: Basis::Observed {
            note: "knowledge/format-modules-vba-xlm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/biff_records.rs",
        name: "LARGEST_DRAWING_GROUP",
        basis: Basis::Observed {
            note: "knowledge/format-modules-vba-xlm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/directory.rs",
        name: "LONGEST_DECODED_NAME_SOURCE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-ole2.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/hangul3_documents/paragraphs.rs",
        name: "DEEPEST_PARAGRAPH",
        basis: Basis::Observed {
            note: "knowledge/hangul-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/walk.rs",
        name: "DEEPEST_WALKED_LEVEL",
        basis: Basis::Observed {
            note: "knowledge/format-modules-ole2.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/walk.rs",
        name: "MOST_STREAMS_WALKED",
        basis: Basis::Observed {
            note: "knowledge/format-modules-ole2.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/header.rs",
        name: "LARGEST_SECTOR_SHIFT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-ole2.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/header.rs",
        name: "LARGEST_DOCUMENT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-ole2.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/ole2/sectors.rs",
        name: "LARGEST_OFFSET",
        basis: Basis::Observed {
            note: "knowledge/format-modules-ole2.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/objects.rs",
        name: "MOST_OBJECTS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/objects.rs",
        name: "MOST_FILTERS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xz/unpacked.rs",
        name: "LARGEST_DICTIONARY",
        basis: Basis::Observed {
            note: "knowledge/format-modules-archives.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzma2_decoder.rs",
        name: "LARGEST_DICTIONARY_PROPERTY",
        basis: Basis::Observed {
            note: "knowledge/format-modules-archives.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_chunks.rs",
        name: "LONGEST_CHUNK",
        basis: Basis::Observed {
            note: "knowledge/normaliser-html.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/style_images.rs",
        name: "LONGEST_MARK_SPLIT_BY_A_PIECE",
        basis: Basis::Format {
            fact: "the `data:` mark is 5 bytes, so a piece that ends inside it holds at most 4 of its bytes; carrying those finds a mark split between pieces",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_NAME_BYTES",
        basis: Basis::Observed {
            note: "knowledge/normaliser-html.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_VALUE_BYTES",
        basis: Basis::Observed {
            note: "knowledge/normaliser-html.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_ENTITY_NAME_BYTES",
        basis: Basis::Observed {
            note: "knowledge/normaliser-html.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "MOST_GROUPED_HIGH_BYTES",
        basis: Basis::Observed {
            note: "knowledge/normaliser-html.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/html/page_normaliser.rs",
        name: "LARGEST_SINGLE_BYTE_ENTITY",
        basis: Basis::Observed {
            note: "knowledge/normaliser-html.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/coder_bytes.rs",
        name: "MOST_END_MARKER_BYTES",
        basis: Basis::Format {
            fact: "an LZMA end marker is 16 modelled bits of at most 6.05 bits each and 26 direct ones, under 16 bytes, and the range coder ends with 5 more",
        },
    },
    RecordedBound {
        path: "crates/formats/src/tar/extended_records.rs",
        name: "LONGEST_EXTENDED_RECORD",
        basis: Basis::Format {
            fact: "an extended attribute is at most 64 KiB, which is 88 KiB in base64 with its name before it",
        },
    },
    RecordedBound {
        path: "crates/formats/src/tar/extended_records.rs",
        name: "LONGEST_KEY",
        basis: Basis::Format {
            fact: "the longest key looked for in the blocks of an extended header is SCHILY.realsize, 15 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/tar/extended_records.rs",
        name: "LONGEST_START_OF_A_LINE",
        basis: Basis::Format {
            fact: "a record's length, the key size and a 64-bit number take at most 47 bytes, and a record in which more digits or blanks come before is named",
        },
    },
    RecordedBound {
        path: "crates/formats/src/tar/extended_records.rs",
        name: "LONGEST_RECORD_START",
        basis: Basis::Format {
            fact: "the length that starts an extended record is a 64-bit number of at most 20 digits and a space",
        },
    },
    RecordedBound {
        path: "crates/formats/src/unix_path.rs",
        name: "LONGEST_PATH",
        basis: Basis::Format {
            fact: "a path on Unix is at most 4,096 bytes with the zero byte that ends it",
        },
    },
    RecordedBound {
        path: "crates/formats/src/unix_path.rs",
        name: "LONGEST_NAME_IN_A_PATH",
        basis: Basis::Format {
            fact: "a name between two slashes of a Unix path is at most 255 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_files.rs",
        name: "LONGEST_TAIL_AN_ENCODER_LEAVES",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/seven_zip/opening.rs",
        name: "LARGEST_ALLOCATION",
        basis: Basis::Observed {
            note: "knowledge/format-modules-archives.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/windows_executable.rs",
        name: "MOST_DATA_DIRECTORIES",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/windows_executable.rs",
        name: "LARGEST_HASHED_SECTION",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/elf.rs",
        name: "MOST_PROGRAM_HEADERS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/elf.rs",
        name: "MOST_SECTIONS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/zip64_records.rs",
        name: "LOCATORS_ARE_LOOKED_FOR_WITHIN",
        basis: Basis::Security {
            risk: "programs find a ZIP64 locator up to 28 bytes ahead of its place, so a setting below that would let an archive they read differently be reported clean",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/headers.rs",
        name: "LONGEST_NAME_TESTED",
        basis: Basis::Observed {
            note: "knowledge/format-modules-zip.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/office_open.rs",
        name: "MOST_STEPS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-zip.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/catalogue.rs",
        name: "MOST_OVERLAPS_TOLERATED",
        basis: Basis::Observed {
            note: "knowledge/format-modules-zip.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/catalogue.rs",
        name: "LARGEST_RECORD_END",
        basis: Basis::Observed {
            note: "knowledge/format-modules-zip.md",
        },
    },
    RecordedBound {
        path: "crates/scan/src/settings.rs",
        name: "DEEPEST_THE_CALL_STACK_HOLDS",
        basis: Basis::Security {
            risk: "a scan recurses once per level, so a setting past the depth the call stack holds would let a setting overflow the stack",
        },
    },
    RecordedBound {
        path: "crates/formats/src/context.rs",
        name: "LARGEST_OBJECT_LEFT_UNSCANNED",
        basis: Basis::Observed {
            note: "knowledge/scan-limits.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/certificates.rs",
        name: "LONGEST_KEY_USAGE",
        basis: Basis::Observed {
            note: "knowledge/authenticode.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/certificates.rs",
        name: "LONGEST_MODULUS",
        basis: Basis::Observed {
            note: "knowledge/authenticode.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/rsa.rs",
        name: "LONGEST_EXPONENT",
        basis: Basis::Security {
            risk: "the public exponent of a key read from a scanned file sets the work of one modular exponentiation, so a setting past 32 bits would let one signature in a scanned file spend the whole trust allowance in a single step",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/certificates.rs",
        name: "LONGEST_SIGNATURE",
        basis: Basis::Observed {
            note: "knowledge/authenticode.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/certificates.rs",
        name: "MOST_UNUSED_BITS",
        basis: Basis::Observed {
            note: "knowledge/authenticode.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/encoded_elements.rs",
        name: "LONGEST_HEADER",
        basis: Basis::Observed {
            note: "knowledge/authenticode.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/authenticode/encoded_elements.rs",
        name: "LONGEST_FIELD_READ",
        basis: Basis::Observed {
            note: "knowledge/authenticode.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/cabinet/catalogue.rs",
        name: "LONGEST_STRING_READ",
        basis: Basis::Observed {
            note: "knowledge/format-modules-cab.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/cabinet/files.rs",
        name: "LARGEST_FILE_END",
        basis: Basis::Observed {
            note: "knowledge/format-modules-cab.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/autoit/members.rs",
        name: "LONGEST_KIND_READ",
        basis: Basis::Observed {
            note: "knowledge/format-modules-autoit.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/cpio/header.rs",
        name: "LARGEST_HEADER_BYTES",
        basis: Basis::Format {
            fact: "the newc header, 6 magic bytes and 13 eight-digit hexadecimal fields, is 110 bytes, the largest of the CPIO header layouts",
        },
    },
    RecordedBound {
        path: "crates/formats/src/cpio/name.rs",
        name: "LONGEST_NAME_READ",
        basis: Basis::Observed {
            note: "knowledge/format-modules-cpio.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/bzip2_stream.rs",
        name: "LARGEST_BLOCK",
        basis: Basis::Format {
            fact: "a bzip2 block holds at most 900,000 bytes, and an ALZ block, which gives no level, is one of the highest level",
        },
    },
    RecordedBound {
        path: "crates/formats/src/alz/records.rs",
        name: "LARGEST_WIDTH",
        basis: Basis::Format {
            fact: "an ALZ member gives its sizes in 1, 2, 4 or 8 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/alz/members.rs",
        name: "LARGEST_MEMBER_LEFT_UNSCANNED",
        basis: Basis::Observed {
            note: "knowledge/format-modules-egg-alz.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/egg/texts.rs",
        name: "LARGEST_SIZE_IN_TWO_BYTES",
        basis: Basis::Format {
            fact: "an EGG field gives its size in two bytes, or in four where its flag says so, which no writer needs for a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/decoded_child.rs",
        name: "LARGEST_WRITE_PAST_A_LIMIT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-archives.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/mach_o.rs",
        name: "LARGEST_ALIGNMENT_EXPONENT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/mach_o.rs",
        name: "MOST_COMMANDS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/mach_o.rs",
        name: "MOST_SECTIONS_IN_A_SEGMENT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/windows_executable_icons/icon_bitmap.rs",
        name: "LARGEST_SIDE",
        basis: Basis::Observed {
            note: "knowledge/pe-icons.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/executable_layout/windows_executable_icons/icon_scaling.rs",
        name: "LARGEST_MEASURED_SIDE",
        basis: Basis::Observed {
            note: "knowledge/pe-icons.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/mach_o_universal.rs",
        name: "MOST_SLICES",
        basis: Basis::Observed {
            note: "knowledge/format-modules-executables.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pdf/document_parts.rs",
        name: "HEADER_SEARCHED_WITHIN",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder/lookup_table.rs",
        name: "LONGEST_CODE",
        basis: Basis::Format {
            fact: "a Deflate code is at most 15 bits long",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder/lookup_table.rs",
        name: "LONGEST_CODE_BITS",
        basis: Basis::Format {
            fact: "a Deflate code is at most 15 bits long",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder/history.rs",
        name: "MOST_BYTES_A_UNIT_COPIES",
        basis: Basis::Format {
            fact: "a Deflate copy is at most 258 bytes long",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder.rs",
        name: "MOST_BITS_A_CODED_UNIT_READS",
        basis: Basis::Format {
            fact: "one Deflate literal or copy is at most 48 bits: a 15-bit length code, 5 extra length bits, a 15-bit distance code and 13 extra distance bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder.rs",
        name: "MOST_SYMBOLS_DECODED_BETWEEN_CHARGES",
        basis: Basis::Security {
            risk: "the decoder charges the scan work limit for its symbols in batches of this many, so a setting past it would let decoding run that much further before the limit sees its work, and one batch's charge pass the most the work meter takes in a single charge",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder.rs",
        name: "MOST_LITERAL_LENGTH_CODES",
        basis: Basis::Format {
            fact: "Deflate defines 286 literal and length codes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder.rs",
        name: "MOST_DISTANCE_CODES",
        basis: Basis::Format {
            fact: "Deflate defines 30 distance codes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/deflate_decoder.rs",
        name: "LARGEST_WINDOW_BITS",
        basis: Basis::Format {
            fact: "a zlib stream's window is at most 2 to the 15th bytes, a window-bits value of 15",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzma_decoder.rs",
        name: "LARGEST_COMBINED",
        basis: Basis::Format {
            fact: "the LZMA properties byte is (pb * 5 + lp) * 9 + lc with pb and lp at most 4 and lc at most 8, so at most 224",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzma_decoder.rs",
        name: "LARGEST_POSITION_STATES",
        basis: Basis::Format {
            fact: "LZMA position bits are at most 4, so there are at most 16 position states",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzma_decoder.rs",
        name: "LARGEST_LITERAL_STATE_BITS",
        basis: Basis::Format {
            fact: "LZMA literal context bits are at most 8 and literal position bits at most 4, so literal states take at most 12 bits and the probability tables at most 0x300 << 12 two-byte literal probabilities plus the fixed ones, about 6.3 MB, reserved fallibly",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzma_decoder.rs",
        name: "LONGEST_MATCH",
        basis: Basis::Format {
            fact: "an LZMA match or repeated match copies at most 2 + 8 + 8 + 255 = 273 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzma_decoder.rs",
        name: "LONGEST_EARLIER_READ",
        basis: Basis::Format {
            fact: "a read of earlier LZMA output is one match of at most 273 bytes and the byte after it, which the literal that may follow the match is coded against",
        },
    },
    RecordedBound {
        path: "crates/formats/src/file_system_volume.rs",
        name: "LARGEST_EXT_BLOCK_SIZE_EXPONENT",
        basis: Basis::Format {
            fact: "an ext2, ext3 or ext4 volume's block size is 1,024 bytes shifted left by its superblock's field, at most 6, so 64 KiB",
        },
    },
    RecordedBound {
        path: "crates/formats/src/filtered_history.rs",
        name: "LARGEST_DELTA_DISTANCE",
        basis: Basis::Format {
            fact: "an xz delta filter's distance is its one property byte plus one, so at most 256",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzma_decoder.rs",
        name: "LONGEST_SYMBOL_INPUT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-swf.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/flash/lzma_body.rs",
        name: "LARGEST_DICTIONARY",
        basis: Basis::Observed {
            note: "knowledge/format-modules-swf.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/upx_packed_executables.rs",
        name: "LARGEST_IMAGE",
        basis: Basis::Observed {
            note: "knowledge/upx.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/upx_packed_executables/attempts.rs",
        name: "LARGEST_SKEW",
        basis: Basis::Observed {
            note: "knowledge/upx.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/upx_packed_executables/nrv_streams.rs",
        name: "LARGEST_OFFSET_STEP",
        basis: Basis::Observed {
            note: "knowledge/upx.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/upx_packed_executables/nrv_streams.rs",
        name: "LARGEST_LENGTH_STEP",
        basis: Basis::Observed {
            note: "knowledge/upx.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/upx_packed_executables/nrv_streams.rs",
        name: "LARGEST_LENGTH_BEFORE_ITS_TWO",
        basis: Basis::Observed {
            note: "knowledge/upx.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/upx_packed_executables/nrv_streams.rs",
        name: "LARGEST_OFFSET_HIGH_PART",
        basis: Basis::Observed {
            note: "knowledge/upx.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/packed_executables/rebuilt_executable.rs",
        name: "LARGEST_REBUILT_SECTIONS",
        basis: Basis::Observed {
            note: "knowledge/fsg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/packed_executables/rebuilt_executable.rs",
        name: "MOST_REBUILT_SECTIONS",
        basis: Basis::Observed {
            note: "knowledge/fsg.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pespin_packed_executables.rs",
        name: "LARGEST_SECTION_DATA",
        basis: Basis::Observed {
            note: "knowledge/pespin.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/pespin_packed_executables.rs",
        name: "LARGEST_FILE_COPY",
        basis: Basis::Observed {
            note: "knowledge/pespin.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/petite_packed_executables.rs",
        name: "LARGEST_IMAGE",
        basis: Basis::Observed {
            note: "knowledge/petite.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/petite_packed_executables/table.rs",
        name: "MOST_SECTION_RECORDS",
        basis: Basis::Observed {
            note: "knowledge/petite.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/aspack_packed_executables/blocks.rs",
        name: "LONGEST_BLOCK_LEFT_UNFIXED",
        basis: Basis::Observed {
            note: "knowledge/aspack.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/aspack_packed_executables.rs",
        name: "LARGEST_IMAGE",
        basis: Basis::Observed {
            note: "knowledge/aspack.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/wwpack_packed_executables.rs",
        name: "LARGEST_ALLOCATION",
        basis: Basis::Observed {
            note: "knowledge/wwpack.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/yc_packed_executables/emulator.rs",
        name: "MOST_JUMPS_IN_A_CALL",
        basis: Basis::Observed {
            note: "knowledge/yc.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/yc_packed_executables.rs",
        name: "LARGEST_FILE_COPY",
        basis: Basis::Observed {
            note: "knowledge/yc.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/arj/code_tables.rs",
        name: "LONGEST_CODE",
        basis: Basis::Format {
            fact: "an ARJ code is at most 16 bits long",
        },
    },
    RecordedBound {
        path: "crates/formats/src/arj/code_tables.rs",
        name: "MOST_BRANCHES_FOLLOWED",
        basis: Basis::Format {
            fact: "an ARJ code table has 1,019 branches, so a longer walk goes round in them",
        },
    },
    RecordedBound {
        path: "crates/formats/src/arj/headers.rs",
        name: "LARGEST_BASIC_HEADER",
        basis: Basis::Format {
            fact: "an ARJ basic header is at most 2,600 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/arj/huffman_decoder.rs",
        name: "LONGEST_SHORT_LENGTH",
        basis: Basis::Format {
            fact: "an ARJ code length up to 6 is written in 3 bits, and a longer one is counted out",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lha/code_table.rs",
        name: "LONGEST_CODE",
        basis: Basis::Format {
            fact: "an LHA code table must use every code, so none of its codes is longer than its symbols are many, and no table of an LHA format can state a complete code longer than 19 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lha/headers.rs",
        name: "MOST_EXTENSIONS_BEHIND_A_MARK",
        basis: Basis::Security {
            risk: "an archive can hold a false header every few bytes, all leading into one long chain of extensions; following each through at most 32, five times what archivers write, keeps the work in step with the file, and a header that has more is named as damage",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lha/headers.rs",
        name: "LARGEST_NAME",
        basis: Basis::Format {
            fact: "a level 2 LHA header, its names and all, is at most 65,535 bytes; a longer name, which only another level could state, is cut there and named as damage",
        },
    },
    RecordedBound {
        path: "crates/formats/src/instruction_decoding.rs",
        name: "LONGEST_INSTRUCTION",
        basis: Basis::Observed {
            note: "knowledge/disassembly-and-emulation.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/signature_program/host_calls.rs",
        name: "LONGEST_NEEDLE",
        basis: Basis::Observed {
            note: "knowledge/signature-programs.md",
        },
    },
    RecordedBound {
        path: "crates/scan/src/not_scanned.rs",
        name: "LONGEST_START_TESTED",
        basis: Basis::Format {
            fact: "a compressed SWF file starts with the three bytes CWS or ZWS, the longest start any kind left unopened is told by",
        },
    },
    RecordedBound {
        path: "crates/formats/src/zip/bytes_in_use.rs",
        name: "LONGEST_DESCRIPTOR",
        basis: Basis::Format {
            fact: "a ZIP data descriptor is at most its four-byte mark, a four-byte checksum and two eight-byte sizes, 24 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/comment_text.rs",
        name: "LONGEST_COMMENT_TEXT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/headers.rs",
        name: "LARGEST_COMMENT_READ",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/names.rs",
        name: "LONGEST_NAME_FIELD",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/names.rs",
        name: "LONGEST_NAME_PASSED",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/names.rs",
        name: "LONGEST_WIDE_NAME",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar5_headers.rs",
        name: "LARGEST_HEADER",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar5_declared_fields.rs",
        name: "LONGEST_NUMBER",
        basis: Basis::Format {
            fact: "a RAR 5 variable-length integer carries 7 bits per byte and holds at most 64 bits, so it is at most 10 bytes long",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar5_blocks.rs",
        name: "MOST_SIZE_BYTES",
        basis: Basis::Format {
            fact: "a RAR 5 compressed block states its size in one to three bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/ppmd_model.rs",
        name: "LARGEST_FREQUENCY",
        basis: Basis::Format {
            fact: "PPMd variant H rescales a context once a symbol's frequency passes 124",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/ppmd_model.rs",
        name: "LONGEST_SUFFIX_CHAIN",
        basis: Basis::Format {
            fact: "PPMd variant H models orders up to 64, so a context has at most 64 suffixes above the root",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/ppmd_units.rs",
        name: "LARGEST_BLOCK_UNITS",
        basis: Basis::Format {
            fact: "PPMd variant H's memory allocator hands out blocks of 1 to 128 units of 12 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/ppmd_units.rs",
        name: "LARGEST_INDEX",
        basis: Basis::Format {
            fact: "PPMd variant H's memory allocator keeps 38 sizes of free block",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar_codes.rs",
        name: "LONGEST_CODE_BITS",
        basis: Basis::Format {
            fact: "RAR 5 code lengths are four-bit values, so at most 15 bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar5_decoder.rs",
        name: "LARGEST_FILTER_BLOCK",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar5-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar5_output.rs",
        name: "WRITTEN_AT_THE_LATEST_WITHIN",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar5-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar_window.rs",
        name: "LARGEST_WINDOW",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar5-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar_window.rs",
        name: "LARGEST_WRITE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar5-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_filter_records.rs",
        name: "LARGEST_PROGRAM",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_filter_records.rs",
        name: "MOST_FILTERS_WAITING",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_filter_records.rs",
        name: "MOST_PROGRAMS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_releases.rs",
        name: "RELEASED_WITHIN",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar15_decoder.rs",
        name: "LARGEST_WEIGHT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar15-20-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar20_tables.rs",
        name: "MOST_CHANNELS",
        basis: Basis::Format {
            fact: "a RAR 2.0 audio table header holds its channel count less one in 2 bits, so 1 to 4 channels",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_decoder.rs",
        name: "UNFILTERED_RELEASED_WITHIN",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar15-20-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_transforms.rs",
        name: "LARGEST_PREDICTED_BLOCK",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_transforms.rs",
        name: "MOST_AUDIO_CHANNELS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar3_transforms.rs",
        name: "MOST_DELTA_CHANNELS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar3-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rar/rar5_output.rs",
        name: "MOST_FILTERS_WAITING",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rar5-decoder.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/help_file/header.rs",
        name: "LARGEST_CHUNK",
        basis: Basis::Observed {
            note: "knowledge/format-modules-chm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/help_file/header.rs",
        name: "LARGEST_CHUNK_BYTES",
        basis: Basis::Observed {
            note: "knowledge/format-modules-chm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/help_file/header.rs",
        name: "MOST_CHUNKS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-chm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/help_file/numbers.rs",
        name: "MOST_BYTES",
        basis: Basis::Format {
            fact: "a number in a help file's listing holds seven bits a byte and at most 63 bits, so at most nine bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/help_file/section.rs",
        name: "LARGEST_TABLE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-chm.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzx.rs",
        name: "LONGEST_LENGTH_HEADER",
        basis: Basis::Format {
            fact: "an LZX main-tree symbol carries a length header of 0 to 7, and 7 means a length-tree symbol follows",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzx.rs",
        name: "LARGEST_EXTRA_BITS",
        basis: Basis::Format {
            fact: "an LZX position slot carries at most 17 extra bits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/lzx/codes.rs",
        name: "LONGEST_CODE_BITS",
        basis: Basis::Format {
            fact: "LZX code lengths run from 0 to 16 bits",
        },
    },
    RecordedBound {
        path: "crates/scan/src/settings.rs",
        name: "LARGEST_VBA_MODULE",
        basis: Basis::Observed {
            note: "knowledge/format-modules-vba-xlm.md",
        },
    },
    RecordedBound {
        path: "crates/scan/src/settings.rs",
        name: "MOST_EXTRA_BYTES_HELD_TAKEN",
        basis: Basis::Security {
            risk: "extra content is held in memory and never spilled, so a `memory.extra-content` past this would let a setting make one scan hold memory without bound",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rtf/embedded_objects.rs",
        name: "LONGEST_CLASS_NAME",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rtf.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/rtf/tokens.rs",
        name: "LONGEST_CONTROL_WORD",
        basis: Basis::Observed {
            note: "knowledge/format-modules-rtf.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive.rs",
        name: "LARGEST_HEADER",
        basis: Basis::Security {
            risk: "a header that claims half the file as its own would have it handed on and not named as bytes nothing accounts for",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive.rs",
        name: "LARGEST_CHECKSUM_OR_KEY",
        basis: Basis::Security {
            risk: "a table that calls any stretch of the file a checksum would have it pass without a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/every_member.rs",
        name: "MOST_MEMBERS_OPEN_AT_ONCE",
        basis: Basis::Security {
            risk: "elements opened in one another without end would each hold their fields",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "LONGEST_REFERENCE_IN_TEXT",
        basis: Basis::Format {
            fact: "the longest reference the known programs write in a text, &quot;, is 6 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "LONGEST_PLAIN_TAG",
        basis: Basis::Security {
            risk: "a table written otherwise than the known programs write theirs would pass without a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "LONGEST_PLAIN_NAME",
        basis: Basis::Security {
            risk: "a table written otherwise than the known programs write theirs would pass without a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "MOST_PLAIN_ATTRIBUTES",
        basis: Basis::Security {
            risk: "a table written otherwise than the known programs write theirs would pass without a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "DEEPEST_PLAIN_ELEMENT",
        basis: Basis::Security {
            risk: "a table written otherwise than the known programs write theirs would pass without a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "MOST_DIGITS_OF_A_PLAIN_NUMBER",
        basis: Basis::Security {
            risk: "a table written otherwise than the known programs write theirs would pass without a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "MOST_HEXADECIMAL_DIGITS_OF_A_CHARACTER",
        basis: Basis::Format {
            fact: "the last character of Unicode, U+10FFFF, has 6 hexadecimal digits",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form.rs",
        name: "LONGEST_RUN_OF_SPACES_KEPT_AS_A_NAME",
        basis: Basis::Observed {
            note: "knowledge/format-modules-archives.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/plain_form/different_names.rs",
        name: "MOST_DIFFERENT_NAMES",
        basis: Basis::Security {
            risk: "the reference's XML library stops at a table once its dictionary of names is full, and a table with too many would pass without a name",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xar_archive/unpacked.rs",
        name: "LARGEST_LZMA_DICTIONARY",
        basis: Basis::Observed {
            note: "knowledge/format-modules-archives.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/characters.rs",
        name: "MOST_BYTES_IN_A_CHARACTER",
        basis: Basis::Format {
            fact: "UTF-8 writes a character in at most 4 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/names.rs",
        name: "LONGEST_LOCAL_NAME_COMPARED",
        basis: Basis::Format {
            fact: "transferEncoding, the longest name of an element or attribute that holds content or says how it is encoded, is 16 bytes, and compatibleDocument, the longest an HWPML reader passes over, 18",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/names.rs",
        name: "LONGEST_NAME",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/strict.rs",
        name: "DEEPEST_ELEMENTS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/strict.rs",
        name: "LONGEST_PIECE_OF_TEXT",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/strict.rs",
        name: "LONGEST_SHORT_VALUE_AS_WRITTEN",
        basis: Basis::Security {
            risk: "a value of the file's own length would be read a second time to resolve the references in it",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/strict/tags.rs",
        name: "MOST_ATTRIBUTES_OF_A_TAG",
        basis: Basis::Security {
            risk: "a tag of millions of attributes would hold and sort a list of their names as large as the file",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/strict/tags.rs",
        name: "MOST_PREFIXES_IN_SCOPE",
        basis: Basis::Security {
            risk: "each element would be compared with every prefix a hostile file declares",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/text.rs",
        name: "MOST_BYTES_IN_A_CHARACTER",
        basis: Basis::Format {
            fact: "UTF-8 writes a character in at most 4 bytes",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml/transcoded/names.rs",
        name: "LONGEST_NAME_OF_AN_ENCODING",
        basis: Basis::Format {
            fact: "the longest name of an encoding the reference's library reads is shorter than 64 bytes; a longer one is of none, and its document is named",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml_documents.rs",
        name: "START_OF_A_PDF_SOUGHT_WITHIN",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml_documents/active_mime.rs",
        name: "START_SOUGHT_WITHIN",
        basis: Basis::Security {
            risk: "a search for the compressed data through a whole file that only starts as ActiveMime would try every byte of it",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml_documents/base64_text.rs",
        name: "MOST_PADDING",
        basis: Basis::Format {
            fact: "base64 pads its last group of 4 characters with at most 2 signs",
        },
    },
    RecordedBound {
        path: "crates/formats/src/xml_documents/walk.rs",
        name: "MOST_ELEMENTS_ABOVE_ONE_THE_REFERENCE_READS",
        basis: Basis::Observed {
            note: "knowledge/format-modules-documents.md",
        },
    },
];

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
