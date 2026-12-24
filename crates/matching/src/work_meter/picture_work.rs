use super::instructions::all_of;

const INSTRUCTIONS_FOR_A_DECODED_PIXEL: u64 = 150;
const INSTRUCTIONS_FOR_A_PICTURE_PIXEL: u64 = 8;
const INSTRUCTIONS_FOR_A_PICTURE_ROW: u64 = 400;
const INSTRUCTIONS_FOR_A_SHRINKING_TERM: u64 = 2;
const INSTRUCTIONS_FOR_A_KERNEL_EVALUATION: u64 = 300;
const INSTRUCTIONS_FOR_A_PROFILE_BYTE_INFLATED: u64 = 2;
const INSTRUCTIONS_FOR_A_PNG_BYTE_PARSED: u64 = 160;
const INSTRUCTIONS_FOR_A_GIF_BYTE_PARSED: u64 = 1_100;
const INSTRUCTIONS_FOR_A_JPEG_BYTE_PARSED: u64 = 100;
const INSTRUCTIONS_FOR_A_JPEG_BLOCK_SCANNED: u64 = 300;
const INSTRUCTIONS_FOR_A_JPEG_SEGMENT_READ: u64 = 450;
const INSTRUCTIONS_FOR_A_JPEG_HUFFMAN_TABLE_DERIVED: u64 = 40_000;
const INSTRUCTIONS_FOR_A_BMP_BYTE_PARSED: u64 = 100;
const INSTRUCTIONS_FOR_A_TIFF_BYTE_READ: u64 = 1;
const INSTRUCTIONS_FOR_A_TIFF_READ_HANDED: u64 = 150;
const INSTRUCTIONS_FOR_A_TIFF_BYTE_HANDED: u64 = 40;
const INSTRUCTIONS_FOR_A_TIFF_CHUNK_READ: u64 = 4_000;
const INSTRUCTIONS_FOR_A_TIFF_DECODER_STARTED: u64 = 400_000;
const INSTRUCTIONS_FOR_A_TIFF_DIRECTORY_ENTRY: u64 = 300;
const INSTRUCTIONS_FOR_A_TIFF_CLEAR_CODE: u64 = 9_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PictureCounts {
    pub decoded_pixels: u64,
    pub picture_pixels: u64,
    pub rows: u64,
    pub shrinking_terms: u64,
    pub kernel_evaluations: u64,
    pub profile_bytes_inflated: u64,
    pub png_bytes_parsed: u64,
    pub gif_bytes_parsed: u64,
    pub jpeg_bytes_parsed: u64,
    pub jpeg_blocks_scanned: u64,
    pub jpeg_segments_read: u64,
    pub jpeg_huffman_tables_derived: u64,
    pub bmp_bytes_parsed: u64,
    pub tiff_bytes_read: u64,
    pub tiff_reads_handed: u64,
    pub tiff_bytes_handed: u64,
    pub tiff_chunks_read: u64,
    pub tiff_decoders_started: u64,
    pub tiff_directory_entries: u64,
    pub tiff_clear_codes: u64,
}

impl PictureCounts {
    pub const NONE: Self = Self {
        decoded_pixels: 0,
        picture_pixels: 0,
        rows: 0,
        shrinking_terms: 0,
        kernel_evaluations: 0,
        profile_bytes_inflated: 0,
        png_bytes_parsed: 0,
        gif_bytes_parsed: 0,
        jpeg_bytes_parsed: 0,
        jpeg_blocks_scanned: 0,
        jpeg_segments_read: 0,
        jpeg_huffman_tables_derived: 0,
        bmp_bytes_parsed: 0,
        tiff_bytes_read: 0,
        tiff_reads_handed: 0,
        tiff_bytes_handed: 0,
        tiff_chunks_read: 0,
        tiff_decoders_started: 0,
        tiff_directory_entries: 0,
        tiff_clear_codes: 0,
    };

    pub(super) fn instructions(self) -> u64 {
        all_of(&[
            (self.decoded_pixels, INSTRUCTIONS_FOR_A_DECODED_PIXEL),
            (self.picture_pixels, INSTRUCTIONS_FOR_A_PICTURE_PIXEL),
            (self.rows, INSTRUCTIONS_FOR_A_PICTURE_ROW),
            (self.shrinking_terms, INSTRUCTIONS_FOR_A_SHRINKING_TERM),
            (
                self.kernel_evaluations,
                INSTRUCTIONS_FOR_A_KERNEL_EVALUATION,
            ),
            (
                self.profile_bytes_inflated,
                INSTRUCTIONS_FOR_A_PROFILE_BYTE_INFLATED,
            ),
            (self.png_bytes_parsed, INSTRUCTIONS_FOR_A_PNG_BYTE_PARSED),
            (self.gif_bytes_parsed, INSTRUCTIONS_FOR_A_GIF_BYTE_PARSED),
            (self.jpeg_bytes_parsed, INSTRUCTIONS_FOR_A_JPEG_BYTE_PARSED),
            (
                self.jpeg_blocks_scanned,
                INSTRUCTIONS_FOR_A_JPEG_BLOCK_SCANNED,
            ),
            (
                self.jpeg_segments_read,
                INSTRUCTIONS_FOR_A_JPEG_SEGMENT_READ,
            ),
            (
                self.jpeg_huffman_tables_derived,
                INSTRUCTIONS_FOR_A_JPEG_HUFFMAN_TABLE_DERIVED,
            ),
            (self.bmp_bytes_parsed, INSTRUCTIONS_FOR_A_BMP_BYTE_PARSED),
            (self.tiff_bytes_read, INSTRUCTIONS_FOR_A_TIFF_BYTE_READ),
            (self.tiff_reads_handed, INSTRUCTIONS_FOR_A_TIFF_READ_HANDED),
            (self.tiff_bytes_handed, INSTRUCTIONS_FOR_A_TIFF_BYTE_HANDED),
            (self.tiff_chunks_read, INSTRUCTIONS_FOR_A_TIFF_CHUNK_READ),
            (
                self.tiff_decoders_started,
                INSTRUCTIONS_FOR_A_TIFF_DECODER_STARTED,
            ),
            (
                self.tiff_directory_entries,
                INSTRUCTIONS_FOR_A_TIFF_DIRECTORY_ENTRY,
            ),
            (self.tiff_clear_codes, INSTRUCTIONS_FOR_A_TIFF_CLEAR_CODE),
        ])
    }
}
