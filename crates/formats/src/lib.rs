#![forbid(unsafe_code)]

mod accounts;
mod after_an_archives_end;
mod alz;
mod any_partition;
mod apple_disk_image;
mod arj;
mod aspack_packed_executables;
mod authenticode;
mod autoit;
mod auxiliary_content;
mod beyond_the_reference;
mod branch_checkpoints;
mod branch_conversion;
mod byte_store;
mod byte_stream;
mod bzip2;
mod bzip2_stream;
mod cabinet;
mod charged_list;
pub use charged_list::ChargedItems;
mod compressed_bits;
mod compressed_input;
mod context;
mod cpio;
mod decoded_child;
mod decoded_folder;
mod decoded_window;
mod decoder_history;
mod decoding;
mod decoding_tally;
mod deflate_decoder;
mod egg;
mod encoded_text;
mod executable_layout;
mod facts;
mod file_system_volume;
mod filter_chain;
mod filtered_history;
mod flash;
mod folder_kept;
mod fsg_packed_executables;
mod gzip;
mod hangul3_documents;
mod held_bytes;
mod help_file;
mod html;
mod in_place_sort;
mod inflater;
mod installer_payloads;
mod instruction_decoding;
mod kept_output;
mod kept_window;
mod lha;
mod limits;
mod little_endian;
mod lzfse;
mod lzma2_decoder;
mod lzma_decoder;
mod lzma_history;
mod lzma_range_coder;
mod lzx;
mod mach_o_universal;
mod mail;
mod mbr_partition_table;
mod mew_packed_executables;
mod module;
mod nspack_packed_executables;
mod object;
mod ole1_package;
mod ole2;
mod ole2_behind_its_size;
mod onenote;
mod packed_executables;
mod pdf;
mod pespin_packed_executables;
mod petite_packed_executables;
mod picture_fingerprint;
mod places_handed_on;
mod plain_text;
mod prefix_codes;
mod program_buffers;
mod program_content;
mod pulled;
mod rar;
mod raw_deflate_stream;
mod resource_fork;
mod rtf;
mod scan_room;
mod seven_zip;
mod signature_program;
mod solid_blocks;
mod stands_unopened;
mod szdd;
mod tar;
mod tnef;
mod unix_path;
mod unopened_format;
mod unread_bytes;
mod upack_packed_executables;
mod upx_packed_executables;
mod utf_16;
mod volume_behind_another_mark;
mod walk_state;
mod window_digest;
mod windows_executable_sections;
mod windows_executable_signatures;
mod wwpack_packed_executables;
mod xml_document;
mod xz;
mod yc_packed_executables;
mod zip;

pub use accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, ContentOwed, DecodedRun, DecodingEnd,
    Holds, Named, ReadFrom, Settlement, StatesBytesInUse, WhereItLies, everything_in,
};
pub use alz::{ALZ_ARCHIVES, AlzArchives};
pub use authenticode::HELD_CERTIFICATE_BYTES;
pub use byte_store::{ByteStore, Production, StoreError, StoreFault, released_unfinished};
pub use context::{
    CharacterReferences, ContentBeingScanned, ContentSwitches, ContextOfTheObject, HookPoints,
    ItsMember, LARGEST_OBJECT_LEFT_UNSCANNED, LinksInMail, LzwStreams, ModuleContext,
    NormalisedText, PageScripts, PartOutcome, Residence, ScannedFor, SignatureTrust, Unpacker,
    UnpackersSwitchedOn, UnprovedExtraContent, ViewSizeBound, WorkBeyondTheReference,
};
pub use debar_image_decoding::PictureFormat;
pub use decoded_child::LARGEST_WRITE_PAST_A_LIMIT;
pub use decoder_history::{DecoderHistoryHeld, DecoderMemory};
pub use decoding::{Decoding, Filled};
pub use deflate_decoder::{DeflateDecoded, DeflateDecoder, DeflateStop};
pub use encoded_text::{EncodedDataInAText, EncodedText};
pub use executable_layout::{
    ExecutableIcons, executable_icons, executable_layout, program_executable_facts,
};
pub use facts::{
    DocumentAction, EncryptedContent, Fact, LeftByASwitch, MacroLanguage, ScriptLanguage,
    Unsupported,
};
pub use file_system_volume::{FileSystemVolume, file_system_volume};
pub use held_bytes::{
    BoundedMemory, ChargedRoom, GrowingRoom, HeldBytes, HeldPieces, Pieces, ProducedBytesHeld,
    bytes_held_by,
};
pub use limits::{Limit, Reached, Room};
pub use lzfse::Lzfse;
pub use lzma_decoder::{
    EarlierOutput, EarlierRead, HistoryNotAllocated, LzmaBounds, LzmaDecoded, LzmaDecoder,
    LzmaProperties, LzmaStop, NoEarlierOutput,
};
pub use lzma2_decoder::{Lzma2Decoded, Lzma2Decoder, Lzma2Stop};
pub use mail::{DEEPEST_MIME_NESTING, MAIL_MESSAGES, MailMessages};
pub use mbr_partition_table::holds_an_mbr_partition_table;
pub use module::{
    AfterTheEntry, ContainerEntry, ExtentFound, FeatureSwitch, FormatModule, HeaderCheck,
    LeftOutOfAFind, ListedMember, MembersReadInside, ModuleError, ModuleOutput, ObjectWindow, Part,
    PartBytes, PartRole, PartSource, Settled, Stage, ToldByItsListing, ToldInSeveralWays,
    TrustJudged, TrustJudgement, nothing_left_unopened,
};
pub use object::{Object, ReadApart, ReadingCharged, Regenerable, ReleasedLater};
pub use picture_fingerprint::{
    PictureFingerprint, WhyNoFingerprint, fingerprint_picture, recognised_picture,
};
pub use places_handed_on::{PlaceOfAPart, PlacesHandedOn, TakenByTheScan};
pub use scan_room::ScanRoom;
pub use stands_unopened::{StandsUnopenedIn, stands_unopened};
pub use volume_behind_another_mark::{holds_a_btrfs_volume, holds_a_guid_partition_table};

pub use any_partition::{PARTITIONS_OF_ANY_KIND, PartitionsOfAnyKind};
pub use apple_disk_image::{APPLE_DISK_IMAGES, AppleDiskImages};
pub use arj::{ARJ_ARCHIVES, ArjArchives};
pub use autoit::{AUTOIT_SCRIPTS, AutoItScripts};
pub use auxiliary_content::AuxiliaryContentKept;
pub use bzip2::{BZIP2_FILES, Bzip2Files};
pub use cabinet::{CABINET_ARCHIVES, CabinetArchives};
pub use cpio::{CPIO_ARCHIVES, CpioArchives};
pub use egg::{EGG_ARCHIVES, EggArchives};
pub use flash::{FLASH_FILES, FlashFiles};
pub use gzip::{GZIP_FILES, GzipFiles};
pub use hangul3_documents::{HANGUL_3_DOCUMENTS, Hangul3Documents};
pub use help_file::{HELP_FILES, HelpFiles};
pub use html::{HTML_PAGES, HtmlPages, links_in};
pub use installer_payloads::{INSTALLER_PAYLOADS, InstallerPayloads};
pub use instruction_decoding::{InstructionRecord, LONGEST_INSTRUCTION, instruction_record};
pub use lha::{LHA_ARCHIVES, LhaArchives};
pub use mach_o_universal::{MACH_O_UNIVERSAL_BINARIES, MachOUniversalBinaries};
pub use ole2::{OLE2_DOCUMENTS, Ole2Documents};
pub use ole2_behind_its_size::{OLE2_DOCUMENTS_BEHIND_THEIR_SIZE, Ole2DocumentsBehindTheirSize};
pub use onenote::{ONENOTE_SECTIONS, OneNoteSections};
pub use packed_executables::{PACKED_EXECUTABLES, PackedExecutables};
pub use pdf::{
    PDF_DOCUMENTS, PdfDocuments, STREAM_DECODING_HELD_BYTES as PDF_STREAM_DECODING_HELD_BYTES,
};
pub use plain_text::{PLAIN_TEXT, PlainText, SCRIPT_TEXT, ScriptText};
pub use program_buffers::{
    BUFFER_PAGE_BYTES, ProgramBuffer, ProgramBuffers, ProgramBuffersInMemory, bytes_in_whole_pages,
};
pub use program_content::{Admitted, ContentCollected, HandedBack, ProgramContent, ScanEnded};
pub use rar::{RAR_ARCHIVES, RarArchives};
pub use rtf::{DEFAULT_DEEPEST_RTF_OBJECT_DATA, RTF_DOCUMENTS, RtfDocuments};
pub use seven_zip::{SEVEN_ZIP_ARCHIVES, SevenZipArchives};
pub use signature_program::{
    ExecutableFacts, ExecutableHeaders, ExecutableSectionFacts, ProgramBounds, ProgramFault,
    ProgramHost, ProgramLimit, ProgramRun, RunEnd, RunFailure, SUBSIGNATURE_FACTS, ScanTimeCharge,
    TriggerFacts, run_program, run_program_charged,
};
pub use solid_blocks::SolidBlocksKept;
pub use szdd::{SZDD_FILES, SzddFiles};
pub use tar::{TAR_ARCHIVES, TarArchives};
pub use tnef::{TNEF_FILES, TnefFiles};
pub use unopened_format::{UnopenedFormat, unopened_format};
pub use walk_state::WALK_STATE_HELD_PER_LEVEL_BYTES;
pub use windows_executable_sections::{WINDOWS_EXECUTABLE_SECTIONS, WindowsExecutableSections};
pub use windows_executable_signatures::{
    WINDOWS_EXECUTABLE_SIGNATURES, WindowsExecutableSignatures,
};
pub use xml_document::{XmlDocument, office_document_in_xml};
pub use xz::{XZ_FILES, XzFiles};
pub use zip::{ZIP_ARCHIVES, ZipArchives};

pub const BUILT_IN_MODULES: &[&dyn FormatModule] = &[
    &ZIP_ARCHIVES,
    &GZIP_FILES,
    &BZIP2_FILES,
    &XZ_FILES,
    &SZDD_FILES,
    &SEVEN_ZIP_ARCHIVES,
    &CABINET_ARCHIVES,
    &HELP_FILES,
    &RAR_ARCHIVES,
    &TAR_ARCHIVES,
    &CPIO_ARCHIVES,
    &EGG_ARCHIVES,
    &ALZ_ARCHIVES,
    &ARJ_ARCHIVES,
    &AUTOIT_SCRIPTS,
    &LHA_ARCHIVES,
    &APPLE_DISK_IMAGES,
    &PARTITIONS_OF_ANY_KIND,
    &TNEF_FILES,
    &MACH_O_UNIVERSAL_BINARIES,
    &OLE2_DOCUMENTS,
    &ONENOTE_SECTIONS,
    &OLE2_DOCUMENTS_BEHIND_THEIR_SIZE,
    &HANGUL_3_DOCUMENTS,
    &PDF_DOCUMENTS,
    &FLASH_FILES,
    &RTF_DOCUMENTS,
    &HTML_PAGES,
    &MAIL_MESSAGES,
    &PLAIN_TEXT,
    &SCRIPT_TEXT,
    &WINDOWS_EXECUTABLE_SECTIONS,
    &WINDOWS_EXECUTABLE_SIGNATURES,
    &PACKED_EXECUTABLES,
    &INSTALLER_PAYLOADS,
];
