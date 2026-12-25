#![forbid(unsafe_code)]

mod accounts;
mod any_partition;
mod apple_disk_image;
mod arj;
mod aspack_packed_executables;
mod authenticode;
mod autoit;
mod auxiliary_content;
mod beyond_the_reference;
mod big_endian;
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
mod context;
mod cpio;
mod decoded_child;
mod decoded_window;
mod decoder_history;
mod decoding;
mod decoding_tally;
mod deflate_decoder;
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
mod hfs_plus;
mod html;
mod in_place_sort;
mod inflater;
mod installer_payloads;
mod instruction_decoding;
mod kept_window;
mod lha;
mod limits;
mod little_endian;
mod lzfse;
mod lzma2_decoder;
mod lzma_decoder;
mod lzma_history;
mod lzma_range_coder;
mod mach_o_universal;
mod mail;
mod mew_packed_executables;
mod module;
mod nspack_packed_executables;
mod object;
mod ole1_package;
mod ole2;
mod ole2_behind_its_size;
mod packed_executables;
mod partition_kind;
mod partition_tables;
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
mod repeated_byte;
mod resource_fork;
mod rtf;
mod scan_room;
mod seven_zip;
mod signature_program;
mod solid_blocks;
mod stands_unopened;
mod szdd;
mod tables_read;
mod tar;
mod tnef;
mod unopened_format;
mod upack_packed_executables;
mod upx_packed_executables;
mod utf_16;
mod volume_behind_another_mark;
mod walk_state;
mod want_of_work;
mod windows_executable_sections;
mod windows_executable_signatures;
mod wwpack_packed_executables;
mod xml_document;
mod xz;
mod yc_packed_executables;
mod zip;
mod zlib_stream;

pub use accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, ContentOwed, DecodedRun, DecodingEnd,
    Holds, Named, ReadFrom, Settlement, StatesBytesInUse, WhereItLies, everything_in,
};
pub use authenticode::HELD_CERTIFICATE_BYTES;
pub use byte_store::{ByteStore, Production, StoreError, StoreFault, released_unfinished};
pub use context::{
    CharacterReferences, ContentBeingScanned, ContentSwitches, ContextOfTheObject, HookPoints,
    ItsMember, LARGEST_OBJECT_LEFT_UNSCANNED, LinksInMail, LzwStreams, ModuleContext,
    NormalisedText, PageScripts, PartOutcome, PartitionTablesOpened, Residence, ScannedFor,
    SignatureTrust, Unpacker, UnpackersSwitchedOn, UnprovedExtraContent, ViewSizeBound,
    WorkBeyondTheReference,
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
    DocumentAction, EncryptedContent, Fact, LeftByASwitch, MacroLanguage, PartitionTable,
    ScriptLanguage, Unsupported,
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
pub use module::{
    AfterTheEntry, ContainerEntry, ExtentFound, FeatureSwitch, FormatModule, HeaderCheck,
    LeftOutOfAFind, ListedMember, MembersReadInside, ModuleError, ModuleOutput, ObjectWindow,
    OpenedByAMarkAlone, Part, PartBytes, PartRole, PartSource, Settled, Stage, ToldByItsListing,
    ToldInSeveralWays, TrustJudged, TrustJudgement, nothing_left_unopened,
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
pub use flash::{FLASH_FILES, FlashFiles};
pub use gzip::{GZIP_FILES, GzipFiles};
pub use hangul3_documents::{HANGUL_3_DOCUMENTS, Hangul3Documents};
pub use hfs_plus::{HFS_PLUS_VOLUMES, HfsPlusVolumes};
pub use html::{HTML_PAGES, HtmlPages, links_in};
pub use installer_payloads::{INSTALLER_PAYLOADS, InstallerPayloads};
pub use instruction_decoding::{InstructionRecord, LONGEST_INSTRUCTION, instruction_record};
pub use lha::{LHA_ARCHIVES, LhaArchives};
pub use mach_o_universal::{MACH_O_UNIVERSAL_BINARIES, MachOUniversalBinaries};
pub use ole2::{OLE2_DOCUMENTS, Ole2Documents};
pub use ole2_behind_its_size::{OLE2_DOCUMENTS_BEHIND_THEIR_SIZE, Ole2DocumentsBehindTheirSize};
pub use packed_executables::{PACKED_EXECUTABLES, PackedExecutables};
pub use partition_tables::{
    APPLE_PARTITION_MAPS, DISKS_OF_ANY_KIND, DisksWithPartitionTables, GUID_PARTITION_TABLES,
    GUID_PARTITION_TABLES_OF_LARGER_SECTORS, MASTER_BOOT_RECORDS, holds_an_mbr_partition_table,
};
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
pub use tables_read::TablesRead;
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
    &RAR_ARCHIVES,
    &TAR_ARCHIVES,
    &CPIO_ARCHIVES,
    &ARJ_ARCHIVES,
    &AUTOIT_SCRIPTS,
    &LHA_ARCHIVES,
    &APPLE_DISK_IMAGES,
    &HFS_PLUS_VOLUMES,
    &MASTER_BOOT_RECORDS,
    &GUID_PARTITION_TABLES,
    &GUID_PARTITION_TABLES_OF_LARGER_SECTORS,
    &APPLE_PARTITION_MAPS,
    &PARTITIONS_OF_ANY_KIND,
    &TNEF_FILES,
    &MACH_O_UNIVERSAL_BINARIES,
    &OLE2_DOCUMENTS,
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

pub const BUILT_IN_MODULES_FOR_ANY_KIND: &[&dyn OpenedByAMarkAlone] = &[&DISKS_OF_ANY_KIND];
