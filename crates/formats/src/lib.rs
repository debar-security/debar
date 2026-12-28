#![forbid(unsafe_code)]

mod accounts;
mod active_mime;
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
mod big_endian;
mod binhex;
mod branch_checkpoints;
mod branch_conversion;
mod btrfs;
mod byte_store;
mod byte_stream;
mod bzip2;
mod bzip2_stream;
mod cabinet;
mod charged_instructions;
mod charged_list;
pub use charged_list::{ChargedItems, ChargedList};
mod compressed_bits;
mod compressed_input;
mod context;
mod cpio;
mod cryptff;
mod decoded_child;
mod decoded_folder;
mod decoded_window;
mod decoder_history;
mod decoding;
mod decoding_tally;
mod deflate_decoder;
mod disk_layouts;
mod document_at_a_hook_point;
mod egg;
mod encoded_scripts;
mod encoded_text;
mod executable_layout;
mod facts;
mod file_infectors;
mod file_system_volume;
mod filter_chain;
mod filtered_history;
mod flash;
mod folder_kept;
mod formats;
mod fsg_packed_executables;
mod gaps;
mod gzip;
mod hangul3_documents;
mod held_bytes;
mod help_file;
mod hfs_plus;
mod html;
mod in_place_sort;
mod inflated_bytes;
mod inflater;
mod install_shield;
mod installer_payloads;
mod instruction_decoding;
mod iso_9660;
mod kept_output;
mod kept_window;
mod lha;
mod limits;
mod lines_read;
mod little_endian;
mod lzfse;
mod lzma2_decoder;
mod lzma_decoder;
mod lzma_history;
mod lzma_range_coder;
mod lzx;
mod mach_o_universal;
mod made_again;
mod mail;
mod memory_held;
mod mew_packed_executables;
mod module;
mod nspack_packed_executables;
mod nullsoft_installer;
mod object;
mod object_windows;
mod ole1_package;
mod ole2;
mod ole2_behind_its_size;
mod onenote;
mod packed_executables;
mod partition_kind;
mod partition_tables;
mod pdf;
mod pespin_packed_executables;
mod petite_packed_executables;
mod picture_fingerprint;
mod places_handed_on;
mod plain_text;
mod ppmd_coding;
mod ppmd_model;
mod ppmd_units;
mod prefix_codes;
mod program_buffers;
mod program_content;
mod pulled;
mod rar;
mod raw_deflate_stream;
mod read_ahead;
mod repeated_byte;
mod resource_fork;
mod riff;
mod rtf;
mod scan_room;
mod self_extracting;
mod seven_zip;
mod signature_program;
mod solid_blocks;
mod stands_unopened;
mod stated_twice;
mod strided_bytes;
mod symbian;
mod szdd;
mod tables_read;
mod tar;
mod tnef;
mod udf;
mod unix_path;
mod unopened_format;
mod unpacking;
mod unread_bytes;
mod upack_packed_executables;
mod upx_packed_executables;
mod utf_16;
mod uuencoded_files;
mod want_of_work;
mod where_it_ends;
mod window_digest;
mod windows_executable_sections;
mod windows_executable_signatures;
mod windows_executables;
mod wwpack_packed_executables;
mod xar_archive;
mod xml;
mod xml_document;
mod xml_documents;
mod xz;
mod yc_packed_executables;
mod zip;
mod zlib_stream;

pub use accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, ContentOwed, DecodedRun, DecodingEnd,
    Holds, JudgedWhole, Named, RawSectors, ReadBy, ReadFrom, Settlement, StatesBytesInUse,
    WhereItLies, everything_in,
};
pub use after_an_archives_end::{BehindTheBlanks, behind_the_blanks, what_stands_behind};
pub use alz::{ALZ_ARCHIVES, AlzArchives};
pub use authenticode::{HELD_CERTIFICATE_BYTES, TrustMemory};
pub use byte_store::{ByteStore, Production, StoreError, StoreFault, released_unfinished};
pub use context::{
    CharacterReferences, ContentBeingScanned, ContentSwitches, ContextOfTheObject, HookPoints,
    InfectorLookedFor, InfectorsLookedFor, ItsMember, LARGEST_OBJECT_LEFT_UNSCANNED, LzwStreams,
    ModuleContext, NamesOfMailParts, NormalisedText, OpenedAs, PageScripts, PartOutcome,
    PartitionTablesOpened, Residence, RoomToMatchAlone, ScannedFor, SignatureTrust,
    TextsFoundToBePages, TextsInMail, Unpacker, UnpackersSwitchedOn, UnprovedExtraContent,
    ViewSizeBound, WorkBeyondTheReference,
};
pub use debar_image_decoding::PictureFormat;
pub use decoded_child::LARGEST_WRITE_PAST_A_LIMIT;
pub use decoder_history::{
    DECODERS_HOLD_BESIDE_A_PICTURE_OR_SCRIPT, DecoderHistoryHeld, DecoderMemory, RoomAsked,
    RoomLent,
};
pub use decoding::{Decoding, Filled};
pub use deflate_decoder::{DeflateDecoded, DeflateDecoder, DeflateStop};
pub use disk_layouts::{DiskLayouts, WhereAVolumeIsSought, disk_layouts_of};
pub use document_at_a_hook_point::{
    DocumentAtAHookPoint, DocumentHookPoint, DocumentObject, DocumentPhase, DocumentPointReached,
    NoSuchObject, ObjectExtracted,
};
pub use encoded_text::{EncodedDataInAText, EncodedText};
pub use executable_layout::{
    DEFAULT_MOST_EXECUTABLE_IMPORTS, ExecutableIcons, ExecutableImports, ImportsDigested,
    ImportsWanted, RoomForVersionInformation, executable_icons, executable_imports,
    executable_layout, program_executable_facts,
};
pub use facts::{
    DocumentAction, EncryptedContent, Fact, FileInfector, LeftByASwitch, MacroLanguage,
    MagistrBody, PartitionTable, ScriptLanguage, Unsupported,
};
pub use file_system_volume::FileSystemVolume;
pub use held_bytes::{
    BoundedMemory, ChargedRoom, GrowingRoom, HeldBytes, HeldPieces, Pieces, ProducedBytesHeld,
    bytes_held_by,
};
pub use iso_9660::{ISO_9660_IMAGES, Iso9660Images};
pub use limits::{Limit, Reached, Room};
pub use lines_read::{AlreadyRead, Decoded, LinesRead, OpenedMessage, ReadBecause};
pub use lzfse::Lzfse;
pub use lzma_decoder::{
    EarlierOutput, EarlierRead, HistoryNotAllocated, LzmaBounds, LzmaDecoded, LzmaDecoder,
    LzmaProperties, LzmaStop, NoEarlierOutput,
};
pub use lzma2_decoder::{Lzma2Decoded, Lzma2Decoder, Lzma2Stop};
pub use mail::{DEEPEST_MIME_NESTING, MAIL_MESSAGES, MailMessages};
pub use module::{
    AfterTheEntry, ContainerEntry, ExtentFound, FeatureSwitch, FormatModule, HeaderCheck,
    IfItFails, JudgedBytesInNoMember, LeftOutOfAFind, ListedMember, MembersReadInside, ModuleError,
    ModuleOutput, ObjectWindow, OpenedByAMarkAlone, OpenedByItsBeginning, Part, PartBytes,
    PartRole, PartSource, ReadAgainAs, ReadAs, Settled, Stage, ToldByItsListing, TrustJudged,
    TrustJudgement, ViewOf, nothing_left_unopened,
};
pub use nullsoft_installer::{
    NULLSOFT_INSTALLERS, NullsoftInstallers, a_program_holds_an_unopened_installer,
};
pub use object::{Object, ReadApart, ReadingCharged, Regenerable, ReleasedLater};
pub use object_windows::ObjectWindows;
pub use picture_fingerprint::{
    PictureFingerprint, WhyNoFingerprint, fingerprint_picture, recognised_picture,
};
pub use places_handed_on::{PlaceOfAPart, PlacesHandedOn, TakenByTheScan};
pub use scan_room::ScanRoom;
pub use stands_unopened::{StandsUnopenedIn, stands_unopened};
pub use udf::{UDF_IMAGES, UdfImages};

pub use active_mime::{ACTIVE_MIME_FILES, ActiveMimeFiles};
pub use any_partition::{PARTITIONS_OF_ANY_KIND, PartitionsOfAnyKind};
pub use apple_disk_image::{APPLE_DISK_IMAGES, AppleDiskImages};
pub use arj::{ARJ_ARCHIVES, ArjArchives};
pub use autoit::{AUTOIT_SCRIPTS, AutoItScripts, starts_a_compiled_autoit_script};
pub use auxiliary_content::AuxiliaryContentKept;
pub use binhex::{BINHEX_FILES, BinHexFiles};
pub use bzip2::{BZIP2_FILES, Bzip2Files};
pub use cabinet::{CABINET_ARCHIVES, CabinetArchives};
pub use cpio::{CPIO_ARCHIVES, CpioArchives};
pub use egg::{EGG_ARCHIVES, EggArchives};
pub use flash::{FLASH_FILES, FlashFiles};
pub use formats::{
    BUILT_IN_MODULES, FORMATS, Format, KindShownByItsMarks, formats_marked_away_from_the_first_byte,
};
pub use gzip::{GZIP_FILES, GzipFiles};
pub use hangul3_documents::{HANGUL_3_DOCUMENTS, Hangul3Documents};
pub use help_file::{HELP_FILES, HelpFiles};
pub use hfs_plus::{HFS_PLUS_VOLUMES, HfsPlusVolumes};
pub use html::{
    HTML_PAGES, HtmlPages, LinksInAText, SoughtInAText, TextInMail, TextRead, WIDE_HTML_PAGES,
    WidePages, narrowed_unit, text_read_as_a_page,
};
pub use install_shield::{
    INSTALL_SHIELD_PACKAGES, INSTALL_SHIELD_PROGRAMS, InstallShieldPackages, InstallShieldPrograms,
};
pub use installer_payloads::{INSTALLER_PAYLOADS, InstallerPayloads};
pub use instruction_decoding::{InstructionRecord, LONGEST_INSTRUCTION, instruction_record};
pub use lha::{LHA_ARCHIVES, LhaArchives};
pub use mach_o_universal::{MACH_O_UNIVERSAL_BINARIES, MachOUniversalBinaries};
pub use mail::{
    BytesBefore, MessagesOpened, PlacesOnceDecoded, base64_is_the_same_once_decoded_up_to,
    without_blanks_at_the_end,
};
pub use ole2::{OLE2_DOCUMENTS, Ole2Documents};
pub use ole2_behind_its_size::{OLE2_DOCUMENTS_BEHIND_THEIR_SIZE, Ole2DocumentsBehindTheirSize};
pub use onenote::{ONENOTE_SECTIONS, OneNoteSections};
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
pub use riff::{RIFF_FILES, RiffFiles};
pub use rtf::{DEFAULT_DEEPEST_RTF_OBJECT_DATA, RTF_DOCUMENTS, RtfDocuments};
pub use seven_zip::{SEVEN_ZIP_ARCHIVES, SevenZipArchives};
pub use signature_program::{
    ExecutableFacts, ExecutableHeaders, ExecutableSectionFacts, GlobalsBetweenRuns, ObjectOrigin,
    ProgramBounds, ProgramFault, ProgramHost, ProgramLimit, ProgramRun, RunEnd, RunFailure, RunsOn,
    SUBSIGNATURE_FACTS, ScanTimeCharge, TriggerFacts, WhereAProgramRuns, run_program,
    run_program_charged,
};
pub use solid_blocks::SolidBlocksKept;
pub use symbian::{SYMBIAN_PACKAGES, SymbianPackages};
pub use szdd::{SZDD_FILES, SzddFiles};
pub use tables_read::TablesRead;
pub use tar::{TAR_ARCHIVES, TarArchives};
pub use tnef::{TNEF_FILES, TnefFiles};
pub use unopened_format::{UnopenedFormat, unopened_format};
pub use where_it_ends::{
    EndsOfAnObject, WhereItEnds, ends_told_by_the_format_of, is_followed_behind_another,
};
pub use windows_executable_sections::{WINDOWS_EXECUTABLE_SECTIONS, WindowsExecutableSections};
pub use windows_executable_signatures::{
    WINDOWS_EXECUTABLE_SIGNATURES, WindowsExecutableSignatures,
};
pub use xar_archive::{XAR_ARCHIVES, XarArchives};
pub use xml_document::{XmlDocument, office_document_in_xml};
pub use xml_documents::{
    EXCEL_XML_DOCUMENTS, HANGUL_XML_DOCUMENTS, WORD_XML_DOCUMENTS, XML_DATA_PACKAGES, XmlDocuments,
};
pub use xz::{XZ_FILES, XzFiles};
pub use zip::{ZIP_ARCHIVES, ZipArchives};

pub const BUILT_IN_MODULES_FOR_ANY_KIND: &[&dyn OpenedByAMarkAlone] =
    &[&DISKS_OF_ANY_KIND, &ACTIVE_MIME_FILES];

pub const BUILT_IN_MODULES_KNOWN_BY_A_BEGINNING: &[&dyn OpenedByItsBeginning] = &[&MAIL_MESSAGES];
