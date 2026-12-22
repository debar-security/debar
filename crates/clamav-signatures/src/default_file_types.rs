use debar_image::{ObjectKind, Placement};

use crate::extended_lines::Offset;
use crate::file_type_lines::{
    MagicLine, MagicTarget, MalformedFileTypeLine, ReadFileTypeLine, read_recognition,
};

struct FileMagics {
    found: ObjectKind,
    offset: u32,
    magics: Magics,
}

enum Magics {
    Bytes(&'static [&'static [u8]]),
    CompiledPythonNumbers(&'static [u16]),
}

struct Mark {
    found: ObjectKind,
    placement: Placement,
    pieces: &'static [&'static [Piece]],
}

enum Piece {
    Bytes(&'static [u8]),
    OneOf(&'static [u8]),
    AnyBytes(usize),
    AnyByteWithAHighHalfOf(&'static [u8]),
    AnyOf(&'static [&'static [u8]]),
    EachAsAPatternOfItsOwn(&'static [&'static [u8]]),
    Between { fewest: u32, most: u32 },
    AnyDistance,
}

const fn at_start(found: ObjectKind, magics: &'static [&'static [u8]]) -> FileMagics {
    at(0, found, magics)
}

const fn at(offset: u32, found: ObjectKind, magics: &'static [&'static [u8]]) -> FileMagics {
    FileMagics {
        found,
        offset,
        magics: Magics::Bytes(magics),
    }
}

const fn compiled_python(numbers: &'static [u16]) -> FileMagics {
    FileMagics {
        found: ObjectKind::PythonCompiled,
        offset: 0,
        magics: Magics::CompiledPythonNumbers(numbers),
    }
}

const TIERS_A_LATER_ONE_WINS: [&[FileMagics]; 7] = [
    GIVES_WAY_TO_A_TAR_HEADER,
    TAR_HEADER,
    GIVES_WAY_TO_A_PARTITION_TABLE,
    GUID_PARTITION_TABLE,
    OLE2_AFTER_ITS_LENGTH,
    DECIDED_BY_ITS_FIRST_BYTES,
    TENSORFLOW_LITE_IDENTIFIER,
];

const GIVES_WAY_TO_A_TAR_HEADER: &[FileMagics] = &[
    at_start(ObjectKind::WindowsExecutable, &[b"MZ"]),
    at_start(ObjectKind::Elf, &[b"\x7fELF"]),
    at_start(ObjectKind::Arj, &[b"\x60\xea"]),
    at_start(ObjectKind::Bzip2, &[b"BZh"]),
    at_start(ObjectKind::Gzip, &[b"\x1f\x8b"]),
    at_start(ObjectKind::MicrosoftSzdd, &[b"SZDD"]),
    at_start(ObjectKind::Rar, &[b"Rar!"]),
    at_start(ObjectKind::Zip, &[b"PK\x03\x04", b"PK00PK\x03\x04"]),
    at_start(
        ObjectKind::BinHex,
        &[b"(This file must be converted with BinHex 4.0)"],
    ),
    at_start(ObjectKind::CryptFf, &[b"\xb6\xb9\xac\xae\xfe\xff\xff\xff"]),
    at_start(ObjectKind::ScriptEncoded, &[b"#@~^"]),
    at_start(ObjectKind::Tnef, &[b"\x78\x9f\x3e\x22"]),
    at_start(ObjectKind::Uuencoded, &[b"begin "]),
    at_start(ObjectKind::MicrosoftHelp, &[b"ITSF"]),
    at_start(ObjectKind::Ole2, &[COMPOUND_FILE_SIGNATURE]),
    at_start(
        ObjectKind::Mail,
        &[
            b"Date: ",
            b"Delivered-To: ",
            b"Delivery-date: ",
            b"Envelope-to: ",
            b"For: ",
            b"From ",
            b"From: ",
            b"Message-ID: ",
            b"Message-Id: ",
            b"Received: ",
            b"Return-Path: ",
            b"Return-path: ",
            b"Subject: ",
            b"To: ",
            b"X-Apparently-To: ",
            b"X-EVS",
            b"X-Envelope-From: ",
            b"X-Original-To: ",
            b"X-Real-To: ",
            b"X-Sieve: ",
            b"X-Symantec-",
            b"X-UIDL: ",
            b">From ",
            b"Hi. This is the qmail-send",
            b"v:\nReceived: ",
            b"v:\r\nReceived: ",
        ],
    ),
    at_start(ObjectKind::Graphics, &[b"BM"]),
    at_start(ObjectKind::Riff, &[b"RIFF", b"RIFX"]),
    at_start(
        ObjectKind::Ignored,
        &[b".RMF", b"ID3", b"OggS", b"\xff\xfb\x90", b"SIP-HIT (SIP/H"],
    ),
];

const TAR_HEADER: &[FileMagics] = &[at(257, ObjectKind::PosixTar, &[b"ustar"])];

const GIVES_WAY_TO_A_PARTITION_TABLE: &[FileMagics] = &[
    at_start(
        ObjectKind::MachO,
        &[
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
        ],
    ),
    at_start(ObjectKind::CpioNewc, &[b"070701"]),
    at_start(ObjectKind::CpioCrc, &[b"070702"]),
    at_start(ObjectKind::CpioOdc, &[b"070707"]),
    at_start(ObjectKind::CpioOld, &[b"\x71\xc7", b"\xc7\x71"]),
    at_start(ObjectKind::MicrosoftCabinet, &[b"MSCF\0\0\0\0"]),
    at_start(ObjectKind::PosixTar, &[b"[aliases]"]),
    at_start(ObjectKind::SevenZip, &[b"7z\xbc\xaf\x27\x1c"]),
    at_start(ObjectKind::Xar, &[b"xar!"]),
    at_start(ObjectKind::Xz, &[b"\xfd7zXZ\0"]),
    at_start(ObjectKind::Pdf, &[b"%PDF-"]),
    at_start(ObjectKind::Mail, &[b"Received-SPF: "]),
    at_start(ObjectKind::Flash, &[b"FWS"]),
    at_start(ObjectKind::Graphics, &[b"\0\0\0\x0cjP  \r\n\x87\n"]),
    at_start(ObjectKind::BinaryData, &[b"\0\0\x01\xb3", b"\0\0\x01\xba"]),
    at_start(
        ObjectKind::Ignored,
        &[
            b"SQLite format 3\0",
            b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7",
            b"\x37\x7f\x06\x82\0\x2d\xe2\x18",
            b"\x37\x7f\x06\x83\0\x2d\xe2\x18",
            b"SYMC\x01\0",
        ],
    ),
];

const GUID_PARTITION_TABLE: &[FileMagics] =
    &[at(512, ObjectKind::GuidPartitionTable, &[b"EFI PART"])];

const OLE2_AFTER_ITS_LENGTH: &[FileMagics] =
    &[at(4, ObjectKind::HangulOle2, &[COMPOUND_FILE_SIGNATURE])];

const DECIDED_BY_ITS_FIRST_BYTES: &[FileMagics] = &[
    at_start(ObjectKind::Alz, &[b"ALZ\x01"]),
    at_start(ObjectKind::Egg, &[b"EGGA"]),
    at_start(
        ObjectKind::Zip,
        &[b"PK\x03\x03PK\x03\x04", b"PK\x07\x08PK\x03\x04"],
    ),
    at_start(
        ObjectKind::Hangul3,
        &[b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05"],
    ),
    at_start(
        ObjectKind::OneNote,
        &[b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"],
    ),
    at_start(ObjectKind::PostScript, &[b"%!PS-Adobe-"]),
    at_start(ObjectKind::RichText, &[b"{\\rt"]),
    at_start(
        ObjectKind::WindowsShortcut,
        &[b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"],
    ),
    at_start(ObjectKind::Flash, &[b"CWS", b"ZWS"]),
    at_start(ObjectKind::Gif, &[b"GIF"]),
    at_start(ObjectKind::Jpeg, &[b"\xff\xd8\xff"]),
    at_start(ObjectKind::Png, &[b"\x89PNG"]),
    at_start(ObjectKind::Tiff, &[b"II*\0", b"MM"]),
    at_start(
        ObjectKind::AiModel,
        &[b"GGUF\x01\0\0\0", b"GGUF\x02\0\0\0", b"GGUF\x03\0\0\0"],
    ),
    compiled_python(COMPILED_PYTHON_1_3_TO_3_7),
    compiled_python(COMPILED_PYPY_2_7_AND_3_7_TO_3_9),
    at_start(
        ObjectKind::PythonCompiled,
        COMPILED_PYTHON_1_0_TO_1_2_AS_THE_REFERENCE_LISTS_THEM,
    ),
    at_start(
        ObjectKind::ScannerMetadata,
        &[b"{\n  \"Magic\":\"CLAMJSONv0\""],
    ),
];

const TENSORFLOW_LITE_IDENTIFIER: &[FileMagics] = &[at(4, ObjectKind::AiModel, &[b"TFL3"])];

const COMPOUND_FILE_SIGNATURE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const COMPILED_PYTHON_1_0_TO_1_2_AS_THE_REFERENCE_LISTS_THEM: &[&[u8]] =
    &[b"\x02\x09\x99\0", b"\x03\x09\x99\0"];

const COMPILED_PYTHON_1_3_TO_3_7: &[u16] = &[
    11913, 5892, 20121, 50428, 50429, 50823, 50824, 60202, 60203, 60717, 60718, 62011, 62012,
    62021, 62041, 62051, 62061, 62062, 62071, 62081, 62091, 62092, 62101, 62111, 62121, 62131,
    62132, 62151, 62161, 62162, 62171, 62181, 62191, 62201, 62211, 62212, 3000, 3010, 3020, 3030,
    3040, 3050, 3060, 3061, 3071, 3081, 3091, 3101, 3103, 3111, 3131, 3141, 3151, 3160, 3170, 3180,
    3190, 3200, 3210, 3220, 3230, 3250, 3260, 3270, 3280, 3290, 3300, 3310, 3320, 3330, 3340, 3350,
    3351, 3360, 3361, 3370, 3371, 3372, 3373, 3375, 3376, 3377, 3378, 3379, 3390, 3391,
];
const COMPILED_PYPY_2_7_AND_3_7_TO_3_9: &[u16] = &[62218, 3568, 256, 336];
const COMPILED_PYTHON_NUMBER_END: &[u8] = b"\r\n";

const PARTITION_MAGICS: &[FileMagics] = &[at(
    1024,
    ObjectKind::HfsPlusPartition,
    &[b"H+\0\x04", b"HX\0\x05"],
)];

const BYTES_MARKING_A_KIND_ANYWHERE: &[(ObjectKind, &[&[u8]])] = &[
    (
        ObjectKind::Html,
        &[
            b"<HTML>", b"<Html>", b"<html>", b"<HEAD>", b"<Head>", b"<head>", b"<IFRAME",
            b"<iframe", b"<IMG", b"<Img", b"<img", b"<OBJECT", b"<Object", b"<object", b"<SCRIPT",
            b"<Script", b"<script", b"<TABLE", b"<table",
        ],
    ),
    (ObjectKind::ZipSelfExtracting, &[b"PK\x03\x04"]),
    (ObjectKind::RarSelfExtracting, &[b"Rar!\x1a\x07\0"]),
    (ObjectKind::SevenZipSelfExtracting, &[b"7z\xbc\xaf\x27\x1c"]),
    (ObjectKind::CabinetSelfExtracting, &[b"MSCF\0\0\0\0"]),
    (
        ObjectKind::NullsoftInstaller,
        &[b"\xef\xbe\xad\xdeNullsoftInst"],
    ),
    (ObjectKind::XmlDataPackage, &[b"<xdp:xdp"]),
];

const ANYWHERE: Placement = Placement::Anywhere;
const AT_THE_START: Placement = Placement::FromStart {
    distance: 0,
    shift: 0,
};
const THIRD_BYTE: Placement = Placement::FromStart {
    distance: 2,
    shift: 0,
};

const fn within_the_first(shift: u32) -> Placement {
    Placement::FromStart { distance: 0, shift }
}

const fn up_to(most: u32) -> Piece {
    Piece::Between { fewest: 0, most }
}

const FROM_LINE: &[Piece] = &[
    Piece::Bytes(b"\n"),
    Piece::OneOf(b"Ff"),
    Piece::Bytes(b"rom: "),
];
const RECEIVED_LINE: &[Piece] = &[
    Piece::Bytes(b"\n"),
    Piece::OneOf(b"Rr"),
    Piece::Bytes(b"eceived: "),
];
const MESSAGE_IDENTIFIER_LINE: &[Piece] = &[
    Piece::Bytes(b"\n"),
    Piece::OneOf(b"Mm"),
    Piece::Bytes(b"essage-"),
    Piece::OneOf(b"Ii"),
    Piece::Bytes(b"d: "),
];
const NEW_LINE: &[Piece] = &[Piece::Bytes(b"\n")];
const MIME_VERSION_FIELD: &[Piece] = &[
    Piece::OneOf(b"Mm"),
    Piece::OneOf(b"Ii"),
    Piece::OneOf(b"Mm"),
    Piece::OneOf(b"Ee"),
    Piece::Bytes(b"-"),
    Piece::OneOf(b"Vv"),
    Piece::Bytes(b"ersion: "),
];
const CONTENT_TYPE_LINE: &[Piece] = &[
    Piece::Bytes(b"\n"),
    Piece::OneOf(b"Cc"),
    Piece::Bytes(b"ontent-"),
    Piece::OneOf(b"Tt"),
    Piece::Bytes(b"ype: "),
];
const UP_TO_1024: &[Piece] = &[up_to(1024)];
const UP_TO_2048: &[Piece] = &[up_to(2048)];
const XML_DECLARATION: &[Piece] = &[Piece::Bytes(b"<?xml version=\"1.0\"")];
const ANY_NAMESPACE: &[Piece] = &[Piece::Bytes(b"<"), Piece::AnyBytes(1), Piece::Bytes(b":")];
const MODEL_PRODUCER_FIELD: &[Piece] = &[
    Piece::Bytes(b"\x08"),
    Piece::AnyBytes(1),
    Piece::Bytes(b"\x12"),
    Piece::AnyBytes(1),
];

const MODEL_PRODUCERS: &[&[u8]] = &[
    b"CNTK",
    b"OnnxMLTools",
    b"caffe:",
    b"onnx-caffe2",
    b"onnx-tool",
    b"onnx_tool",
    b"pytorch",
    b"tf2onnx",
];
const LHARC_AND_LARC_METHODS: &[&[u8]] = &[
    b"h0", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"h7", b"hd", b"hx", b"z4", b"z5", b"zs",
];
const UNIVERSAL_BINARY_OR_JAVA_CLASS: &[Piece] = &[Piece::Bytes(b"\xca\xfe\xba\xbe\0\0\0")];
const FEWER_THAN_32_ARCHITECTURES: &[Piece] = &[Piece::AnyByteWithAHighHalfOf(&[0x00, 0x10])];
const CLASS_FILE_VERSION_32_TO_63: &[Piece] = &[Piece::AnyByteWithAHighHalfOf(&[0x20, 0x30])];

const fn mark(
    found: ObjectKind,
    placement: Placement,
    pieces: &'static [&'static [Piece]],
) -> Mark {
    Mark {
        found,
        placement,
        pieces,
    }
}

const MARKS: &[Mark] = &[
    mark(
        ObjectKind::Html,
        ANYWHERE,
        &[&[
            Piece::Bytes(b"<"),
            Piece::EachAsAPatternOfItsOwn(&[b"a", b"A"]),
            Piece::Bytes(b" "),
            Piece::AnyDistance,
            Piece::OneOf(b"Hh"),
            Piece::OneOf(b"Rr"),
            Piece::EachAsAPatternOfItsOwn(&[b"ef", b"EF"]),
        ]],
    ),
    mark(
        ObjectKind::Html,
        AT_THE_START,
        &[&[Piece::Bytes(b"<%@ LANGUAGE =")]],
    ),
    mark(
        ObjectKind::Mail,
        within_the_first(1024),
        &[FROM_LINE, UP_TO_1024, NEW_LINE, MIME_VERSION_FIELD],
    ),
    mark(
        ObjectKind::Mail,
        within_the_first(1024),
        &[FROM_LINE, UP_TO_2048, CONTENT_TYPE_LINE],
    ),
    mark(
        ObjectKind::Mail,
        within_the_first(1024),
        &[NEW_LINE, MIME_VERSION_FIELD, UP_TO_2048, CONTENT_TYPE_LINE],
    ),
    mark(
        ObjectKind::Mail,
        within_the_first(1024),
        &[MESSAGE_IDENTIFIER_LINE, UP_TO_1024, CONTENT_TYPE_LINE],
    ),
    mark(
        ObjectKind::Mail,
        within_the_first(2048),
        &[RECEIVED_LINE, UP_TO_2048, CONTENT_TYPE_LINE],
    ),
    mark(
        ObjectKind::Mail,
        within_the_first(1024),
        &[&[
            Piece::Bytes(b"Delivered-To:"),
            up_to(256),
            Piece::Bytes(b"Received:"),
        ]],
    ),
    mark(
        ObjectKind::Mhtml,
        AT_THE_START,
        &[MIME_VERSION_FIELD, UP_TO_1024, CONTENT_TYPE_LINE],
    ),
    mark(
        ObjectKind::Mhtml,
        ANYWHERE,
        &[NEW_LINE, MIME_VERSION_FIELD, UP_TO_1024, CONTENT_TYPE_LINE],
    ),
    mark(
        ObjectKind::WindowsExecutable,
        ANYWHERE,
        &[&[
            Piece::Bytes(b"MZ"),
            Piece::Between {
                fewest: 60,
                most: 300,
            },
            Piece::Bytes(b"PE\0\0"),
        ]],
    ),
    mark(
        ObjectKind::ArjSelfExtracting,
        ANYWHERE,
        &[&[
            Piece::Bytes(b"\x60\xea"),
            Piece::AnyBytes(7),
            Piece::OneOf(b"\0\x01\x02"),
            Piece::Bytes(b"\x02"),
        ]],
    ),
    mark(
        ObjectKind::AutoIt,
        ANYWHERE,
        &[&[
            Piece::Bytes(
                b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA0",
            ),
            Piece::OneOf(b"56"),
        ]],
    ),
    mark(
        ObjectKind::InstallShieldMsi,
        ANYWHERE,
        &[&[
            Piece::Bytes(b"InstallShield\0"),
            Piece::Between {
                fewest: 292,
                most: 292,
            },
            Piece::Bytes(b"\x06\0\0\0\0\0\0\0"),
            Piece::AnyBytes(8),
            Piece::Bytes(b"\0\0\0\0\x01"),
        ]],
    ),
    mark(
        ObjectKind::Pdf,
        ANYWHERE,
        &[&[
            Piece::EachAsAPatternOfItsOwn(&[b"%PDF-", b"%pdf-"]),
            Piece::AnyBytes(1),
            Piece::Bytes(b"."),
        ]],
    ),
    mark(
        ObjectKind::Ignored,
        within_the_first(128),
        &[&[Piece::Bytes(b"/RGB\nID\n"), Piece::Bytes(&[0xff; 24])]],
    ),
    mark(
        ObjectKind::MachOUniversal,
        AT_THE_START,
        &[UNIVERSAL_BINARY_OR_JAVA_CLASS, FEWER_THAN_32_ARCHITECTURES],
    ),
    mark(
        ObjectKind::JavaClass,
        AT_THE_START,
        &[UNIVERSAL_BINARY_OR_JAVA_CLASS, CLASS_FILE_VERSION_32_TO_63],
    ),
    mark(
        ObjectKind::PythonCompiled,
        AT_THE_START,
        &[&[Piece::AnyBytes(1), Piece::Bytes(b"\x0d\r\n")]],
    ),
    mark(
        ObjectKind::Lha,
        THIRD_BYTE,
        &[&[
            Piece::Bytes(b"-l"),
            Piece::AnyOf(LHARC_AND_LARC_METHODS),
            Piece::Bytes(b"-"),
        ]],
    ),
    mark(ObjectKind::Lha, THIRD_BYTE, &[&[Piece::Bytes(b"-pm0-")]]),
    mark(
        ObjectKind::SymbianInstaller,
        Placement::FromStart {
            distance: 8,
            shift: 12,
        },
        &[&[Piece::Bytes(b"\x19\x04\0\x10")]],
    ),
    mark(
        ObjectKind::Iso9660,
        ANYWHERE,
        &[&[
            Piece::Bytes(b"\x01CD001"),
            Piece::Between {
                fewest: 2043,
                most: 2443,
            },
            Piece::Bytes(b"CD001"),
        ]],
    ),
    mark(
        ObjectKind::Udf,
        within_the_first(32768),
        &[&[Piece::Bytes(b"\0BEA01")]],
    ),
    mark(
        ObjectKind::AppleDiskImage,
        Placement::BeforeEnd {
            distance: 512,
            shift: 0,
        },
        &[&[Piece::Bytes(b"koly")]],
    ),
    mark(
        ObjectKind::ApplePartitionMap,
        AT_THE_START,
        &[&[
            Piece::Bytes(b"ER"),
            Piece::Between {
                fewest: 510,
                most: 510,
            },
            Piece::Bytes(b"PM\0\0"),
        ]],
    ),
    mark(
        ObjectKind::MasterBootRecord,
        Placement::FromStart {
            distance: 510,
            shift: 0,
        },
        &[&[Piece::Bytes(b"\x55\xaa")]],
    ),
    mark(
        ObjectKind::XmlSpreadsheet,
        AT_THE_START,
        &[XML_DECLARATION, UP_TO_1024, &[Piece::Bytes(b"<Workbook")]],
    ),
    mark(
        ObjectKind::XmlSpreadsheet,
        AT_THE_START,
        &[
            XML_DECLARATION,
            UP_TO_1024,
            ANY_NAMESPACE,
            &[Piece::Bytes(b"Workbook")],
        ],
    ),
    mark(
        ObjectKind::XmlWord,
        AT_THE_START,
        &[
            XML_DECLARATION,
            UP_TO_1024,
            &[Piece::Bytes(b"<wordDocument")],
        ],
    ),
    mark(
        ObjectKind::XmlWord,
        AT_THE_START,
        &[
            XML_DECLARATION,
            UP_TO_1024,
            ANY_NAMESPACE,
            &[Piece::Bytes(b"wordDocument")],
        ],
    ),
    mark(
        ObjectKind::XmlWord,
        AT_THE_START,
        &[
            XML_DECLARATION,
            UP_TO_1024,
            &[Piece::Bytes(b"progid=\"Word.Document\"?>")],
        ],
    ),
    mark(
        ObjectKind::XmlHangul,
        AT_THE_START,
        &[
            &[Piece::Bytes(b"\xef\xbb\xbf")],
            XML_DECLARATION,
            &[Piece::AnyDistance, Piece::Bytes(b"<HWPML")],
        ],
    ),
    mark(
        ObjectKind::AiModel,
        AT_THE_START,
        &[
            MODEL_PRODUCER_FIELD,
            &[Piece::EachAsAPatternOfItsOwn(MODEL_PRODUCERS)],
        ],
    ),
];

pub fn default_file_types() -> impl Iterator<Item = Result<ReadFileTypeLine, MalformedFileTypeLine>>
{
    let files = TIERS_A_LATER_ONE_WINS
        .into_iter()
        .flatten()
        .flat_map(|magics| magic_lines(MagicTarget::File, magics));
    let partitions = PARTITION_MAGICS
        .iter()
        .flat_map(|magics| magic_lines(MagicTarget::Partition, magics));
    let plain_marks = BYTES_MARKING_A_KIND_ANYWHERE
        .iter()
        .flat_map(|(found, marks)| {
            marks
                .iter()
                .map(|mark| recognition(ANYWHERE, &hex_text(mark), *found))
        });
    let marks = MARKS.iter().flat_map(|mark| {
        bodies_of(mark)
            .into_iter()
            .map(|body| recognition(mark.placement, &body, mark.found))
    });
    files
        .chain(partitions)
        .map(|magic| Ok(ReadFileTypeLine::Magic(magic)))
        .chain(plain_marks)
        .chain(marks)
}

fn magic_lines(
    target: MagicTarget,
    magics: &'static FileMagics,
) -> impl Iterator<Item = MagicLine> {
    let bytes: Vec<Vec<u8>> = match magics.magics {
        Magics::Bytes(listed) => listed.iter().map(|magic| magic.to_vec()).collect(),
        Magics::CompiledPythonNumbers(numbers) => numbers
            .iter()
            .map(|number| [&number.to_le_bytes(), COMPILED_PYTHON_NUMBER_END].concat())
            .collect(),
    };
    bytes.into_iter().map(move |magic| MagicLine {
        target,
        offset: magics.offset,
        magic,
        found: magics.found,
    })
}

fn recognition(
    placement: Placement,
    body: &str,
    found: ObjectKind,
) -> Result<ReadFileTypeLine, MalformedFileTypeLine> {
    read_recognition(&Offset::Placed(placement), body.as_bytes(), None, found)
}

fn bodies_of(mark: &Mark) -> Vec<String> {
    mark.pieces
        .iter()
        .copied()
        .flatten()
        .fold(vec![String::new()], |bodies, piece| {
            let choices = body_texts(piece);
            bodies
                .iter()
                .flat_map(|body| choices.iter().map(move |choice| format!("{body}{choice}")))
                .collect()
        })
}

fn body_texts(piece: &Piece) -> Vec<String> {
    vec![match piece {
        Piece::EachAsAPatternOfItsOwn(each) => {
            return each.iter().map(|bytes| hex_text(bytes)).collect();
        }
        Piece::Bytes(bytes) => hex_text(bytes),
        Piece::OneOf(bytes) => alternatives(bytes.iter().map(|byte| hex_text(&[*byte]))),
        Piece::AnyOf(texts) => alternatives(texts.iter().map(|bytes| hex_text(bytes))),
        Piece::AnyByteWithAHighHalfOf(halves) => {
            alternatives(halves.iter().map(|half| format!("{:x}?", half >> 4)))
        }
        Piece::AnyBytes(count) => "??".repeat(*count),
        Piece::Between { fewest, most } => format!("{{{fewest}-{most}}}"),
        Piece::AnyDistance => "*".to_owned(),
    }]
}

fn alternatives(texts: impl Iterator<Item = String>) -> String {
    format!("({})", texts.collect::<Vec<String>>().join("|"))
}

fn hex_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<String>>()
        .concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn both_can_start_a_file(one: &MagicLine, other: &MagicLine) -> bool {
        let byte_at = |magic: &MagicLine, at: u32| {
            at.checked_sub(magic.offset)
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| magic.magic.get(index).copied())
        };
        (0..1024).all(|at| match (byte_at(one, at), byte_at(other, at)) {
            (Some(one), Some(other)) => one == other,
            (Some(_), None) | (None, Some(_) | None) => true,
        })
    }

    #[test]
    fn within_a_tier_no_file_matches_the_magics_of_two_kinds() {
        for tier in TIERS_A_LATER_ONE_WINS {
            let magics: Vec<MagicLine> = tier
                .iter()
                .flat_map(|magics| magic_lines(MagicTarget::File, magics))
                .collect();
            for one in &magics {
                for other in &magics {
                    assert!(
                        one.found == other.found || !both_can_start_a_file(one, other),
                        "{one:?} and {other:?}: their order would decide, so they need two tiers"
                    );
                }
            }
        }
    }

    #[test]
    fn a_link_is_a_pattern_of_its_own_for_each_case_of_its_first_and_last_letters() {
        let link = MARKS
            .iter()
            .find(|mark| mark.found == ObjectKind::Html)
            .map(bodies_of);

        assert_eq!(
            link.unwrap_or_default(),
            [
                "3c6120*(48|68)(52|72)6566",
                "3c6120*(48|68)(52|72)4546",
                "3c4120*(48|68)(52|72)6566",
                "3c4120*(48|68)(52|72)4546",
            ]
        );
    }
}
