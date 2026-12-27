#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::format_collect
)]

use debar_clamav_signatures::{
    Account, DatabaseFile, DocumentDamage, LineOutcome, MarkupDamage, TextDamage, compile,
};
use debar_image::{
    Category, DigestAlgorithm, HashPurpose, Image, ImageBuilder, LeftOutBecause, PartitionKey,
};

const MD5: &str = "44d88612fea8a8f36de82e1278abb02f";
const OTHER_MD5: &str = "69630e4574ec6798239b091cda43dca0";
const SHA1: &str = "3395856ce81f2b7382dee72602f798b642f14140";
const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";
const SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

struct Compiled {
    account: Account,
    image: Vec<u8>,
}

fn compiled(name: &str, document: &[u8]) -> Compiled {
    let files = [
        DatabaseFile {
            name,
            contents: document,
        },
        DatabaseFile {
            name: "other.ndb",
            contents: b"Own.Other:0:*:6f776e2d6f74686572\n",
        },
    ];
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder).unwrap();
    Compiled {
        account,
        image: builder.finish().unwrap(),
    }
}

impl Compiled {
    fn name_reported_for(&self, digest: &str) -> Option<String> {
        let image = Image::open(&self.image).unwrap();
        let bytes: Vec<u8> = digest
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let algorithm = match bytes.len() {
            16 => DigestAlgorithm::Md5,
            20 => DigestAlgorithm::Sha1,
            _ => DigestAlgorithm::Sha256,
        };
        let partition = image.hash_partition(PartitionKey {
            purpose: HashPurpose::WholeObjectDetection,
            category: Category::Malware,
            algorithm,
        })?;
        let name = partition.lookup_any_size(&bytes).unwrap()?;
        Some(image.signature_name(name).unwrap().text)
    }

    fn outcomes(&self) -> &[LineOutcome] {
        &self
            .account
            .files
            .iter()
            .find(|file| file.kind.starts_with("indicators of compromise"))
            .unwrap()
            .lines
    }
}

fn holding(items: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"us-ascii\"?>\n<ioc xmlns=\"http://schemas.mandiant.com/2010/ioc\"><definition><Indicator operator=\"OR\">{items}</Indicator></definition></ioc>\n"
    )
}

fn item(search: &str, kind: &str, content: &str) -> String {
    format!(
        "<IndicatorItem condition=\"is\"><Context document=\"FileItem\" search=\"{search}\" type=\"mir\"/><Content type=\"{kind}\">{content}</Content></IndicatorItem>"
    )
}

fn damage_of(document: &[u8]) -> Option<(usize, DocumentDamage)> {
    let compiled = compiled("own.ioc", document);
    let damaged = compiled.account.damaged.first()?;
    Some((damaged.line, damaged.damage))
}

fn is_read(document: &[u8]) -> bool {
    compiled("own.ioc", document)
        .name_reported_for(MD5)
        .is_some()
}

#[test]
fn each_hash_of_a_file_detects_under_the_documents_name_and_the_hash_as_written() {
    let document = holding(
        &[
            item("FileItem/Md5sum", "md5", &MD5.to_uppercase()),
            item("FileItem/Sha1sum", "string", SHA1),
            item("Other/Path", "SHA256", SHA256),
            item("FileItem/FileName", "string", "calc.exe"),
        ]
        .concat(),
    );
    let compiled = compiled("my own:list.ioc", document.as_bytes());

    for (digest, written) in [
        (MD5, MD5.to_uppercase()),
        (SHA1, SHA1.to_owned()),
        (SHA256, SHA256.to_owned()),
    ] {
        assert_eq!(
            compiled.name_reported_for(digest),
            Some(format!("my_own_list.ioc.{written}.UNOFFICIAL"))
        );
    }
    assert_eq!(
        compiled.outcomes(),
        [
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::NotLoaded
        ]
    );
    assert_eq!(compiled.account.damaged, []);
    assert_eq!(compiled.account.without_a_hash, Vec::<String>::new());
}

#[test]
fn a_hash_is_read_wherever_and_however_the_document_states_it() {
    let hash = item("FileItem/Md5sum", "md5", MD5);
    for (case, items) in [
        (
            "nested",
            format!("<Indicator><Indicator>{hash}</Indicator></Indicator>"),
        ),
        (
            "spaces",
            item("FileItem/Md5sum", "md5", &format!("\r\n\t {MD5} \n")),
        ),
        ("numbered", item("", "md5", &MD5.replace('4', "&#x34;"))),
        (
            "typed only",
            format!("<IndicatorItem><Content type='Md5'>{MD5}</Content></IndicatorItem>"),
        ),
        (
            "negated",
            hash.replace("condition=\"is\"", "condition=\"is\" negate=\"true\""),
        ),
        (
            "prefixed",
            format!(
                "<a:IndicatorItem xmlns:a=\"u\"><a:Content type=\"md5\">{MD5}</a:Content></a:IndicatorItem>"
            ),
        ),
        (
            "after an empty item of the same prefix",
            format!(
                "<x xmlns:a=\"u\"/><y xmlns:a=\"u\"><z xmlns:a=\"v\"/><a:IndicatorItem><a:Content type=\"md5\">{MD5}</a:Content></a:IndicatorItem></y>"
            ),
        ),
    ] {
        assert!(is_read(holding(&items).as_bytes()), "{case}");
    }
}

#[test]
fn what_is_no_hash_of_a_file_is_counted_as_not_loaded() {
    for (case, items) in [
        (
            "a later context of another kind",
            format!(
                "<IndicatorItem><Context document=\"FileItem\" search=\"FileItem/Md5sum\"/><Context document=\"FileItem\" search=\"FileItem/FileName\"/><Content type=\"string\">{MD5}</Content></IndicatorItem>"
            ),
        ),
        ("another kind", item("FileItem/FileName", "string", MD5)),
        (
            "too short",
            item("FileItem/Md5sum", "md5", MD5.get(1..).unwrap()),
        ),
        ("empty", item("FileItem/Md5sum", "md5", "")),
        ("other capitals", item("FileItem/md5sum", "string", MD5)),
        (
            "behind a comment",
            item("", "md5", &format!("<!-- known -->{MD5}")),
        ),
        (
            "an undeclared prefix",
            format!("<a:IndicatorItem><Content type=\"md5\">{MD5}</Content></a:IndicatorItem>"),
        ),
    ] {
        let compiled = compiled("own.ioc", holding(&items).as_bytes());

        assert_eq!(compiled.outcomes(), [LineOutcome::NotLoaded], "{case}");
        assert_eq!(compiled.name_reported_for(MD5), None, "{case}");
        assert_eq!(compiled.account.without_a_hash, ["own.ioc"], "{case}");
    }
}

#[test]
fn the_same_hash_twice_is_reported_under_the_one_stated_first() {
    let document = holding(&[item("", "md5", MD5), item("", "md5", &MD5.to_uppercase())].concat());
    let compiled = compiled("own.ioc", document.as_bytes());

    assert_eq!(
        compiled.name_reported_for(MD5),
        Some(format!("own.ioc.{MD5}.UNOFFICIAL"))
    );
    assert_eq!(
        compiled.outcomes(),
        [LineOutcome::Compiled, LineOutcome::ShadowedByDuplicate]
    );
}

#[test]
fn a_damaged_document_is_read_up_to_the_damage_which_is_named() {
    let first = format!("\n{}\n", item("", "md5", MD5));
    let second = format!("{}\n\n", item("", "md5", OTHER_MD5));
    let markup = DocumentDamage::Markup;
    for (case, between, damage) in [
        (
            "a wrong end tag",
            "</IndicatorItem>",
            markup(MarkupDamage::EndTagOfAnotherElement),
        ),
        ("no markup", "< b>", markup(MarkupDamage::NotMarkup)),
        (
            "a bare attribute",
            "<b c>",
            markup(MarkupDamage::AttributeNotWritten),
        ),
        (
            "an open comment",
            "<!-- ",
            markup(MarkupDamage::EndsWithin("a comment")),
        ),
        (
            "a NUL",
            "\0",
            DocumentDamage::Text(TextDamage::CharacterNoDocumentHolds),
        ),
    ] {
        let compiled = compiled(
            "own.ioc",
            holding(&format!("{first}{between}{second}")).as_bytes(),
        );

        assert!(compiled.name_reported_for(MD5).is_some(), "{case}");
        assert_eq!(compiled.name_reported_for(OTHER_MD5), None, "{case}");
        let [named] = compiled.account.damaged.as_slice() else {
            panic!("{case}: {:?}", compiled.account.damaged);
        };
        assert_eq!((named.line, named.damage), (4, damage), "{case}");
        let left_out = compiled.account.signatures_left_out();
        assert_eq!(left_out.len(), 1, "{case}");
        assert_eq!(left_out[0].because, LeftOutBecause::Damaged, "{case}");
        assert_eq!(left_out[0].lines, 4, "{case}");
        assert_eq!(compiled.outcomes()[0], LineOutcome::Compiled, "{case}");
    }

    let cut = holding(&first);
    let (cut, _) = cut.split_once("</Indicator>").unwrap();
    let cut = compiled("own.ioc", cut.as_bytes());
    assert!(cut.name_reported_for(MD5).is_some());
    assert_eq!(
        cut.account.damaged[0].damage,
        markup(MarkupDamage::EndsWithin("an element"))
    );
    assert_eq!(
        cut.account.damaged[0].to_string(),
        "own.ioc line 4: the document ends within an element; what follows is not read"
    );

    let within_a_hash = holding(&item("", "sha256", SHA256));
    let end = within_a_hash.find(SHA256).unwrap() + MD5.len();
    let within_a_hash = compiled("own.ioc", &within_a_hash.as_bytes()[..end]);
    assert_eq!(
        within_a_hash.name_reported_for(SHA256.get(..32).unwrap()),
        None
    );
    assert_eq!(within_a_hash.outcomes()[0], LineOutcome::NotLoaded);

    let mut torn = holding(&first).replace("us-ascii", "utf-8").into_bytes();
    let at = torn.len() - 10;
    torn[at] = 0xff;
    let torn = compiled("own.ioc", &torn);
    assert!(torn.name_reported_for(MD5).is_some());
    assert_eq!(
        torn.account.damaged[0].damage,
        DocumentDamage::Text(TextDamage::NotInItsEncoding)
    );
}

#[test]
fn elements_up_to_257_deep_are_read_and_a_deeper_one_is_damage() {
    let within = |elements: usize| {
        let above = elements
            - "ioc definition Indicator IndicatorItem Content"
                .split(' ')
                .count();
        holding(&format!(
            "{}\n{}{}",
            "<Indicator>".repeat(above),
            item("", "md5", MD5),
            "</Indicator>".repeat(above)
        ))
    };

    let deepest = compiled("own.ioc", within(257).as_bytes());
    assert!(deepest.name_reported_for(MD5).is_some());
    assert_eq!(deepest.account.damaged, []);

    for elements in [258, 100_000] {
        let deeper = compiled("own.ioc", within(elements).as_bytes());
        assert_eq!(deeper.name_reported_for(MD5), None, "{elements}");
        assert_eq!(
            deeper.account.damaged[0].damage,
            DocumentDamage::Markup(MarkupDamage::ElementsTooDeep),
            "{elements}"
        );
    }

    let first = item("", "md5", MD5);
    let behind = holding(&format!(
        "{first}{}{}",
        "<b>".repeat(255),
        "</b>".repeat(255)
    ));
    let behind = compiled("own.ioc", behind.as_bytes());
    assert!(behind.name_reported_for(MD5).is_some());
    assert_eq!(
        behind.account.damaged[0].to_string(),
        "own.ioc line 2: an element more than 257 deep; what follows is not read"
    );
}

#[test]
fn a_document_is_read_in_the_encodings_such_documents_come_in() {
    let plain = holding(&item("FileItem/Md5sum", "md5", MD5));
    let undeclared = plain.split_once('\n').unwrap().1;
    let units =
        |mark: &str, text: &str| -> Vec<u16> { format!("{mark}{text}").encode_utf16().collect() };
    let little =
        |units: Vec<u16>| -> Vec<u8> { units.iter().flat_map(|unit| unit.to_le_bytes()).collect() };
    let big =
        |units: Vec<u16>| -> Vec<u8> { units.iter().flat_map(|unit| unit.to_be_bytes()).collect() };
    let wide = |text: &str, bytes: fn(u32) -> [u8; 4]| -> Vec<u8> {
        text.chars()
            .flat_map(|letter| bytes(u32::from(letter)))
            .collect()
    };
    for (case, document) in [
        ("ASCII", plain.clone().into_bytes()),
        ("no declaration", undeclared.as_bytes().to_vec()),
        ("spaces first", format!("\n {undeclared}").into_bytes()),
        (
            "UTF-8 with its mark",
            format!("\u{feff}{plain}").into_bytes(),
        ),
        ("UTF-16 little", little(units("\u{feff}", undeclared))),
        ("UTF-16 big", big(units("\u{feff}", undeclared))),
        ("UTF-16 without a mark", little(units("", &plain))),
        ("UTF-16 big without a mark", big(units("", &plain))),
        (
            "UTF-32 little with its mark",
            wide(&format!("\u{feff}{undeclared}"), u32::to_le_bytes),
        ),
        (
            "UTF-32 big with its mark",
            wide(&format!("\u{feff}{undeclared}"), u32::to_be_bytes),
        ),
        ("UTF-32 big", wide(&plain, u32::to_be_bytes)),
        ("UTF-32 little", wide(&plain, u32::to_le_bytes)),
        (
            "Latin 1",
            [
                plain
                    .replace("us-ascii", "ISO-8859-1")
                    .replace("</ioc>", "<a b='")
                    .as_bytes(),
                b"\xe9'/>\xe9</ioc>",
            ]
            .concat(),
        ),
    ] {
        let compiled = compiled("own.ioc", &document);

        assert!(compiled.name_reported_for(MD5).is_some(), "{case}");
        assert!(
            compiled.account.damaged.is_empty(),
            "{case}: {:?}",
            compiled.account.damaged
        );
    }
}

fn declaring(encoding: &str, before_the_hash: &[u8]) -> Vec<u8> {
    let document = holding(&item("FileItem/Md5sum", "md5", MD5)).replace("us-ascii", encoding);
    let (declaration, rest) = document.split_once("<Indicator ").unwrap();
    [
        declaration.as_bytes(),
        before_the_hash,
        b"<Indicator ",
        rest.as_bytes(),
    ]
    .concat()
}

#[test]
fn a_document_in_an_encoding_debar_does_not_know_is_named_as_not_supported() {
    for document in [
        declaring("KOI-7", b""),
        declaring("ISO-8859-12", b""),
        declaring("x-sjis", b""),
        [UTF_8_MARK, &declaring("KOI-7", b"")].concat(),
        in_ebcdic_of_the_united_states(&declaring("IBM930", b"")),
        in_ebcdic_of_the_united_states(&declaring("nonsense", b"")),
    ] {
        let compiled = compiled("own.ioc", &document);

        let left_out = compiled.account.signatures_left_out();
        assert_eq!(left_out.len(), 1);
        assert_eq!(
            left_out[0].holds,
            "indicators of compromise in an encoding Debar does not read"
        );
        assert_eq!(left_out[0].because, LeftOutBecause::NotSupported);
        assert_eq!(compiled.name_reported_for(MD5), None);
    }
}

const LETTERS_IN_EBCDIC: [(u8, &[u8]); 7] = [
    (0x81, b"abcdefghi"),
    (0x91, b"jklmnopqr"),
    (0xa2, b"stuvwxyz"),
    (0xc1, b"ABCDEFGHI"),
    (0xd1, b"JKLMNOPQR"),
    (0xe2, b"STUVWXYZ"),
    (0xf0, b"0123456789"),
];
const SIGNS_IN_EBCDIC: [(u8, u8); 21] = [
    (b'!', 0x5a),
    (b'[', 0xba),
    (b']', 0xbb),
    (b'\n', 0x25),
    (b' ', 0x40),
    (b'.', 0x4b),
    (b'<', 0x4c),
    (b'(', 0x4d),
    (b'+', 0x4e),
    (b'&', 0x50),
    (b')', 0x5d),
    (b';', 0x5e),
    (b'-', 0x60),
    (b'/', 0x61),
    (b'_', 0x6d),
    (b'>', 0x6e),
    (b'?', 0x6f),
    (b':', 0x7a),
    (b'\'', 0x7d),
    (b'=', 0x7e),
    (b'"', 0x7f),
];

fn in_ebcdic_of_the_united_states(document: &[u8]) -> Vec<u8> {
    document
        .iter()
        .map(|character| {
            let letter = LETTERS_IN_EBCDIC.iter().find_map(|(first, letters)| {
                let place = letters.iter().position(|letter| letter == character)?;
                Some(first + u8::try_from(place).unwrap())
            });
            letter.unwrap_or_else(|| {
                SIGNS_IN_EBCDIC
                    .iter()
                    .find(|(sign, _)| sign == character)
                    .unwrap_or_else(|| panic!("{:?}", char::from(*character)))
                    .1
            })
        })
        .collect()
}

fn with_bytes_before_the_hash(document: &[u8], bytes: &[u8]) -> Vec<u8> {
    let element = in_ebcdic_of_the_united_states(b"<Indicator ");
    let at = document
        .windows(element.len())
        .position(|window| window == element)
        .unwrap();
    [&document[..at], bytes, &document[at..]].concat()
}

#[track_caller]
fn assert_read_to_its_end(case: &str, document: &[u8]) {
    let compiled = compiled("own.ioc", document);
    assert!(compiled.name_reported_for(MD5).is_some(), "{case}");
    assert_eq!(compiled.account.damaged, [], "{case}");
}

#[track_caller]
fn assert_damaged_before_the_hash(case: &str, document: &[u8]) {
    let compiled = compiled("own.ioc", document);
    assert_eq!(compiled.name_reported_for(MD5), None, "{case}");
    assert_eq!(
        compiled.account.damaged[0].damage,
        DocumentDamage::Text(TextDamage::NotInItsEncoding),
        "{case}"
    );
}

#[test]
fn a_document_in_ebcdic_is_read_in_the_code_page_it_declares() {
    for encoding in [
        "IBM037",
        "ebcdic-us",
        "IBM1047",
        "IBM500",
        "EBCDIC-CP-US",
        "CP1399",
        "UTF-8",
        "utf-16",
    ] {
        let document = in_ebcdic_of_the_united_states(&declaring(encoding, b""));
        assert_read_to_its_end(encoding, &document);
    }
    let undeclared = String::from_utf8(declaring("x", b""))
        .unwrap()
        .replace(" encoding=\"x\"", "");
    assert_read_to_its_end(
        "no encoding declared",
        &in_ebcdic_of_the_united_states(undeclared.as_bytes()),
    );
}

#[test]
fn what_a_byte_means_in_ebcdic_depends_on_the_code_page() {
    let commented = |encoding: &str, bytes: &[u8]| {
        let comment = [
            &in_ebcdic_of_the_united_states(b"<x a='")[..],
            bytes,
            &in_ebcdic_of_the_united_states(b"'/>"),
        ]
        .concat();
        let document = in_ebcdic_of_the_united_states(&declaring(encoding, b""));
        with_bytes_before_the_hash(&document, &comment)
    };

    assert_read_to_its_end("a letter in 037", &commented("IBM037", b"\x43\xdc\x4a"));
    assert_read_to_its_end("a pair", &commented("CP1399", b"\x0e\x42\xc1\x4c\x4c\x0f"));
    assert_damaged_before_the_hash("half a pair", &commented("CP1399", b"\x0e\x42\x0f"));
    assert_damaged_before_the_hash("never shifted back", &commented("CP1399", b"\x0e"));
    assert_damaged_before_the_hash("no character", &commented("EBCDIC-US", b"\x41"));
}

#[test]
fn a_document_not_written_in_the_encoding_it_declares_is_named_as_damaged() {
    for (case, document) in [
        ("EBCDIC declared in ASCII", declaring("IBM037", b"")),
        (
            "EBCDIC declared behind a mark",
            [UTF_8_MARK, &declaring("IBM037", b"")].concat(),
        ),
        (
            "Latin 1 declared in EBCDIC",
            in_ebcdic_of_the_united_states(&declaring("ISO-8859-1", b"")),
        ),
        (
            "UTF-7 declared in EBCDIC",
            in_ebcdic_of_the_united_states(&declaring("UTF-7", b"")),
        ),
        ("lines in UTF-7-IMAP", declaring("UTF-7-IMAP", b"")),
    ] {
        assert_damaged_before_the_hash(case, &document);
    }
}

#[test]
fn a_document_in_iso_2022_is_read_through_its_character_sets() {
    for (encoding, element) in [
        ("ISO-2022-JP", b"".as_slice()),
        ("iso-2022-jp", b"<x>\x1b$B<<>>\x1b(B</x>"),
        ("ISO-2022-JP", b"<x a='\x1b(J\\~\x1b(B'/>"),
        ("ISO-2022-JP", b"<x>\x1b$@<<\n<<\x1b(B</x>"),
        ("ISO-2022-JP-2", b"<x>\x1b(I<&\x1b(B\x1b.A\x1bN<</x>"),
        ("ISO-2022-JP-3", b"<x>\x1b$(Q<<\x1b(B</x>"),
        ("ISO-2022-KR", b"<x>\x1b$)C\x0e<<&&\x0f</x>"),
        ("ISO-2022-CN", b"<x>\x1b$)A\x0e<<\x0f\x1b$*H\x1bN<<</x>"),
        ("ISO-2022-CN-EXT", b"<x>\x1b$+I\x1bO<<</x>"),
    ] {
        let document = declaring(encoding, element);
        assert_read_to_its_end(encoding, &document);
        assert_read_to_its_end(encoding, &[UTF_8_MARK, &document].concat());
    }
    for (encoding, bytes) in [
        ("ISO-2022-JP", b"<x>\x80</x>".as_slice()),
        ("ISO-2022-JP", b"<x>\x1b$B0\n</x>"),
        ("ISO-2022-JP-2", b"<x>\x1b(I`</x>"),
        ("ISO-2022-JP-2", b"<x>\x1b.F\x1bN\x80</x>"),
        ("ISO-2022-KR", b"<x>\x1b$)C\x0e<<\n</x>"),
        ("ISO-2022-CN", b"<x>\x1b$*H\x1bN< </x>"),
    ] {
        assert_damaged_before_the_hash(encoding, &declaring(encoding, bytes));
    }
}

#[test]
fn a_document_in_utf_7_is_read_through_its_encoded_characters() {
    for before in [
        b"".as_slice(),
        b"<x>+-</x>",
        b"+ADw-x/>",
        b"<x>+AOkA6Q-</x>",
        b"<x>+AOkA6Q</x>",
        b"<x>+2D3cAA-</x>",
        b"+ADwAeAAvAD4",
    ] {
        let document = declaring("UTF-7", before);
        assert_read_to_its_end(&String::from_utf8_lossy(before), &document);
        let document = [UTF_8_MARK, &declaring("utf7", before)].concat();
        assert_read_to_its_end(&String::from_utf8_lossy(before), &document);
    }
    for before in [
        b"<x>\xe9</x>".as_slice(),
        b"<x>~</x>",
        b"<x>\\</x>",
        b"<x>+AOl-</x>",
        b"<x>+AD-</x>",
        b"<x>+2D0-</x>",
        b"<x>+3AA-</x>",
    ] {
        let document = declaring("UTF-7", before);
        assert_damaged_before_the_hash(&String::from_utf8_lossy(before), &document);
    }
    let one_line = |before: &[u8]| {
        let mut document = declaring("UTF-7-IMAP", before);
        document.retain(|byte| *byte != b'\n');
        document
    };
    for before in [
        b"".as_slice(),
        b"<x>&-lt;</x>",
        b"&ADw-x/>",
        b"<x a='~\\+'/>",
    ] {
        assert_read_to_its_end(&String::from_utf8_lossy(before), &one_line(before));
    }
    for before in [b"<x>&lt;</x>".as_slice(), b"<x>&AOk</x>"] {
        assert_damaged_before_the_hash(&String::from_utf8_lossy(before), &one_line(before));
    }
}

#[test]
fn an_encoding_that_extends_ascii_is_read_under_every_name_it_has() {
    for name in [
        "IBM437",
        "437",
        "cp850",
        "CP866",
        "Latin1",
        "L1",
        "LATIN-9",
        "ISO_8859-1",
        "csISOLatin1",
        "KOI8-T",
        "koi8-r",
        "MACINTOSH",
        "MacCyrillic",
        "windows-1251",
        "TIS-620",
        "HP-ROMAN8",
        "TSCII",
        "ARMSCII-8",
        "EUC-KR",
        "euc-jp",
        "EUC-TW",
        "GB2312",
        "CP932",
        "Windows-31J",
        "Shift_JIS",
        "CP936",
        "GBK",
        "gb18030",
        "UHC",
        "CP949",
        "BIG5",
        "Big5-HKSCS",
        "JOHAB",
        "ISO6937",
        "T.61",
        "ISO646-DE",
        "ISO-IR-193",
        "iso-latin-1",
    ] {
        assert!(is_read(&declaring(name, b"")), "{name}");
    }
}

#[test]
fn a_byte_that_belongs_to_a_character_beyond_ascii_is_no_markup() {
    for (case, encoding, before_the_hash) in [
        ("a code page", "IBM437", b"<x a='\x80'>\xff</x>".as_slice()),
        ("a trail byte", "SHIFT_JIS", b"<x>\x83\x5c\xb1</x>"),
        (
            "a pair before the end of a section",
            "SHIFT_JIS",
            b"<x><![CDATA[\x83]]><y>]]></x>",
        ),
        (
            "the same in another encoding",
            "GBK",
            b"<x><![CDATA[\x81]]><y>]]></x>",
        ),
        ("a pair that ends in <", "JOHAB", b"<x a='\xd9<'>\xd9<</x>"),
        ("a pair that ends in >", "johab", b"<x \xd9>='b'/>"),
        ("a pair that ends in a sign", "BIG5", b"<x>\xa4\x7c</x>"),
        (
            "a pair before a pair",
            "GBK",
            b"<x a='\x81\x81'>\x81\x81</x>",
        ),
        ("four bytes", "GB18030", b"<x>\x81\x30\x81\x30</x>"),
        ("an accent and its letter", "ISO6937", b"<x>\xc2e\xc8 </x>"),
        ("a letter below the space", "VISCII", b"<x>\x02\x1e</x>"),
        ("a delete sign", "IBM856", b"<x>\x1c</x>"),
        (
            "signs in other places",
            "ISIRI-3342",
            b"\xbcx\xbe\xbc/x\xbe",
        ),
        ("a byte of no character", "EUC-JP", b"<x>\xff</x>"),
    ] {
        let compiled = compiled("own.ioc", &declaring(encoding, before_the_hash));

        assert!(compiled.name_reported_for(MD5).is_some(), "{case}");
        assert_eq!(compiled.account.damaged, [], "{case}");
    }

    let quoted_once = String::from_utf8(declaring("NATS-DANO", b""))
        .unwrap()
        .replace('"', "'");
    assert!(is_read(
        quoted_once
            .replace("<Indicator ", "<x a='\"'/><Indicator ")
            .as_bytes()
    ));
    let document = declaring("ISO646-DE", b"");
    let with_a_letter_for_a_bracket = String::from_utf8(document)
        .unwrap()
        .replace("<ioc ", "<!DOCTYPE [oc><ioc ");
    assert!(is_read(with_a_letter_for_a_bracket.as_bytes()));
    let end_tag_within_a_pair = compiled("own.ioc", &declaring("JOHAB", b"<x>\x84</x>"));
    assert_eq!(end_tag_within_a_pair.account.damaged.len(), 1);
    assert!(is_read(&declaring("SHIFT_JIS", b"<x>\x83</x>")));
    assert!(!is_read(&declaring("IBM856", b"<x>\x1a</x>")));
}

#[test]
fn the_declared_encoding_is_read_behind_a_mark_of_utf_8_and_after_a_long_declaration() {
    let one_byte = declaring("IBM437", b"<x>\xe9</x>");
    let long = declaring("IBM437", b"<x>\xe9</x>");
    let long = String::from_utf8_lossy(&long)
        .replacen(" encoding", &format!("{} encoding", " ".repeat(5_000)), 1)
        .replace(char::REPLACEMENT_CHARACTER, "");

    assert!(is_read(&[UTF_8_MARK, &one_byte].concat()));
    assert!(is_read(long.as_bytes()));
}

#[test]
fn a_documents_own_definitions_give_its_attributes_their_values() {
    let content = |attributes: &str| {
        format!("<IndicatorItem><Content{attributes}>{MD5}</Content></IndicatorItem>")
    };
    let defined = |definition: &str, items: &str| {
        holding(items).replace("<ioc ", &format!("<!DOCTYPE ioc [{definition}]>\n<ioc "))
    };
    for (case, document) in [
        (
            "an entity",
            defined("<!ENTITY h 'md&#53;'>", &content(" type='&h;'")),
        ),
        (
            "entities within one another",
            defined(
                "<!ENTITY a '&b;5'><!ENTITY b 'md'>",
                &content(" type='&a;'"),
            ),
        ),
        (
            "a default",
            defined(
                "<!-- ' --><!ELEMENT Content ANY><!ATTLIST Content type CDATA #FIXED \"md5\">",
                &content(""),
            ),
        ),
        (
            "a token among spaces",
            defined(
                "<!ATTLIST Content type (md5|sha1) 'sha1'>",
                &content(" type=' md5\n'"),
            ),
        ),
    ] {
        assert!(is_read(document.as_bytes()), "{case}");
    }
    for (case, document) in [
        (
            "an outside entity",
            defined(
                "<!ENTITY h SYSTEM 'file:///etc/hostname'>",
                &content(" type='&h;'"),
            ),
        ),
        (
            "an entity of itself",
            defined("<!ENTITY h '&h;'>", &content(" type='&h;'")),
        ),
        ("an undeclared entity", defined("", &content(" type='&h;'"))),
    ] {
        assert!(!is_read(document.as_bytes()), "{case}");
    }
}

#[test]
fn a_hostile_document_keeps_the_hash_before_what_is_hostile_in_it() {
    let within = "<a xmlns:p='u'>".repeat(200_000);
    let entities: String = (0..30_000)
        .map(|entity| {
            let next = entity + 1;
            format!("<!ENTITY e{entity} '&e{next};&e{next};&e{next};'>")
        })
        .collect();
    let used = "<IndicatorItem><Content type='&e0;'>x</Content></IndicatorItem>".repeat(5_000);
    for (case, document) in [
        ("open elements", format!("<Indicator>{within}")),
        (
            "entities that multiply",
            holding(&used).replace("<ioc ", &format!("<!DOCTYPE ioc [{entities}]><ioc ")),
        ),
        ("signs", holding(&"&".repeat(3_000_000))),
        (
            "attributes",
            holding(&format!("<a{}/>", " b='c'".repeat(500_000))),
        ),
        (
            "a long default",
            holding(&"<IndicatorItem><Content/>".repeat(100_000)).replace(
                "<ioc ",
                &format!(
                    "<!DOCTYPE ioc [<!ATTLIST Content type CDATA '{}'>]><ioc ",
                    "m".repeat(1_000_000)
                ),
            ),
        ),
    ] {
        let first = format!("<Indicator>{}</Indicator>", item("", "md5", MD5));
        let document = match document.split_once("<Indicator") {
            Some((before, after)) => format!("{before}<x>{first}<Indicator{after}"),
            None => document,
        };
        assert!(is_read(document.as_bytes()), "{case}");
    }
}

fn with_the_definition(definition: &str, items: &str) -> Vec<u8> {
    holding(items)
        .replace("<ioc ", &format!("<!DOCTYPE ioc [{definition}]>\n<ioc "))
        .into_bytes()
}

fn typed(attributes: &str) -> String {
    format!("<IndicatorItem><Content{attributes}>{MD5}</Content></IndicatorItem>")
}

#[test]
fn declarations_a_parameter_entity_holds_count_and_outside_ones_are_passed_over() {
    let by_entity = typed(" type='&h;'");
    let by_default = typed("");
    for (case, definition, items) in [
        (
            "an entity",
            "<!ENTITY % p \"<!ENTITY h 'md5'>\"> %p;",
            &by_entity,
        ),
        (
            "a default",
            "<!ENTITY % p \"<!ATTLIST Content type CDATA 'md5'>\"> %p;",
            &by_default,
        ),
        (
            "one from outside",
            "<!ENTITY % p SYSTEM 'http://127.0.0.1/x.dtd'> %p; <!ENTITY h 'md5'>",
            &by_entity,
        ),
        (
            "one not declared",
            "<!ENTITY % p ''> %p; %q;<!ENTITY h 'md5'>",
            &by_entity,
        ),
        (
            "one that declares another",
            "<!ENTITY % a \"<!ENTITY &#37; b '<!ENTITY h &#34;md5&#34;>'>\"> %a; %b;",
            &by_entity,
        ),
        (
            "one within another",
            "<!ENTITY % b \"<!ENTITY h 'md5'>\"><!ENTITY % a '&#37;b;'> %a;",
            &by_entity,
        ),
        (
            "words of a declaration",
            "<!ENTITY % t \"type CDATA 'md5'\"><!ENTITY % a '<!ATTLIST Content &#37;t;>'> %a;",
            &by_default,
        ),
        (
            "a part of a value",
            "<!ENTITY % t 'd'><!ENTITY % a \"<!ENTITY h 'm&#37;t;5'>\"> %a;",
            &by_entity,
        ),
        (
            "one used twice",
            "<!ENTITY % p \"<!ENTITY h 'md5'>\"> %p; %p;",
            &by_entity,
        ),
        (
            "the first of two",
            "<!ENTITY % p \"<!ENTITY h 'md5'>\"><!ENTITY % p ''> %p;",
            &by_entity,
        ),
    ] {
        let compiled = compiled("own.ioc", &with_the_definition(definition, items));

        assert!(compiled.name_reported_for(MD5).is_some(), "{case}");
        assert_eq!(compiled.account.damaged, [], "{case}");
    }
}

#[test]
fn a_default_gives_an_element_and_those_within_it_a_prefix() {
    let prefixed =
        format!("<a:IndicatorItem><Content type='md5'>{MD5}</Content></a:IndicatorItem>");
    let prefixed_item = format!(
        "<IndicatorItem/><IndicatorItem><a:Content type='md5'>{MD5}</a:Content></IndicatorItem>"
    );
    let long = format!("<!ATTLIST ioc xmlns:a CDATA '{}'>", "u".repeat(1_000));
    for (case, definition, items, read) in [
        (
            "a prefix",
            "<!ATTLIST ioc xmlns:a CDATA 'u'>",
            &prefixed,
            true,
        ),
        ("a long name of a space", long.as_str(), &prefixed, true),
        (
            "an empty name of a space",
            "<!ATTLIST ioc xmlns:a CDATA ''>",
            &prefixed,
            true,
        ),
        (
            "of the element itself",
            "<!ATTLIST a:IndicatorItem xmlns:a CDATA #FIXED 'u'>",
            &prefixed,
            true,
        ),
        (
            "of an element around",
            "<!ATTLIST IndicatorItem xmlns:a CDATA 'u'>",
            &prefixed_item,
            true,
        ),
        (
            "of an element before",
            "<!ATTLIST x xmlns:a CDATA 'u'>",
            &prefixed,
            false,
        ),
        (
            "no default",
            "<!ATTLIST ioc xmlns:a CDATA #IMPLIED>",
            &prefixed,
            false,
        ),
        (
            "a space without a prefix",
            "<!ATTLIST ioc xmlns CDATA 'u'>",
            &typed(" type='md5'"),
            true,
        ),
        (
            "no space at all",
            "<!ATTLIST ioc xmlnsfoo CDATA 'u'>",
            &typed(" type='md5'"),
            true,
        ),
    ] {
        let items = format!("<x></x><x/>{items}");

        assert_eq!(
            is_read(&with_the_definition(definition, &items)),
            read,
            "{case}"
        );
    }
}

#[test]
fn parameter_entities_beyond_a_bound_are_damage() {
    let entities = |count: usize| -> String {
        let within: String = (1..count)
            .map(|entity| format!("<!ENTITY % e{entity} '&#37;e{};'>", entity + 1))
            .collect();
        format!("{within}<!ENTITY % e{count} \"<!ENTITY h 'md5'>\"> %e1;")
    };
    let hash = typed(" type='&h;'");

    assert!(is_read(&with_the_definition(&entities(40), &hash)));

    let whole = " ".repeat(64 * 1024);
    let half = " ".repeat(32 * 1024);
    let doubled = |entity: &str| format!("<!ENTITY % s '{entity}'> %s;");
    assert!(is_read(&with_the_definition(
        &format!("{} <!ENTITY h 'md5'>", doubled(&whole)),
        &hash
    )));

    for (case, definition, damage) in [
        ("deep", entities(41), MarkupDamage::EntitiesTooDeep),
        (
            "of itself",
            "<!ENTITY % a '&#37;a;'> %a;".to_owned(),
            MarkupDamage::EntitiesTooDeep,
        ),
        (
            "of itself in a value",
            "<!ENTITY % a \"<!ENTITY h '&#37;a;'>\"> %a;".to_owned(),
            MarkupDamage::EntitiesTooDeep,
        ),
        (
            "long",
            format!("{} %s; %s; %s;", doubled(&half)),
            MarkupDamage::EntitiesTooLong,
        ),
        (
            "long in a value",
            format!(
                "{} <!ENTITY % a \"<!ENTITY h '&#37;s;&#37;s;&#37;s;'>\"> %a;",
                doubled(&half)
            ),
            MarkupDamage::EntitiesTooLong,
        ),
    ] {
        let compiled = compiled("own.ioc", &with_the_definition(&definition, &hash));

        assert_eq!(
            compiled.account.damaged[0].damage,
            DocumentDamage::Markup(damage),
            "{case}"
        );
        assert_eq!(compiled.name_reported_for(MD5), None, "{case}");
    }
}

#[test]
fn an_entity_used_again_keeps_its_value_however_deep_it_stands() {
    let definition = "<!ENTITY a '&b;'><!ENTITY b 'md5'>";
    let twice = format!(
        "{}{}",
        typed(" type='&a;'").replace(MD5, OTHER_MD5),
        typed(" type='&a;'")
    );
    let compiled = compiled("own.ioc", &with_the_definition(definition, &twice));
    assert!(compiled.name_reported_for(MD5).is_some());
    assert!(compiled.name_reported_for(OTHER_MD5).is_some());

    let entities = |count: usize| -> String {
        let within: String = (1..count)
            .map(|entity| format!("<!ENTITY e{entity} '&e{};'>", entity + 1))
            .collect();
        format!("{within}<!ENTITY e{count} 'md5'>")
    };
    let used = typed(" type='&e1;'");
    assert!(is_read(&with_the_definition(&entities(40), &used)));
    assert_eq!(
        damage_of(&with_the_definition(&entities(41), &used)),
        Some((3, DocumentDamage::Markup(MarkupDamage::EntitiesTooDeep)))
    );
}

#[test]
fn a_default_used_again_keeps_its_value() {
    let definition = "<!ATTLIST Content type CDATA 'md5'>";
    let twice = format!("{}{}", typed("").replace(MD5, OTHER_MD5), typed(""));
    let compiled = compiled("own.ioc", &with_the_definition(definition, &twice));

    assert!(compiled.name_reported_for(OTHER_MD5).is_some());
    assert!(compiled.name_reported_for(MD5).is_some());
}

#[test]
fn entities_in_a_loop_that_a_text_uses_are_read_past() {
    let hash = typed(" type='md5'");
    for (case, definition) in [
        ("one of itself", "<!ENTITY a '&a;'>"),
        ("two of each other", "<!ENTITY a '&b;'><!ENTITY b '&a;'>"),
    ] {
        let document = with_the_definition(definition, &format!("&a;{hash}"));

        assert!(is_read(&document), "{case}");
        assert_eq!(damage_of(&document), None, "{case}");
    }
}

#[test]
fn spaces_around_a_token_are_not_part_of_it_however_many() {
    let spaces = "&#32;".repeat(1_000);
    let tokens = "<!ATTLIST Content type NMTOKEN #IMPLIED>";
    let padded = typed(&format!(" type='{spaces}md5{spaces}'"));

    assert!(is_read(&with_the_definition(tokens, &padded)));
    assert!(!is_read(&with_the_definition("", &padded)));
}

#[test]
fn what_a_document_says_beside_its_hashes_decides_which_of_them_count() {
    let stated = |context: &str| {
        format!("<IndicatorItem>{context}<Content type='string'>{MD5}</Content></IndicatorItem>")
    };
    let named = "<Context document='FileItem' search='FileItem/Md5sum'/>";
    for (case, items, read) in [
        ("the hash of a file", stated(named), true),
        (
            "of a process",
            stated("<Context document='ProcessItem' search='FileItem/Md5sum'/>"),
            false,
        ),
        (
            "of no document",
            stated("<Context search='FileItem/Md5sum'/>"),
            false,
        ),
        (
            "an item ends",
            format!("<IndicatorItem>{named}</IndicatorItem>{}", stated("")),
            false,
        ),
        ("typed SHA-1", typed(" type='sha1'"), true),
        ("typed in capitals", typed(" type='Sha1'"), true),
        ("typed otherwise", typed(" type='sha512'"), false),
        (
            "behind an indicator within",
            format!(
                "<Indicator><Indicator></Indicator></Indicator>{}",
                typed(" type='md5'")
            ),
            true,
        ),
        (
            "behind the indicators",
            format!("</Indicator>{}<Indicator>", typed(" type='md5'")),
            false,
        ),
        (
            "behind indicators within",
            format!(
                "<Indicator></Indicator></Indicator>{}<Indicator>",
                typed(" type='md5'")
            ),
            false,
        ),
        (
            "an indicator within an item",
            format!("<IndicatorItem></IndicatorItem>{}", typed(" type='md5'")),
            true,
        ),
    ] {
        assert_eq!(is_read(holding(&items).as_bytes()), read, "{case}");
    }
}

#[test]
fn the_markup_beside_a_hash_decides_whether_it_counts() {
    for (case, items, read) in [
        (
            "a prefix out of scope",
            format!(
                "<x xmlns:Q='u'></x>{}",
                typed(" type='md5'").replace("Content", "Q:Content")
            ),
            false,
        ),
        (
            "a prefix of an empty element",
            format!(
                "<x xmlns:Q='u'/>{}",
                typed(" type='md5'").replace("Content", "Q:Content")
            ),
            false,
        ),
        (
            "markup in a CDATA section",
            format!(
                "<x><![CDATA[</x><IndicatorItem>]]></x>{}",
                typed(" type='md5'")
            ),
            true,
        ),
        (
            "a hash in a CDATA section",
            typed(" type='md5'").replace(MD5, &format!("<![CDATA[{MD5}]]>")),
            false,
        ),
        (
            "a < in an attribute",
            format!("{}<x a='<'/>", typed(" type='md5'").replace(MD5, OTHER_MD5))
                + &typed(" type='md5'"),
            false,
        ),
        (
            "behind the end of a document within the document",
            format!("<ioc></ioc>{}", typed(" type='md5'")),
            true,
        ),
        (
            "a prefix declared as nothing",
            format!(
                "<x xmlns:Q=''>{}</x>",
                typed(" type='md5'").replace("Content", "Q:Content")
            ),
            false,
        ),
        ("spaces around a sign", typed(" type \n= \t'md5'"), true),
        (
            "an entity before the hash",
            typed(" type='md5'").replace(MD5, &format!("&e;{MD5}")),
            false,
        ),
        (
            "a tag whose name is none",
            format!("<-x/>{}", typed(" type='md5'")),
            false,
        ),
        (
            "a type definition within an element",
            format!("<!DOCTYPE ioc>{}", typed(" type='md5'")),
            false,
        ),
        (
            "a content within a content",
            typed(" type='md5'").replace(MD5, &format!("<Content type='md5'>{MD5}</Content>")),
            false,
        ),
        (
            "a > in an attribute",
            format!("<x a='>'/>{}", typed(" type='md5'")),
            true,
        ),
        (
            "the prefix xml, which nothing declares",
            typed(" type='md5'").replace("Content", "xml:Content"),
            true,
        ),
        (
            "an apostrophe by its name",
            typed(" type='&apos;'").replace(MD5, OTHER_MD5) + &typed(" type='md5'"),
            true,
        ),
        (
            "a quotation mark by its name",
            typed(" type='&quot;'").replace(MD5, OTHER_MD5) + &typed(" type='md5'"),
            true,
        ),
    ] {
        assert_eq!(is_read(holding(&items).as_bytes()), read, "{case}");
    }
}

#[test]
fn the_first_declaration_of_a_name_counts() {
    for (case, definition, items, read) in [
        (
            "an entity",
            "<!ENTITY h 'md5'><!ENTITY h 'x'>",
            typed(" type='&h;'"),
            true,
        ),
        (
            "a later entity",
            "<!ENTITY h 'x'><!ENTITY h 'md5'>",
            typed(" type='&h;'"),
            false,
        ),
        (
            "a default",
            "<!ATTLIST Content type CDATA 'md5'><!ATTLIST Content type CDATA 'x'>",
            typed(""),
            true,
        ),
        (
            "a later default",
            "<!ATTLIST Content type CDATA 'x'><!ATTLIST Content type CDATA 'md5'>",
            typed(""),
            false,
        ),
    ] {
        assert_eq!(
            is_read(&with_the_definition(definition, &items)),
            read,
            "{case}"
        );
    }
}

#[test]
fn a_default_that_is_no_token_though_declared_as_one_is_not_given() {
    let searched = format!(
        "<IndicatorItem><Context document='FileItem'/><Content>{MD5}</Content></IndicatorItem>"
    );
    for (kind, is_given) in [("CDATA", true), ("NMTOKEN", false), ("NMTOKENS", false)] {
        let default = format!("<!ATTLIST Context search {kind} 'FileItem/Md5sum'>");
        assert_eq!(
            is_read(&with_the_definition(&default, &searched)),
            is_given,
            "{kind}"
        );
    }
    let tokens = "<!ATTLIST Context document NMTOKEN #IMPLIED search NMTOKENS #IMPLIED>";
    let written = searched.replace("/><Content>", " search='FileItem/Md5sum'/><Content>");
    assert!(is_read(&with_the_definition(tokens, &written)));
}

#[test]
fn a_definition_that_gives_no_type_of_a_hash_gives_none() {
    let by_entity = typed(" type='&h;'");
    let by_default = typed("");
    for (case, definition, items) in [
        (
            "an outside entity in a value",
            "<!ENTITY h 'md5&x;'><!ENTITY x SYSTEM 'x'>",
            &by_entity,
        ),
        (
            "an entity within itself",
            "<!ENTITY h 'md5&h;'>",
            &by_entity,
        ),
        (
            "a parameter entity that ends the definition",
            "<!ENTITY % p ']>'> %p; <!ENTITY h 'md5'>",
            &by_entity,
        ),
        (
            "a parameter entity for a word of the document's own",
            "<!ENTITY % t 'CDATA'><!ATTLIST Content type %t; 'md5'>",
            &by_default,
        ),
        (
            "a parameter entity in a value of the document's own",
            "<!ENTITY % t 'd'><!ENTITY h 'm%t;5'>",
            &by_entity,
        ),
    ] {
        assert!(!is_read(&with_the_definition(definition, items)), "{case}");
    }
    let ended_by_an_entity =
        with_the_definition("<!ENTITY h 'md5'><!ENTITY % p ']'> %p;", &by_entity);
    let ended_by_an_entity = String::from_utf8(ended_by_an_entity)
        .unwrap()
        .replace("%p;]>", "%p;>");
    assert!(!is_read(ended_by_an_entity.as_bytes()));
    let notation = "<!NOTATION md5 SYSTEM 'x'><!ATTLIST Content type NOTATION (md5) 'md5'>";
    assert!(is_read(&with_the_definition(notation, &by_default)));
}

#[test]
fn a_parameter_entity_adds_as_much_as_the_document_is_long_and_stands_40_deep_in_a_value() {
    let by_entity = typed(" type='&h;'");
    let twice = |length: usize| {
        let spaces = " ".repeat(length);
        format!("<!ENTITY % s '{spaces}'> %s; %s; <!ENTITY h 'md5'>")
    };
    assert!(is_read(&with_the_definition(&twice(2_000), &by_entity)));
    let document = with_the_definition(
        &format!("{}{}", twice(1_000_000), " ".repeat(1_100_000)),
        &by_entity,
    );
    assert!(is_read(&document));

    let within_a_value = |count: usize| {
        let entities: String = (1..count)
            .map(|entity| format!("<!ENTITY % e{entity} '&#37;e{};'>", entity + 1))
            .collect();
        let used = "<!ENTITY % q \"<!ENTITY h '&#37;e1;'>\"> %q;";
        format!("{entities}<!ENTITY % e{count} 'md5'>{used}")
    };
    assert!(is_read(&with_the_definition(
        &within_a_value(40),
        &by_entity
    )));
    let too_deep = compiled(
        "own.ioc",
        &with_the_definition(&within_a_value(41), &by_entity),
    );
    assert_eq!(too_deep.account.damaged.len(), 1);
}

#[test]
fn each_character_a_name_may_not_hold_is_an_underscore_in_it() {
    let document = holding(&typed(" type='md5'"));
    let compiled = compiled("a\\b?c%d*e:f|g\"h<i>j k\tl.ioc", document.as_bytes());

    assert_eq!(
        compiled.name_reported_for(MD5),
        Some(format!("a_b_c_d_e_f_g_h_i_j_k_l.ioc.{MD5}.UNOFFICIAL"))
    );
}

const OUTSIDE: &str = "SYSTEM 'openioc.dtd'";
const USED: &str = "[<!ENTITY % e ''> %e;]";

fn typed_under(outside: &str, attributes: &str) -> String {
    holding(&typed(attributes)).replace("<ioc ", &format!("<!DOCTYPE ioc {outside}>\n<ioc "))
}

#[test]
fn an_entity_nobody_declares_is_passed_over_where_its_declaration_may_lie_outside() {
    let hidden = " type='md5&u;'";
    for (case, document) in [
        ("SYSTEM", typed_under(OUTSIDE, hidden)),
        ("PUBLIC", typed_under("PUBLIC '-//a' 'b'", hidden)),
        ("a parameter entity", typed_under(USED, hidden)),
        (
            "not standalone",
            typed_under(OUTSIDE, hidden).replace("\"us-ascii\"", "'us-ascii' standalone='no'"),
        ),
        (
            "another instruction says standalone",
            typed_under(OUTSIDE, hidden).replace("<!DOCTYPE", "<?p standalone='yes'?><!DOCTYPE"),
        ),
        (
            "the value whole",
            typed_under(OUTSIDE, " type='&u;m&u;d&v;5&u;'"),
        ),
        (
            "within another entity",
            typed_under(
                &format!("{OUTSIDE} [<!ENTITY g '&f;'><!ENTITY f '&u;md5&v;'>]"),
                " type='&g;'",
            ),
        ),
        (
            "a default",
            typed_under(
                &format!("{OUTSIDE} [<!ATTLIST Content type CDATA 'md5&u;'>]"),
                "",
            ),
        ),
        (
            "a default of tokens",
            typed_under(
                &format!("{OUTSIDE} [<!ATTLIST Content type NMTOKEN 'md5 &u;'>]"),
                "",
            ),
        ),
        (
            "tokens with spaces",
            typed_under(
                &format!("{OUTSIDE} [<!ATTLIST Content type NMTOKEN #REQUIRED>]"),
                " type=' &u; md5 &u; '",
            ),
        ),
        (
            "a context",
            typed_under(OUTSIDE, "").replace(
                "<Content>",
                "<Context document='File&u;Item' search='&u;FileItem/Md5sum'/><Content>",
            ),
        ),
        (
            "a default whose entity is declared behind it",
            typed_under(
                &format!("{OUTSIDE} [<!ATTLIST Content type CDATA 'md5&g;'><!ENTITY g 'x'>]"),
                "",
            ),
        ),
        (
            "an entity of one declared behind its first use",
            typed_under(
                &format!(
                    "{OUTSIDE} [<!ENTITY f '&g;d5'><!ATTLIST Content a CDATA '&f;'><!ENTITY g 'm'>]"
                ),
                " type='&f;'",
            ),
        ),
        (
            "a default the first parameter entity holds",
            typed_under(
                "[<!ENTITY % e '<!ATTLIST Content type CDATA \"md5&#38;u;\">'> %e;]",
                "",
            ),
        ),
        (
            "a parameter entity nobody declares",
            typed_under(&format!("{OUTSIDE} [%u; <!ENTITY h 'md5'>]"), " type='&h;'"),
        ),
    ] {
        let compiled = compiled("own.ioc", document.as_bytes());

        assert!(compiled.name_reported_for(MD5).is_some(), "{case}");
        assert_eq!(compiled.account.damaged, [], "{case}");
    }
}

#[test]
fn an_entity_nobody_declares_is_damage_where_nothing_may_declare_it_outside() {
    let hidden = " type='md5&u;'";
    let standalone =
        |document: String| document.replace("\"us-ascii\"", "\"us-ascii\" standalone = 'yes' ");
    for (case, document) in [
        (
            "no definition",
            holding(&typed(hidden)).replacen('\n', "\n\n", 1),
        ),
        ("its own definition", typed_under("[]", hidden)),
        (
            "a parameter entity from outside",
            typed_under("[<!ENTITY % e SYSTEM 'x'> %e;]", hidden),
        ),
        (
            "a parameter entity not used",
            typed_under("[<!ENTITY % e ''>]", hidden),
        ),
        ("standalone", standalone(typed_under(OUTSIDE, hidden))),
        (
            "standalone with a parameter entity",
            standalone(typed_under(USED, hidden)),
        ),
        (
            "PUBLIC without a place",
            typed_under("PUBLIC '-//a'", hidden),
        ),
        ("a type named SYSTEM", typed_under("SYSTEM []", hidden)),
        (
            "a default",
            typed_under("[<!ATTLIST Content type CDATA 'md5&u;'>]", ""),
        ),
        ("a prefix", typed_under("[]", " type='md5' xmlns:p='&u;'")),
    ] {
        assert_eq!(
            damage_of(document.as_bytes()),
            Some((3, DocumentDamage::Markup(MarkupDamage::EntityNotDeclared))),
            "{case}"
        );
        assert!(!is_read(document.as_bytes()), "{case}");
    }
    let not_asked_for = typed_under("[<!ATTLIST Content b CDATA '&u;'>]", " type='md5' a='&u;'");
    assert!(is_read(not_asked_for.as_bytes()));
}

#[test]
fn an_attribute_or_a_hash_without_a_value_is_damage() {
    let used = typed(" type='&h;'");
    let kept = typed(" type='md5'");
    for (case, definition, items, damage) in [
        (
            "an entity from outside",
            "<!ENTITY h SYSTEM 'x'>",
            used.clone(),
            MarkupDamage::EntityOutside,
        ),
        (
            "one from outside within another",
            "<!ENTITY h 'md5&x;'><!ENTITY x PUBLIC 'x' 'y'>",
            used.clone(),
            MarkupDamage::EntityOutside,
        ),
        (
            "an entity within itself",
            "<!ENTITY h 'md5&h;'>",
            used.clone(),
            MarkupDamage::EntitiesTooDeep,
        ),
        (
            "an entity stated as nothing",
            "<!ENTITY h md5>",
            used.clone(),
            MarkupDamage::DeclarationNotWritten,
        ),
        (
            "an entity of no character",
            "<!ENTITY h 'md5&#0;'>",
            used.clone(),
            MarkupDamage::DeclarationNotWritten,
        ),
        (
            "a parameter entity in the document's own value",
            "<!ENTITY % t 'd'><!ENTITY h 'm%t;5'>",
            used.clone(),
            MarkupDamage::DeclarationNotWritten,
        ),
        (
            "a sign alone in an entity",
            "<!ENTITY h 'md5& '>",
            used,
            MarkupDamage::ReferenceNotWritten,
        ),
        (
            "a sign alone",
            "",
            typed(" type='md5& '"),
            MarkupDamage::ReferenceNotWritten,
        ),
        (
            "a name that is none",
            "<!ENTITY % e ''> %e;",
            typed(" type='md5&1x;'"),
            MarkupDamage::ReferenceNotWritten,
        ),
        (
            "a sign alone in a prefix",
            "",
            typed(" type='md5' xmlns:a='x?a=b&c=d'"),
            MarkupDamage::ReferenceNotWritten,
        ),
        (
            "no character",
            "",
            typed(" type='md5&#x110000;'"),
            MarkupDamage::ReferenceNotWritten,
        ),
        (
            "a character no document may hold",
            "",
            typed(" type='md5&#1;'"),
            MarkupDamage::ReferenceNotWritten,
        ),
        (
            "a sign alone in a hash",
            "",
            kept.replace(MD5, &format!("{MD5}&")),
            MarkupDamage::ReferenceNotWritten,
        ),
        (
            "a sign alone in a default",
            "<!ATTLIST Content type CDATA 'md5&'>",
            typed(""),
            MarkupDamage::ReferenceNotWritten,
        ),
    ] {
        let document = with_the_definition(definition, &format!("\n{items}"));

        assert_eq!(
            damage_of(&document),
            Some((4, DocumentDamage::Markup(damage))),
            "{case}"
        );
        assert!(!is_read(&document), "{case}");
    }
}

#[test]
fn a_parameter_entity_without_a_text_is_damage_and_an_entity_without_one_is_where_it_is_used() {
    let kept = typed(" type='md5'");
    for (case, definition) in [
        ("a parameter entity nobody declared", "\n%u;"),
        (
            "a parameter entity stated as nothing",
            "<!ENTITY % u x>\n%u;",
        ),
        ("one of no character", "<!ENTITY % u '&#0;'>\n%u;"),
        ("one of another", "<!ENTITY % e ''><!ENTITY % u '%e;'>\n%u;"),
    ] {
        let document = with_the_definition(definition, &kept);
        assert_eq!(
            damage_of(&document).map(|(line, _)| line),
            Some(3),
            "{case}"
        );
    }
    assert!(is_read(&with_the_definition(
        "<!ENTITY a 'b & c'><!ENTITY d '100%'><!ENTITY e '&#0;'>",
        &kept
    )));
}

#[test]
fn an_entity_from_outside_is_passed_over_within_one_the_document_has_used_before() {
    let outside = "<!ENTITY x SYSTEM 'x'><!ENTITY f 'd5&x;'><!ENTITY h 'm&f;'>";
    let used = typed(" type='&h;'");
    for (case, definition, items, is_read_on) in [
        ("in a text", outside, format!("<x>a &h; b</x>{used}"), true),
        (
            "in a text, one within it",
            outside,
            format!("&h;{}", typed(" type='m&f;'")),
            true,
        ),
        ("not used", outside, used.clone(), false),
        ("used behind", outside, format!("{used}&h;"), false),
        ("another used", outside, format!("&x;&amp;{used}"), false),
        (
            "the one from outside itself",
            outside,
            format!("&h;&x;{}", typed(" type='md5&x;'")),
            false,
        ),
        (
            "in a comment",
            outside,
            format!("<!-- &h; -->{used}"),
            false,
        ),
        (
            "in a default before the one within it was declared",
            "<!ENTITY % p ''> %p; <!ENTITY h 'md5&x;'><!ATTLIST Content a CDATA '&h;'><!ENTITY x SYSTEM 'x'>",
            used.clone(),
            true,
        ),
    ] {
        let document = with_the_definition(definition, &items);

        assert_eq!(is_read(&document), is_read_on, "{case}");
        assert_eq!(
            damage_of(&document).map(|(_, damage)| damage),
            (!is_read_on).then_some(DocumentDamage::Markup(MarkupDamage::EntityOutside)),
            "{case}"
        );
    }
}

#[test]
fn a_prefix_whose_namespace_is_empty_or_reserved_is_not_declared() {
    let counts = format!(
        "<Q:Context document='x' search='y'/><Content type='string'>{MD5}</Content></IndicatorItem>"
    );
    let named = "<IndicatorItem><Context document='FileItem' search='FileItem/Md5sum'/>";
    let tokens = format!("{OUTSIDE} [<!ATTLIST y xmlns:Q NMTOKEN #IMPLIED>]");
    let entity = format!("{OUTSIDE} [<!ENTITY g ''>]");
    for (case, definition, namespace, is_declared) in [
        ("a namespace", OUTSIDE, "u", true),
        ("nothing", OUTSIDE, "", false),
        ("an entity nobody declares", OUTSIDE, "&u;", false),
        ("more than that", OUTSIDE, "&u;x", true),
        ("an empty entity", &entity, "&g;", true),
        ("a space", OUTSIDE, " ", true),
        ("a space for a token", &tokens, " &u;&#32;", false),
        (
            "XML's",
            OUTSIDE,
            "http://www.w3.org/XML/1998/namespace",
            false,
        ),
        (
            "XML's with a number",
            OUTSIDE,
            "http://www.w3.org/XML/1998/namespac&#101;",
            false,
        ),
        (
            "that of prefixes",
            OUTSIDE,
            "http://www.w3.org/2000/xmlns/",
            false,
        ),
    ] {
        let items = format!("<y xmlns:Q='{namespace}'>{named}{counts}</y>");
        let document =
            holding(&items).replace("<ioc ", &format!("<!DOCTYPE ioc {definition}><ioc "));
        assert_eq!(is_read(document.as_bytes()), !is_declared, "{case}");
    }
    let of_prefixes = format!("<y xmlns:xmlns='u'>{named}{counts}</y>").replace("Q:", "xmlns:");
    assert!(is_read(holding(&of_prefixes).as_bytes()));
}

#[test]
fn an_instruction_that_begins_as_a_declaration_does_is_none() {
    let hash = typed(" type='md5'");
    let begun = |start: &str| format!("{start}<ioc><Indicator>{hash}</Indicator></ioc>");
    for start in [
        "<?xml-stylesheet encoding=\"UTF-7\"?>",
        "<?xmlx encoding='UTF-7'?>",
        "<?p encoding='UTF-7'?>",
        "<?xml version='1.0'?><?xml-stylesheet encoding='UTF-7'?>",
        "<?xml version='encoding=\"UTF-7\"'?>",
        "<?xml\tversion='1.0'\nencoding\n=\n'JOHAB'\r?>",
    ] {
        assert!(is_read(begun(start).as_bytes()), "{start}");
    }
    for start in [
        "<?xml version='1.0' encoding=UTF-7?>",
        "<?xml version='1.0' encoding='UTF-7?>",
        "<?xml version='1.0' encoding?>",
        "\u{feff}<?xml version='1.0' standalone=yes?>",
    ] {
        let start = format!("{start}\n");
        assert_eq!(
            damage_of(begun(&start).as_bytes()),
            Some((1, DocumentDamage::Text(TextDamage::DeclarationNotWritten))),
            "{start}"
        );
    }
}

#[test]
fn what_a_definition_holds_beside_its_declarations_is_passed_over() {
    let by_entity = typed(" type='&h;'");
    for (case, definition) in [
        (
            "an instruction",
            "<?p ]> %e; <!ENTITY h 'x'> ?><!ENTITY h 'md5'>",
        ),
        (
            "an instruction in a parameter entity",
            "<!ENTITY % p \"<?p ' ?><!ENTITY h 'md5'>\"> %p;",
        ),
        (
            "an attribute without a default",
            "<!ATTLIST Content a CDATA #REQUIRED b CDATA #IMPLIED><!ENTITY h 'md5'>",
        ),
        (
            "a parameter entity declared within another",
            "<!ENTITY % p '<!ENTITY &#37; q \"<!ENTITY h &#39;md5&#39;>\">'> %p; %q;",
        ),
    ] {
        let compiled = compiled("own.ioc", &with_the_definition(definition, &by_entity));

        assert!(compiled.name_reported_for(MD5).is_some(), "{case}");
        assert_eq!(compiled.account.damaged, [], "{case}");
    }
    let required = "<!ATTLIST Content type CDATA #REQUIRED>";
    let document = with_the_definition(required, &typed(""));
    assert!(!is_read(&document));
    assert_eq!(damage_of(&document), None);
}

#[test]
fn damage_within_a_definition_is_named_by_its_own_line() {
    for (definition, line) in [
        ("<!ENTITY h 'md5'>\n\n x", 4),
        ("\n<!ATTLIST Content type\nCDATA\n>", 5),
        ("\n\n<!-- ", 4),
        ("<!ENTITY % p '\n\nx'>\n%p;", 5),
    ] {
        let document = with_the_definition(definition, &typed(" type='md5'"));
        assert_eq!(
            damage_of(&document).map(|(line, _)| line),
            Some(line),
            "{definition}"
        );
    }
}

#[test]
fn a_kind_an_entity_gives_counts_as_the_document_states_it() {
    let kind = "<!ENTITY kind 'md5'><!ENTITY spaced ' md5 '>";
    for (case, declared, attributes, is_kind) in [
        ("a default", "CDATA '&kind;'", "", true),
        ("a default of a token", "NMTOKEN '&kind;'", "", true),
        ("a default of a choice", "(md5|x) '&kind;'", "", true),
        ("a default with spaces", "CDATA '&spaced;'", "", false),
        (
            "a token with spaces",
            "NMTOKEN #IMPLIED",
            " type='&spaced;'",
            true,
        ),
        (
            "a choice with spaces",
            "(md5|x) #IMPLIED",
            " type='&spaced;'",
            true,
        ),
        (
            "a text with spaces",
            "CDATA #IMPLIED",
            " type='&spaced;'",
            false,
        ),
    ] {
        let definition = format!("{kind}<!ATTLIST Content type {declared}>");
        let document = with_the_definition(&definition, &typed(attributes));

        assert_eq!(is_read(&document), is_kind, "{case}");
        assert_eq!(damage_of(&document), None, "{case}");
    }
    let held = "<!ENTITY a 'd5'><!ENTITY % p \"<!ENTITY b '&#38;a;'>\"> %p;";
    let used_before = format!("&b;{}", typed(" type='m&b;'"));
    let document = with_the_definition(held, &used_before);
    assert!(is_read(&document));
    assert_eq!(damage_of(&document), None);
}

#[test]
fn a_prefix_is_given_only_while_an_element_that_gives_it_is_open() {
    let definition = "<!ATTLIST g xmlns:Q CDATA 'u'><!ATTLIST h xmlns:R CDATA 'u'>";
    let asked = "<Q:x/><R:x/>";
    let hash = typed(" type='md5'").replace("Content", "Q:Content");
    for (case, items, is_given) in [
        ("within it", format!("<g>{hash}</g>"), true),
        ("behind it", format!("<g>{asked}</g>{hash}"), false),
        ("asked before", format!("{asked}<g>{asked}{hash}</g>"), true),
        (
            "asked in another",
            format!("<h>{asked}<g>{hash}</g></h>"),
            true,
        ),
        (
            "closed and opened",
            format!("<g>{asked}</g><h>{asked}<g>{hash}</g></h>"),
            true,
        ),
        (
            "another in its place",
            format!("<h><g>{asked}</g><h>{asked}{hash}</h></h>"),
            false,
        ),
        (
            "the outer of two",
            format!("<g><g>{asked}</g><h>{hash}</h></g>"),
            true,
        ),
        (
            "one closed before",
            format!("<h>{asked}</h><g>{hash}</g>"),
            true,
        ),
        ("an empty one", format!("<h>{asked}<g/>{hash}</h>"), false),
        (
            "asked twice below one that gives another",
            format!("<h><g><h><Q:x/>{hash}</h></g></h>"),
            true,
        ),
    ] {
        assert_eq!(
            is_read(&with_the_definition(definition, &items)),
            is_given,
            "{case}"
        );
    }
}

#[test]
fn a_value_that_is_damage_is_named_at_the_line_its_tag_or_text_begins_in() {
    let kept = typed(" type='md5'");
    for (case, item) in [
        ("an attribute", typed("\n\ntype='md5&#0;'\n")),
        (
            "a hash",
            typed(" type='md5'").replace("</Content>", "\n&#0;\n\n</Content>"),
        ),
    ] {
        let document = with_the_definition("", &format!("{kept}\n\n{item}"));

        assert_eq!(
            damage_of(&document),
            Some((5, DocumentDamage::Markup(MarkupDamage::ReferenceNotWritten))),
            "{case}"
        );
    }
}

#[test]
fn names_that_differ_only_beyond_ascii_stay_apart_in_every_encoding() {
    let document = |encoding: &str, ascii: fn(&[u8]) -> Vec<u8>, first: &[u8], second: &[u8]| {
        [
            &ascii(format!("<?xml version='1.0' encoding='{encoding}'?>").as_bytes())[..],
            &ascii(b"<!DOCTYPE ioc [<!ENTITY "),
            first,
            &ascii(b" 'string'><!ENTITY "),
            second,
            &ascii(b" 'md5'>]><ioc><Indicator><IndicatorItem><Content type='&"),
            second,
            &ascii(b";'>"),
            &ascii(MD5.as_bytes()),
            &ascii(b"</Content></IndicatorItem></Indicator></ioc>"),
        ]
        .concat()
    };
    for (encoding, first, second) in [
        ("ISO-8859-1", b"\xe9".as_slice(), b"\xe8".as_slice()),
        ("Shift_JIS", b"\x89\xef", b"\x8e\xed"),
        ("Shift_JIS", b"\x89\x5c", b"\x8e\x5c"),
        ("Shift_JIS", b"\x89\x5c", b"\x89\x5d"),
        ("GB18030", b"\x81\x30\x81\x30", b"\x82\x30\x81\x30"),
        ("GB18030", b"\x81\x30\x81\x30", b"\x81\x31\x81\x30"),
        ("GB18030", b"\x81\x30\x81\x30", b"\x81\x30\x82\x30"),
        ("GB18030", b"\x81\x30\x81\x30", b"\x81\x30\x81\x31"),
        ("ISO-2022-JP", b"\x1b$B2q\x1b(B", b"\x1b$B<o\x1b(B"),
        ("ISO-2022-KR", b"\x1b$)C\x0e0!\x0f", b"\x0e0\"\x0f"),
        ("UTF-7", b"+AOk-", b"+AOg-"),
    ] {
        let document = document(encoding, <[u8]>::to_vec, first, second);
        assert_read_to_its_end(encoding, &document);
    }
    let in_ebcdic = document("IBM037", in_ebcdic_of_the_united_states, b"\x43", b"\x44");
    assert_read_to_its_end("IBM037", &in_ebcdic);
}

#[test]
fn a_document_in_ebcdic_that_names_no_code_page_is_in_that_of_the_united_states() {
    for encoding in ["utf-8", "UTF8", "utf-16", "utf16"] {
        let document = in_ebcdic_of_the_united_states(&declaring(encoding, b""));
        assert_read_to_its_end(encoding, &document);
        let comment = [
            &in_ebcdic_of_the_united_states(b"<x a='")[..],
            b"\x41",
            &in_ebcdic_of_the_united_states(b"'/>"),
        ];
        let document = with_bytes_before_the_hash(&document, &comment.concat());
        assert_damaged_before_the_hash(encoding, &document);
    }
}

#[test]
fn a_name_is_the_same_in_whichever_character_set_it_is_written() {
    let comment = b"<!-- \x1b$)G\x0eDc\x0f -->";
    let prefixed = |encoding: &str, declared: &[u8], used: &[u8]| {
        [
            format!("<?xml version='1.0' encoding='{encoding}'?><ioc xmlns:").as_bytes(),
            declared,
            b"='u'>",
            comment,
            b"<Indicator><IndicatorItem><",
            used,
            format!(":Content type='md5'>{MD5}</").as_bytes(),
            used,
            b":Content></IndicatorItem></Indicator></ioc>",
        ]
        .concat()
    };
    for encoding in ["ISO-2022-CN", "ISO-2022-CN-EXT"] {
        let document = prefixed(encoding, b"\x1b$)A\x0eVP\x0f", b"\x0eDc\x0f");
        assert_read_to_its_end(encoding, &document);
    }
}
