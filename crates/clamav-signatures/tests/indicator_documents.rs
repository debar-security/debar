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
fn a_document_in_an_encoding_that_is_no_extension_of_ascii_is_named_as_not_supported() {
    for document in [
        declaring("UTF-7", b""),
        declaring("UTF-7-IMAP", b""),
        declaring("ISO-2022-JP", b""),
        declaring("iso-2022-kr", b""),
        declaring("IBM037", b""),
        declaring("KOI-7", b""),
        declaring("ISO-8859-12", b""),
        declaring("x-sjis", b""),
        b"\x4c\x6f\xa7\x94\x93".to_vec(),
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
    let mark = b"\xef\xbb\xbf".as_slice();
    let one_byte = declaring("IBM437", b"<x>\xe9</x>");
    let unknown = declaring("ISO-2022-JP", "<x>\u{e9}</x>".as_bytes());
    let long = declaring("IBM437", b"<x>\xe9</x>");
    let long = String::from_utf8_lossy(&long)
        .replacen(" encoding", &format!("{} encoding", " ".repeat(5_000)), 1)
        .replace(char::REPLACEMENT_CHARACTER, "");

    assert!(is_read(&[mark, &one_byte].concat()));
    assert!(is_read(&[mark, &unknown].concat()));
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

    let mib = " ".repeat(1024 * 1024);
    let half = " ".repeat(512 * 1024);
    let doubled = |entity: &str| format!("<!ENTITY % s '{entity}'> %s;");
    assert!(is_read(&with_the_definition(
        &format!("{} <!ENTITY h 'md5'>", doubled(&mib)),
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
    assert!(!is_read(&with_the_definition(&entities(41), &used)));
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
