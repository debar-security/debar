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

#[test]
fn a_document_debar_cannot_read_is_named_as_not_supported() {
    let plain = holding(&item("FileItem/Md5sum", "md5", MD5));
    let with = |definition: &str| {
        plain
            .replace("<ioc ", &format!("<!DOCTYPE ioc [{definition}]><ioc "))
            .into_bytes()
    };
    for (document, holds) in [
        (
            plain.replace("us-ascii", "UTF-7").into_bytes(),
            "indicators of compromise in an encoding Debar does not read",
        ),
        (
            b"\x4c\x6f\xa7\x94\x93".to_vec(),
            "indicators of compromise in an encoding Debar does not read",
        ),
        (
            with("<!ENTITY % more SYSTEM 'more.dtd'> %more;"),
            "indicators of compromise with a document type definition Debar does not read",
        ),
    ] {
        let compiled = compiled("own.ioc", &document);

        let left_out = compiled.account.signatures_left_out();
        assert_eq!(left_out.len(), 1, "{holds}");
        assert_eq!(left_out[0].holds, holds);
        assert_eq!(left_out[0].because, LeftOutBecause::NotSupported);
        assert_eq!(compiled.name_reported_for(MD5), None);
    }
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
