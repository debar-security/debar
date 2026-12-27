use debar_matching::WorkMeter;

use super::*;
use crate::xml::bytes::HELD_AT_ONCE;

const TABLE: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar>\n <subdoc subdoc_name=\"n &#xE9;&amp;&#10;\">&lt;a b=&quot;1&quot;&gt;é&#13;&amp;&lt;/a&gt;</subdoc>\n <toc>\n  <checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>\n  <signature style=\"RSA\"><offset>20</offset><size>256</size><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>AAAA\r\nBBBB</X509Certificate></X509Data></KeyInfo></signature>\n  <file id=\"1\"><name>a &amp; é</name><name enctype=\"base64\">4oKs</name><link type=\"broken\">b</link><data><length>10</length><offset>276</offset><size>12</size><encoding style=\"application/x-gzip\"/><archived-checksum style=\"sha1\">00</archived-checksum></data><ea id=\"0\"><name>com.apple.k</name><offset>286</offset></ea></file>\n </toc>\n</xar>\n";

fn differing(part: &str, instead: &str) -> String {
    let table = TABLE.replacen(part, instead, 1);
    assert_ne!(table, TABLE, "{part}");
    table
}

fn is_plain(table: &[u8]) -> bool {
    is_in_plain_form(&Object::held(table.to_vec(), WorkMeter::unlimited())).unwrap()
}

#[test]
fn a_table_as_the_known_programs_write_it_is_in_the_plain_form_wherever_it_is_read_in_pieces() {
    assert!(is_plain(TABLE.as_bytes()));
    for before in (0..TABLE.len().saturating_add(8)).map(|less| HELD_AT_ONCE.saturating_sub(less)) {
        let spaces = format!("?>{}<xar>", " ".repeat(before));
        assert!(
            is_plain(TABLE.replacen("?>\n<xar>", &spaces, 1).as_bytes()),
            "{before}"
        );
    }
}

#[test]
fn a_table_that_departs_from_the_plain_form_in_one_place_is_not_in_it() {
    for (part, instead) in [
        ("<?xml", "\u{feff}<?xml"),
        ("version=\"1.0\"", "version='1.0'"),
        ("UTF-8", "utf-8"),
        (" encoding=\"UTF-8\"", ""),
        ("\"?>", "\" standalone=\"yes\"?>"),
        ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n", ""),
        ("\n<xar>", "\n<!DOCTYPE xar>\n<xar>"),
        ("\n<xar>", "\n<!-- a -->\n<xar>"),
        ("\n<xar>", "\n<?a b?>\n<xar>"),
        ("\n<xar>", "\na<xar>"),
        ("<toc>", "<![CDATA[a]]><toc>"),
        ("<toc>", "<!-- a --><toc>"),
        ("<toc>", "a<toc>"),
        ("<toc>", "<data></data><toc>"),
        ("<toc>", "<toc/><toc>"),
        ("</toc>\n", "</toc>\n<subdoc>a</subdoc>"),
        ("</xar>\n", "</xar>\n<xar/>"),
        ("</xar>\n", "</xar>\na"),
        ("</xar>\n", ""),
        ("</xar>\n", "</xar >"),
        ("</xar>\n", "</Xar>"),
        ("<xar>", "<xar >"),
        ("<xar>", "<xar xmlns=\"u\">"),
        ("<xar>", "<xar xmlns:a=\"u\">"),
        ("2000/09/xmldsig#", "2000/xmlns/"),
        ("<KeyInfo ", "<Other "),
        (
            "<X509Data>",
            "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
        ),
        ("<file id", "<file a:id"),
        ("<file id=\"1\"", "<file id='1'"),
        ("<file id=\"1\"", "<file  id=\"1\""),
        ("<file id=\"1\"", "<file\nid=\"1\""),
        ("<file id=\"1\"", "<file id =\"1\""),
        ("<file id=\"1\"", "<file id=\"1\"id2=\"1\""),
        ("<file id=\"1\"", "<file id=\"1\" id=\"1\""),
        ("<file id=\"1\"", "<file id=\"é\""),
        ("<file id=\"1\"", "<file id=\"<\""),
        ("<file id=\"1\"", "<file id=\">\""),
        ("<file id=\"1\"", "<file id=\"\n\""),
        ("<file id=\"1\"", "<file id=\"\t\""),
        ("<file id=\"1\"", "<file id=\"\u{7f}\""),
        ("<file id=\"1\"", "<file id=\"&#xG9;\""),
        ("<file id=\"1\"", "<file id=\"&#x;\""),
        ("<file id=\"1\"", "<file id=\"&#x100000E9;\""),
        ("<file id=\"1\"", "<file id=\"&#x110000;\""),
        ("<file id=\"1\"", "<file id=\"&#xE9\""),
        ("<file id=\"1\"", "<file id=\"&a;\""),
        ("<file id=\"1\"", "<file id=\"&#x31;\""),
        ("<file id=\"1\"", "<file id=\"&#49;\""),
        ("<file id=\"1\"", "<file id=\"&#xe9;\""),
        ("<file id=\"1\"", "<file id=\"&#x0E9;\""),
        ("<file id=\"1\"", "<file id=\"&#xFFFE;\""),
        ("<file id=\"1\"", "<file id=\"&#xD800;\""),
        ("<file id=\"1\"", "<file id=\"1"),
        ("<file id=\"1\"", "<file id"),
        ("<name>a", "<n:name>a"),
        ("<name>a", "<1name>a"),
        ("<name>a", "<né>a"),
        ("<name>a", "< name>a"),
        ("<name>a", "<name><xar></xar>a"),
        ("<name>a", "<name><toc></toc>a"),
        ("<name>a", "<name><subdoc></subdoc>a"),
        ("<name>a &amp; é</name>", "<name>a</nam>"),
        ("a &amp; é", "a > b"),
        ("a &amp; é", "&#38;"),
        ("a &amp; é", "&a;"),
        ("a &amp; é", "a & b"),
        ("a &amp; é", "\u{1}"),
        ("a &amp; é", "\u{0}"),
        ("a &amp; é", "\u{ffff}"),
        ("a &amp; é", "]]>"),
        ("&lt;a b", "<a b"),
        ("&lt;a b", "<a/>b"),
        ("&lt;a b", "<![CDATA[a]]>b"),
        ("&lt;a b", "\r\nb"),
        ("<offset>276", "<offset> 276"),
        ("<offset>276", "<offset>+276"),
        ("<offset>276", "<offset>"),
        ("<offset>276", "<offset>&#13;276"),
        ("<offset>276", "<offset>1234567890123456789"),
        ("<offset>276", "<offset><a/>276"),
        ("<offset>276</offset>", "<offset/>"),
        ("<offset>276", "<offset>\n"),
        ("<length>10", "<length>ten"),
        ("<size>12", "<size>1 2"),
        ("&lt;a b", "\r"),
    ] {
        let table = differing(part, instead);
        assert!(!is_plain(table.as_bytes()), "{instead:?} for {part:?}");
    }
}

#[test]
fn a_table_past_a_bound_of_the_plain_form_is_not_in_it() {
    let nested = |deep: usize| {
        let inside = format!("{}{}", "<a>".repeat(deep), "</a>".repeat(deep));
        TABLE.replacen("<name>a", &format!("<name>{inside}a"), 1)
    };
    let around = 4;
    let deepest = DEEPEST_PLAIN_ELEMENT.saturating_sub(around);
    assert!(is_plain(nested(deepest).as_bytes()));
    assert!(!is_plain(nested(deepest.saturating_add(1)).as_bytes()));
    let named = |length: usize| {
        let name = "n".repeat(length);
        TABLE.replacen("<name>a", &format!("<name><{name}/>a"), 1)
    };
    assert!(is_plain(named(LONGEST_PLAIN_NAME).as_bytes()));
    assert!(!is_plain(
        named(LONGEST_PLAIN_NAME.saturating_add(1)).as_bytes()
    ));
    let with_attributes = |count: usize| {
        let attributes: Vec<String> = (0..count).map(|at| format!(" a{at}=\"\"")).collect();
        let attributes = attributes.concat();
        TABLE.replacen("<name>a", &format!("<name{attributes}>a"), 1)
    };
    assert!(is_plain(with_attributes(MOST_PLAIN_ATTRIBUTES).as_bytes()));
    assert!(!is_plain(
        with_attributes(MOST_PLAIN_ATTRIBUTES.saturating_add(1)).as_bytes()
    ));
    let tag_of = |length: usize| {
        let value = "1".repeat(length.saturating_sub("<file id=\"\">".len()));
        differing("id=\"1\"", &format!("id=\"{value}\""))
    };
    assert!(is_plain(tag_of(LONGEST_PLAIN_TAG).as_bytes()));
    assert!(!is_plain(
        tag_of(LONGEST_PLAIN_TAG.saturating_add(1)).as_bytes()
    ));
}

#[test]
fn the_references_the_known_programs_write_in_a_value_are_in_the_plain_form() {
    for value in ["&#9;", "&#10;", "&#13;", "&quot;", "&#x80;", "&#x10FFFF;"] {
        let table = differing("id=\"1\"", &format!("id=\"{value}\""));
        assert!(is_plain(table.as_bytes()), "{value}");
    }
}

#[test]
fn a_table_whose_outermost_element_is_no_xar_is_not_in_the_plain_form() {
    let table = TABLE
        .replacen("<xar>", "<rax>", 1)
        .replacen("</xar>", "</rax>", 1);
    assert!(!is_plain(table.as_bytes()));
}

#[test]
fn the_digits_of_a_number_are_counted_over_the_pieces_it_is_read_in() {
    let digits = MOST_DIGITS_OF_A_PLAIN_NUMBER;
    for before in 0..digits.saturating_mul(2) {
        let with = |digits: usize| {
            let number = format!("<offset>{}", "1".repeat(digits));
            let table = differing("<offset>276", &number);
            let starts = table.find(&number).unwrap();
            let spaces = HELD_AT_ONCE.saturating_sub(starts).saturating_sub(before);
            table.replacen("?>\n<xar>", &format!("?>{}<xar>", " ".repeat(spaces)), 1)
        };
        assert!(is_plain(with(digits).as_bytes()), "{before}");
        assert!(
            !is_plain(with(digits.saturating_add(1)).as_bytes()),
            "{before}"
        );
    }
}

#[test]
fn a_table_with_more_different_names_than_the_known_programs_write_is_not_in_the_plain_form() {
    let elements = |count: usize| (0..count).map(|at| format!("<e{at}/>")).collect::<Vec<_>>();
    let attributes = |count: usize| {
        (0..count)
            .map(|at| format!("<e a{at}=\"\"/>"))
            .collect::<Vec<_>>()
    };
    let spaces = |count: usize| {
        (0..count)
            .map(|at| {
                let bits = (0..10).map(|bit| {
                    let is_set = at.checked_shr(bit).unwrap_or_default() & 1 == 1;
                    if is_set { '\t' } else { ' ' }
                });
                format!("<e/>{}", bits.collect::<String>())
            })
            .collect::<Vec<_>>()
    };
    let holding = |parts: Vec<String>| {
        let parts = parts.concat();
        differing("<name>a", &format!("<name>{parts}a"))
    };
    let (few, many) = (150, 260);
    for (kind, few, many) in [
        ("elements", elements(few), elements(many)),
        ("attributes", attributes(few), attributes(many)),
        ("spaces", spaces(few), spaces(many)),
    ] {
        let again = [few.clone(), few.clone()].concat();
        assert!(is_plain(holding(again).as_bytes()), "{kind}");
        assert!(!is_plain(holding(many).as_bytes()), "{kind}");
    }
}

#[test]
fn a_table_in_the_plain_form_that_is_cut_short_or_holds_a_byte_that_is_no_utf_8_is_not_in_it() {
    let whole = TABLE.trim_end().as_bytes();
    for kept in 0..whole.len() {
        assert!(!is_plain(whole.get(..kept).unwrap()), "{kept}");
    }
    for at in 0..whole.len() {
        let mut damaged = whole.to_vec();
        *damaged.get_mut(at).unwrap() = 0xff;
        assert!(!is_plain(&damaged), "{at}");
    }
}
