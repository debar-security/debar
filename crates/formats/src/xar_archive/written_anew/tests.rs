use debar_matching::WorkMeter;

use super::*;
use crate::byte_store::ProducedInMemory;

fn anew(inner: &[u8], past_ascii: PastAsciiInValues) -> (Vec<u8>, LikeTheReference) {
    let table = Object::held(inner.to_vec(), WorkMeter::unlimited());
    let mut written = ProducedInMemory::default();
    let subdocument = ObjectWindow {
        offset: 0,
        length: inner.len().try_into().unwrap(),
    };
    let likeness = write_anew(&table, subdocument, past_ascii, &mut written).unwrap();
    (written.bytes, likeness)
}

fn exactly(inner: &str) -> String {
    let (written, likeness) = anew(inner.as_bytes(), PastAsciiInValues::StandsForItself);
    assert_eq!(likeness, LikeTheReference::ToTheByte, "{inner}");
    String::from_utf8(written).unwrap()
}

#[test]
fn text_is_escaped_and_its_line_ends_are_one_byte() {
    assert_eq!(
        exactly("a>b \"c\" 'd'\r\ne\rf\ng\th]]"),
        "a&gt;b \"c\" 'd'\ne\nf\ng\th]]"
    );
    assert_eq!(
        exactly("&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&#13;&#10;&#9;&#233;é"),
        "&lt;&gt;&amp;\"'AB&#13;\n\téé"
    );
}

#[test]
fn an_attribute_is_quoted_and_escaped_in_one_way() {
    assert_eq!(
        exactly("<a  b = 'x\"y' c=\"it's\"\nd='&quot;&apos;&lt;>&gt;&amp;'/>"),
        "<a b=\"x&quot;y\" c=\"it's\" d=\"&quot;'&lt;&gt;&gt;&amp;\"/>"
    );
    assert_eq!(
        exactly("<a b='1\r\n2\r3\n4\t5&#10;6&#13;7&#9;8' />"),
        "<a b=\"1 2 3 4 5&#10;6&#13;7&#9;8\"/>"
    );
}

#[test]
fn characters_past_ascii_in_a_value_are_numbers_where_no_encoding_is_named() {
    let inner = "é<a b='xé日y😀&#233;z' xmlns='é'>é</a>";
    assert_eq!(exactly(inner), "é<a xmlns=\"é\" b=\"xé日y😀éz\">é</a>");
    let (written, likeness) = anew(inner.as_bytes(), PastAsciiInValues::IsWrittenAsANumber);
    assert_eq!(likeness, LikeTheReference::ToTheByte);
    assert_eq!(
        String::from_utf8(written).unwrap(),
        "é<a xmlns=\"é\" b=\"x&#xE9;&#x65E5;y&#x1F600;&#xE9;z\">é</a>"
    );
}

#[test]
fn declared_namespaces_come_before_the_other_attributes() {
    assert_eq!(
        exactly("<p:a b='1' xmlns:p='u' xmlnsx='2' p:c='3' xmlns='d'></p:a >"),
        "<p:a xmlns:p=\"u\" xmlns=\"d\" b=\"1\" xmlnsx=\"2\" p:c=\"3\"/>"
    );
    assert_eq!(
        exactly("<a xmlns:xml='x' xmlns:p='' xmlns='' xmlns:xmlq='q'/>"),
        "<a xmlns=\"\" xmlns:xmlq=\"q\"/>"
    );
}

#[test]
fn a_namespace_is_quoted_by_what_it_holds() {
    assert_eq!(
        exactly("<a xmlns='u\"v>&amp;&lt;&#10;\r\nw'/>"),
        "<a xmlns='u\"v>&#38;<\n w'/>"
    );
    assert_eq!(
        exactly("<a xmlns=\"u&quot;v'&quot;\"/>"),
        "<a xmlns=\"u&quot;v'&quot;\"/>"
    );
    assert_eq!(exactly("<a xmlns='&apos;'/>"), "<a xmlns=\"'\"/>");
}

#[test]
fn only_an_element_that_holds_nothing_is_closed_at_once() {
    assert_eq!(
        exactly("<a></a><b> </b ><c\n/><d><![CDATA[]]></d><e><!----></e>"),
        "<a/><b> </b><c/><d><![CDATA[]]></d><e><!----></e>"
    );
}

#[test]
fn a_namespace_that_only_starts_like_one_not_written_is_written() {
    for address in [
        "http://www.w3.org/XML/1998/namespace/",
        "http://www.w3.org/XML/1998/namespac",
        "http://www.w3.org/2000/xmlns",
    ] {
        let element = format!("<a xmlns:xmlnsx=\"{address}\"/>");
        assert_eq!(exactly(&element), element);
    }
}

#[test]
fn sections_of_character_data_side_by_side_are_one() {
    assert_eq!(
        exactly("<![CDATA[x<&\r\n]]]><![CDATA[]]><![CDATA[y]]> <![CDATA[z]]>"),
        "<![CDATA[x<&\r\n]y]]> <![CDATA[z]]>"
    );
}

#[test]
fn comments_and_instructions_keep_what_they_say() {
    assert_eq!(
        exactly("<!-- a&amp;\r\nb\r>- --><?pi \t some?  data\r?><?pj?><?pk  ?>"),
        "<!-- a&amp;\nb\n>- --><?pi some?  data\n?><?pj?><?pk ?>"
    );
}

#[test]
fn what_the_reference_would_not_have_read_is_kept_and_said_to_differ() {
    for (inner, expected) in [
        ("a&unknown;b", "a&unknown;b"),
        ("<a b='&unknown;'/>", "<a b=\"&unknown;\"/>"),
        ("<a xmlns='&unknown;'/>", "<a xmlns=\"&unknown;\"/>"),
        ("<a xmlns:xmlns='u'/>", "<a/>"),
        (
            "<a xmlns:p='http://www.w3.org/XML/1998/namespace'/>",
            "<a xmlns:p=\"http://www.w3.org/XML/1998/namespace\"/>",
        ),
        (
            "<a xmlns='http://www.w3.org/2000/xmln&#115;/'/>",
            "<a xmlns=\"http://www.w3.org/2000/xmlns/\"/>",
        ),
        ("<![CDATA[]]]]><![CDATA[>]]>", "<![CDATA[]]>]]>"),
        ("<![CDATA[]]]><![CDATA[]>]]>", "<![CDATA[]]>]]>"),
    ] {
        let (written, likeness) = anew(inner.as_bytes(), PastAsciiInValues::StandsForItself);
        assert_eq!(String::from_utf8(written).unwrap(), expected);
        assert_eq!(likeness, LikeTheReference::Nearly, "{inner}");
    }
    let (written, likeness) = anew(b"<a b='x\xff'/>", PastAsciiInValues::IsWrittenAsANumber);
    assert_eq!(written, b"<a b=\"x\xff\"/>");
    assert_eq!(likeness, LikeTheReference::Nearly);
}

#[test]
fn what_is_longer_than_one_reading_is_written_whole() {
    let long = "words and é ".repeat(20_000);
    let element = format!("<{0} {0}='{long}'>{long}</{0}>", "n".repeat(40_000));
    assert_eq!(exactly(&element), element.replace('\'', "\""));
    let comment = format!("<!--{long}--><![CDATA[{long}]]><?pi {long}?>");
    assert_eq!(exactly(&comment), comment);
}

#[test]
fn what_breaks_off_anywhere_ends() {
    let whole = "a&amp;<p:a b='1' xmlns:p=\"u\">x<![CDATA[y]]><![CDATA[z]]><!--c--><?pi d?></p:a>";
    for until in 0..whole.len() {
        let kept = whole.as_bytes().get(..until).unwrap();
        let (written, _) = anew(kept, PastAsciiInValues::IsWrittenAsANumber);
        assert!(written.len() <= whole.len().saturating_mul(2));
    }
}
