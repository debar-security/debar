#![allow(clippy::unwrap_used)]

use debar_matching::WorkMeter;

use crate::apple_disk_image::fed_list::EndOfTheReading::{AtItsEnd as Whole, IllFormed as Damaged};
use crate::apple_disk_image::fed_list::{EndOfTheReading, read_by_the_reference};
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

type Parts<'l> = &'l [(&'l str, usize)];

fn is_read(list: Vec<u8>, starts: u64, ended: EndOfTheReading) {
    let shown = String::from_utf8_lossy(list.get(..list.len().min(300)).unwrap()).into_owned();
    let work = WorkMeter::unlimited();
    let read = read_by_the_reference(
        &Object::held(list, work),
        &BoundedMemory::bounded_by(Some(1 << 20)),
    )
    .unwrap();
    assert_eq!(
        (read.starts_with_a_node_behind, read.ended),
        (starts, ended),
        "{shown}"
    );
}

fn are_read(lists: &[(Parts<'_>, u64, EndOfTheReading)]) {
    for (parts, starts, ended) in lists {
        let list = parts.iter().map(|(text, count)| text.repeat(*count));
        is_read(list.collect::<String>().into_bytes(), *starts, *ended);
    }
}

fn are_read_in(lists: &[(&[u8], u64, EndOfTheReading)]) {
    for (list, starts, ended) in lists {
        is_read(list.to_vec(), *starts, *ended);
    }
}

#[test]
fn markup_is_read_until_what_is_wrong_in_it() {
    are_read(&[
        (&[("<a><b>t</b></a>", 1)], 2, Whole),
        (&[("<a/>", 1)], 1, Whole),
        (&[("<a></a>", 1)], 1, Whole),
        (&[("<a><b/></a>\n", 1)], 2, Whole),
        (&[("", 1)], 0, Damaged),
        (&[("<a", 1)], 0, Damaged),
        (&[("<a>", 1)], 0, Damaged),
        (&[("<a><b>", 1)], 1, Damaged),
        (&[("<a></b>", 1)], 0, Damaged),
        (&[("<a></a><b/>", 1)], 0, Damaged),
        (&[("<a></a>t", 1)], 0, Damaged),
        (&[("<a></a><!-- c --><?p i?>", 1)], 1, Whole),
        (&[("t<a/>", 1)], 0, Damaged),
        (&[("<a><b>t</b></a", 1)], 1, Damaged),
        (&[("<a b=\"c\"/>", 1)], 1, Whole),
        (&[("<a b='c' d = \"e\" />", 1)], 1, Whole),
        (&[("<a b=\"c\"d=\"e\"/>", 1)], 0, Damaged),
        (&[("<a b=\"c\" b=\"d\"/>", 1)], 0, Damaged),
        (&[("<a b/>", 1)], 0, Damaged),
        (&[("<a b=c/>", 1)], 0, Damaged),
        (&[("<a b=\"<\"/>", 1)], 0, Damaged),
        (&[("<a b=\"&lt;>\"/>", 1)], 1, Whole),
        (&[("<a xmlns=\"x\" xmlns=\"x\"/>", 1)], 0, Damaged),
        (&[("<a xmlns:c=\"\" xmlns:c=\"\"/>", 1)], 1, Whole),
        (&[("<a xmlns:xml=\"x\" xmlns:xml=\"x\"/>", 1)], 1, Whole),
        (
            &[(
                "<a xmlns=\"http://www.w3.org/2000/xmlns/\" xmlns=\"http://www.w3.org/XML/1998/namespace\"/>",
                1,
            )],
            1,
            Whole,
        ),
        (&[("<a xmlns:c=\"d\" xmlns:c=\"d\"/>", 1)], 0, Damaged),
        (&[("<a:b/>", 1)], 1, Whole),
        (&[("<a:b:c/>", 1)], 1, Whole),
        (&[("<a:/>", 1)], 1, Whole),
        (&[("<:a/>", 1)], 1, Whole),
        (&[("<a:1/>", 1)], 1, Whole),
        (&[("<1/>", 1)], 0, Damaged),
        (&[("<a><b></b ></a>", 1)], 2, Whole),
        (&[("<a><b></ b></a>", 1)], 0, Damaged),
        (&[("<a / >", 1)], 0, Damaged),
        (&[("<\u{e9}.\u{b7}-1/>", 1)], 1, Whole),
        (&[("<\u{d7}/>", 1)], 0, Damaged),
        (&[("<a>]]></a>", 1)], 0, Damaged),
        (&[("<a>]]</a>", 1)], 1, Whole),
        (&[("<a>\u{1}</a>", 1)], 0, Damaged),
        (&[("<a>\u{fffe}</a>", 1)], 0, Damaged),
        (&[("<a><b/>\0</a>", 1)], 0, Damaged),
        (&[("<a><![CDATA[]]><b/></a>", 1)], 2, Whole),
        (&[("<a><![CDATA[<&]]]]></a>", 1)], 1, Whole),
        (&[("<a><![CDATA[\u{1}]]></a>", 1)], 0, Damaged),
        (&[("<a><!-- - --><b/></a>", 1)], 2, Whole),
        (&[("<a><!-- -- --></a>", 1)], 0, Damaged),
        (&[("<!--><a/>", 1)], 0, Damaged),
        (&[("<!-- c --><a/>", 1)], 1, Whole),
        (&[("<a><?p?><b/></a>", 1)], 2, Whole),
        (&[("<a><?p i?></a>", 1)], 1, Whole),
        (&[("<a><?p\"i?></a>", 1)], 0, Damaged),
        (&[("<a><?xml i?></a>", 1)], 0, Damaged),
        (&[("<a><?XmL?></a>", 1)], 0, Damaged),
        (&[("<a><?xmls i?></a>", 1)], 1, Whole),
        (&[("<a><? p?></a>", 1)], 0, Damaged),
        (&[("<a><!b></a>        ", 1)], 0, Damaged),
        (&[("<![CDATA[x]]><a/>", 1)], 0, Damaged),
    ]);
}

#[test]
fn references_are_read_as_far_as_their_meaning_is_known() {
    are_read(&[
        (&[("<a>&amp;&lt;&gt;&quot;&apos;<b/></a>", 1)], 2, Whole),
        (&[("<a>&#65;&#x41;&#xaF;</a>", 1)], 1, Whole),
        (&[("<a>&#0;</a>", 1)], 0, Damaged),
        (&[("<a>&#x1F;</a>", 1)], 0, Damaged),
        (&[("<a>&#xD800;</a>", 1)], 0, Damaged),
        (&[("<a>&#x10FFFF;</a>", 1)], 1, Whole),
        (&[("<a>&#x110000;</a>", 1)], 0, Damaged),
        (&[("<a>&#99999999999;</a>", 1)], 0, Damaged),
        (&[("<a>&#4294967361;</a>", 1)], 0, Damaged),
        (&[("<a>&#x;</a>", 1)], 0, Damaged),
        (&[("<a>&#A;</a>", 1)], 0, Damaged),
        (&[("<a>&# 1;</a>", 1)], 0, Damaged),
        (&[("<a>&b;</a>", 1)], 0, Damaged),
        (&[("<a>&b</a>", 1)], 0, Damaged),
        (&[("<a>& b;</a>", 1)], 0, Damaged),
        (&[("<a>&;</a>", 1)], 0, Damaged),
        (&[("<a b=\"&amp;&#65;\"/>", 1)], 1, Whole),
        (&[("<a b=\"&c;\"/>", 1)], 0, Damaged),
        (&[("<a b=\"&#1;\"/>", 1)], 0, Damaged),
        (&[("<a>&#x000000000000000000041;</a>", 1)], 1, Whole),
        (&[("<a>&#x0000000000000000000A;</a>", 1)], 1, Whole),
        (
            &[("<a>&#x000000000000000000000000000000000000000041;</a>", 1)],
            1,
            Whole,
        ),
        (&[("<a>&#00000000000000000000000000065;</a>", 1)], 1, Whole),
    ]);
}

#[test]
fn entities_mean_what_the_document_type_says() {
    are_read(&[
        (
            &[("<!DOCTYPE a [<!ENTITY c \"x\">]><a>&c;<b/></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"<d/>\">]><a>&c;</a>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"<d>\">]><a>&c;</a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"</d>\">]><a>&c;</a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&c;\">]><a>&c;</a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"&d;\"><!ENTITY d \"&c;\">]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&d;\">]><a>&c;</a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"<d/>\">]><a b=\"&c;\"/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&#60;\">]><a b=\"&c;\"/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&#38;#60;\">]><a b=\"&c;\"/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"x\">]><a b=\"&c;\"/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"\">]><a b=\"&c;\">&c;</a>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c SYSTEM \"x\">]><a>&c;</a>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c SYSTEM \"x\">]><a b=\"&c;\"/>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x\" NDATA n>]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"<d>&e;</d>\"><!ENTITY e \"f\">]><a>&c;&c;</a>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"x\"><!ENTITY c \"<d>\">]><a>&c;</a>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"a]]>\">]><a>&c;</a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"<?p i?><!-- c --><![CDATA[&]]>&#65;\">]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"<?xml i?>\">]><a>&c;</a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&d\">]><a>&c;</a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"<d e='&g;'/>\"><!ENTITY g \"h\">]><a>&c;</a>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY amp \"x\">]><a>&amp;</a>", 1)],
            1,
            Whole,
        ),
        (&[("<!DOCTYPE a SYSTEM \"x\"><a>&c;</a>", 1)], 1, Whole),
        (
            &[("<!DOCTYPE a PUBLIC \"x\" \"y\"><a b=\"&c;\"/>", 1)],
            1,
            Whole,
        ),
        (
            &[(
                "<?xml version=\"1.0\" standalone=\"yes\"?><!DOCTYPE a SYSTEM \"x\"><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE a SYSTEM \"x\"><a>&c;</a>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"x\"><!ENTITY % q \"\">%q;]><a>&c;</a>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a SYSTEM \"x\" [<!ENTITY c \"&d;\">]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
    ]);
}

#[test]
fn entities_may_not_grow_without_end() {
    are_read(&[
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"&d;&d;&d;&d;&d;&d;&d;&d;\"><!ENTITY d \"&e;&e;&e;&e;&e;&e;&e;&e;\"><!ENTITY e \"&f;&f;&f;&f;&f;&f;&f;&f;\"><!ENTITY f \"x\">]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"&d;&d;&d;&d;&d;&d;&d;&d;\"><!ENTITY d \"&e;&e;&e;&e;&e;&e;&e;&e;\"><!ENTITY e \"x\">]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"&d;&d;&d;&d;&d;&d;&d;&d;\"><!ENTITY d \"&e;&e;&e;&e;&e;&e;&e;&e;\"><!ENTITY e \"&f;&f;&f;&f;&f;&f;&f;&f;\"><!ENTITY f \"x\">]><a b=\"&c;\"/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c \"&d;&d;&d;&d;&d;&d;&d;&d;\"><!ENTITY d \"&e;&e;&e;&e;&e;&e;&e;&e;\"><!ENTITY e \"x\">]><a b=\"&c;\"/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY c \"", 1),
                ("y", 300),
                ("\"><!ENTITY d \"", 1),
                ("&c;", 40),
                ("\">]><a b=\"&d;\"/>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY c \"", 1),
                ("y", 300),
                ("\"><!ENTITY d \"", 1),
                ("&c;", 8),
                ("\">]><a b=\"&d;\"/>", 1),
            ],
            1,
            Whole,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY % c \"", 1),
                ("y", 300),
                ("\"><!ENTITY % d \"<!ENTITY e '", 1),
                ("&#37;c;", 30),
                ("'>\">%d;]><a/>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY % c \"", 1),
                ("y", 300),
                ("\"><!ENTITY % d \"<!ENTITY e '", 1),
                ("&#37;c;", 6),
                ("'>\">%d;]><a/>", 1),
            ],
            0,
            Damaged,
        ),
    ]);
}

#[test]
fn elements_and_attributes_are_declared_as_the_format_allows() {
    are_read(&[
        (
            &[("<!DOCTYPE a [<!ELEMENT a ANY>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a EMPTY>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a(b)>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (b)>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (b,c)>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (b|c)*>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (b,c|d)>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ELEMENT a (b,(c|d)+,e?)>]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (b>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a ()>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a ((b)>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (#PCDATA)>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (#PCDATA)*>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (#PCDATA|b)*>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (#PCDATA|b)>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ELEMENT a (#PCDATA | b | c)*>]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a (#PCDATA,b)*>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a ( b ? )>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ELEMENT a ( b? , c* ) + >]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ELEMENT a ANYb>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ATTLIST a>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b CDATA #IMPLIED>]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b ID #REQUIRED c IDREFS \"d\" >]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b ENTITY #IMPLIED c ENTITIES #IMPLIED d NMTOKEN #IMPLIED e NMTOKENS #IMPLIED f IDREF #IMPLIED>]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b CDATA #FIXED \"c\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b CDATA #FIXED\"c\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b CDATA \"c\"d CDATA \"e\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ATTLIST a b CDATA>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ATTLIST a b (c)\"d\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b (c|1) \"d\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b (c,d) \"d\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ATTLIST a b () \"d\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b NOTATION (c|d) \"c\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b NOTATION(c) \"c\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b NOTATION (1) \"c\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b OTHER \"c\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b CDATA \"<\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b CDATA \"&c;\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ATTLIST a b CDATA #DEFAULT>]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
    ]);
}

#[test]
fn notations_and_entities_are_declared_as_the_format_allows() {
    are_read(&[
        (
            &[(
                "<!DOCTYPE a [<!NOTATION n SYSTEM \"x\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!NOTATION n PUBLIC \"x\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!NOTATION n PUBLIC \"x\" \"y\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!NOTATION n PUBLIC \"x\"  >]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!NOTATION n PUBLIC \"x\"y>]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!NOTATION n \"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!NOTATION n>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!NOTATION SYSTEM \"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!NOTATIONn SYSTEM \"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c SYSTEM \"x\">]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c SYSTEM\"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c SYSTEM x>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c PUBLIC \"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c PUBLIC \"x\" \"y\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c PUBLIC \"{\" \"y\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c PUBLIC \"x\"\"y\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c x>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c\"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY \"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x\" NDATA n>]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x\"NDATA n>]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x\" NDATAn>]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x\" y>]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % c SYSTEM \"x\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % c SYSTEM \"x\" NDATA n>]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY %c \"x\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"%d;\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"5%\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&d;\">]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&d\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"& d\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"&#x1;\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"x\"]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c \"\u{1}\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c '\"'>]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (&[("<!DOCTYPE a [<!-- c -->]><a><b>t</b></a>", 1)], 2, Whole),
        (
            &[("<!DOCTYPE a [<!-- ]> -->]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!-- \" -->]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!-- ' ]> -->]><a><b>t</b></a>", 1)],
            2,
            Whole,
        ),
        (&[("<!DOCTYPE a [<?p i?>]><a><b>t</b></a>", 1)], 2, Whole),
        (&[("<!DOCTYPE a [<?p ]>?>]><a><b>t</b></a>", 1)], 2, Whole),
        (&[("<!DOCTYPE a [<?p \"?>]><a><b>t</b></a>", 1)], 0, Damaged),
        (
            &[("<!DOCTYPE a [<?xml i?>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (&[("<!DOCTYPE a [<!OTHER>]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [x]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [&c;]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [<]><a><b>t</b></a>", 1)], 0, Damaged),
        (
            &[("<!DOCTYPE a [<![INCLUDE[ ]]>]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (&[("<!DOCTYPE a [ \n\t]><a><b>t</b></a>", 1)], 2, Whole),
        (&[("<!DOCTYPE a []]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a []]]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [%c;]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [% c;]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [%c]><a><b>t</b></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [%;]><a><b>t</b></a>", 1)], 0, Damaged),
    ]);
}

#[test]
fn an_entity_elsewhere_may_not_name_a_part_of_it() {
    are_read(&[
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x#y\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY c SYSTEM \"#\">]><a><b>t</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x?y#z\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"//a/b#c\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"//a@b:8/c?d#e\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"//a:b/#c\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"//[a]:8/#c\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"//[a/#c\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"c://a/b;c=d#e\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"c:d#e\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"1:d#e\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \" x#y\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x y#z\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"%41#z\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"%4#z\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"//a:99999999999/#c\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x#y#z\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x#[/?]\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"/x:y#z\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"^#z\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x!$&()*+,;=~#z\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"a/b:c#d\">]><a><b>t</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"//a^/#c\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY c SYSTEM \"x#^\">]><a><b>t</b></a>",
                1,
            )],
            2,
            Whole,
        ),
    ]);
}

#[test]
fn parameters_stand_for_their_text_among_the_declarations() {
    are_read(&[
        (&[("<!DOCTYPE a [<!ENTITY % p \"\">%p;]><a/>", 1)], 1, Whole),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \" \">%p;%p;]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"<!ELEMENT b ANY>\">%p;]><a/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"<!ELEMENT b ANY>\">%p;%p;]><a/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"<!ELEMENT b ANY>\">%p; %p;]><a/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"<!ELEMENT b\">%p; ANY>]><a/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"x\">%p;]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"ANY\"><!ELEMENT b %p;>]><a/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"ANY\"><!ENTITY % q \"<!ELEMENT b &#37;p;>\">%q;]><a/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"(b\"><!ENTITY % q \"<!ELEMENT b &#37;p;)>\">%q;]><a/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"(b)\"><!ENTITY % q \"<!ELEMENT b &#37;p;>\">%q;]><a/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"b|c\"><!ENTITY % q \"<!ELEMENT b (#PCDATA|&#37;p;)*>\">%q;]><a/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"%q;\">]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"&#37;p;\">%p;]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p SYSTEM \"x\">%p;]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p SYSTEM \"x\">%p;<!ENTITY c \"%p;\">]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"x\"><!ENTITY % q \"<!ENTITY c '&#37;p;'>\">%q;]><a>&c;</a>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p SYSTEM \"x\"><!ENTITY % q \"<!ENTITY c '&#37;p;'>\">%q;]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"\">%p;%q;]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"<!--\">%p; -->]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"<?t u?>\">%p;]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"100&#37; \">%p;]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"<!ATTLIST a b CDATA 'c'>\">%p;]><a/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"<!ENTITY c SYSTEM 'x' NDATA n>\">%p;]><a>&c;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY % p \"<!NOTATION n PUBLIC 'x'>\">%p;]><a/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!ENTITY % p \"&c;\">%p;]><a/>", 1)],
            0,
            Damaged,
        ),
    ]);
}

#[test]
fn a_document_type_is_named_once_before_the_root() {
    are_read(&[
        (&[("<!DOCTYPE a><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a SYSTEM \"x\"><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a PUBLIC \"x\" \"y\"><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a PUBLIC \"x\"><a/>", 1)], 0, Damaged),
        (
            &[("<!DOCTYPE a PUBLIC \"x\"  \"y\" [ ] ><a/>", 1)],
            1,
            Whole,
        ),
        (&[("<!DOCTYPE><a/>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a b><a/>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a><!DOCTYPE a><a/>", 1)], 0, Damaged),
        (&[("<!-- c --><!DOCTYPE a><!-- c --><a/>", 1)], 1, Whole),
        (&[("<a><!DOCTYPE a></a>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [<!-- ]> --> ]><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a [ ]", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [ ]b><a/>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a []><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a [<!ELEMENT a ANY>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [ ]>", 1)], 0, Damaged),
        (&[("<!doctype a><a/>", 1)], 0, Damaged),
        (&[("<!DOCTYPEa><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a [<?p \"?><!-- \" -->]><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a [<?p \"?>]><a/>", 1)], 0, Damaged),
        (&[("<!DOCTYPE a [<!--- -->]><a/>", 1)], 1, Whole),
        (&[("<!DOCTYPE a [<!-->-->]><a/>", 1)], 1, Whole),
    ]);
}

#[test]
fn a_list_says_how_it_is_written() {
    are_read(&[
        (
            &[("<?xml version=\"1.0\"?><a><b>\u{e9}</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<?xml version=\"1.0\" ?><a><b>\u{e9}</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"utf8\" standalone=\"yes\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"standalone=\"yes\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"standalone=\"yes\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\"encoding=\"UTF-8\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"none\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"1\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<?xml version=\"1.0\" standalone='no'?><a><b>\u{e9}</b></a>",
                1,
            )],
            2,
            Whole,
        ),
        (
            &[(
                "<?xml version=\"1.0\" standalone=\"other\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<?xml version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"?><a><b>\u{e9}</b></a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[("<?xml version=\"1.0\"><a><b>\u{e9}</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<?xml version = \"1.0\" ?><a><b>\u{e9}</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<?xml version=\"1.12\"?><a><b>\u{e9}</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<?xml version=\"1.\"?><a><b>\u{e9}</b></a>", 1)],
            2,
            Whole,
        ),
        (
            &[("<?xml version=\"2.0\"?><a><b>\u{e9}</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<?xml version=\"1.a\"?><a><b>\u{e9}</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<?xml version=\"1.0'?><a><b>\u{e9}</b></a>", 1)],
            0,
            Damaged,
        ),
        (&[("<?xml?><a><b>\u{e9}</b></a>", 1)], 0, Damaged),
        (
            &[("<?xml encoding=\"UTF-8\"?><a><b>\u{e9}</b></a>", 1)],
            0,
            Damaged,
        ),
        (&[("<?xm i?><a><b>\u{e9}</b></a>", 1)], 2, Whole),
        (
            &[("\n<?xml version=\"1.0\"?><a><b>\u{e9}</b></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<?XML version=\"1.0\"?><a><b>\u{e9}</b></a>", 1)],
            0,
            Damaged,
        ),
        (&[("\u{feff}<a><b>\u{e9}</b></a>", 1)], 2, Whole),
        (
            &[("\u{feff}<?xml version=\"1.0\"?><a><b>\u{e9}</b></a>", 1)],
            2,
            Whole,
        ),
    ]);
}

#[test]
fn a_list_is_read_in_pieces() {
    are_read(&[
        (
            &[("<a>", 1), (" ", 490), ("<b>t</b><c></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 500), ("<b>t</b><c></a>", 1)],
            2,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 505), ("<b>t</b><c></a>", 1)],
            1,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 508), ("<b>t</b><c></a>", 1)],
            1,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 509), ("<b>t</b><c></a>", 1)],
            1,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 510), ("<b>t</b><c></a>", 1)],
            1,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 512), ("<b>t</b><c></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 513), ("<b>t</b><c></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 514), ("<b>t</b><c></a>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a>", 1), (" ", 520), ("<b>t</b><c></a>", 1)],
            0,
            Damaged,
        ),
        (&[("<a><b>", 1), ("x", 200), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 208), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 209), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 210), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 215), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 300), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 498), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 502), ("</b></c>", 1)], 0, Damaged),
        (&[("<a><b>", 1), ("x", 505), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 506), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 507), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 508), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 509), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 510), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 511), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 512), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 800), ("</b></c>", 1)], 1, Damaged),
        (&[("<a><b>", 1), ("x", 1020), ("</b></c>", 1)], 1, Damaged),
        (
            &[
                ("<a><b>", 1),
                ("x", 100),
                ("</b><!-- -- -->", 1),
                (" ", 0),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 100),
                ("</b><!-- -- -->", 1),
                (" ", 400),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 100),
                ("</b><!-- -- -->", 1),
                (" ", 600),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 490),
                ("</b><!-- -- -->", 1),
                (" ", 0),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 490),
                ("</b><!-- -- -->", 1),
                (" ", 400),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 490),
                ("</b><!-- -- -->", 1),
                (" ", 600),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 495),
                ("</b><!-- -- -->", 1),
                (" ", 0),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 495),
                ("</b><!-- -- -->", 1),
                (" ", 400),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b>", 1),
                ("x", 495),
                ("</b><!-- -- -->", 1),
                (" ", 600),
                ("</a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 100), ("]]></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 485), ("]]></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 487), ("]]></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 488), ("]]></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 489), ("]]></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 490), ("]]></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 800), ("]]></c>", 1)],
            1,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 1000), ("]]></c>", 1)],
            1,
            Damaged,
        ),
        (
            &[("<a><b/><![CDATA[", 1), ("x", 1500), ("]]></c>", 1)],
            1,
            Damaged,
        ),
        (
            &[
                ("<a><b/><![CDATA[", 1),
                ("x", 100),
                ("\u{1}", 1),
                ("x", 700),
                ("]]></a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b/><![CDATA[", 1),
                ("x", 299),
                ("\u{1}", 1),
                ("x", 700),
                ("]]></a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b/><![CDATA[", 1),
                ("x", 300),
                ("\u{1}", 1),
                ("x", 700),
                ("]]></a>", 1),
            ],
            1,
            Damaged,
        ),
        (
            &[
                ("<a><b/><![CDATA[", 1),
                ("x", 700),
                ("\u{1}", 1),
                ("x", 700),
                ("]]></a>", 1),
            ],
            1,
            Damaged,
        ),
        (
            &[
                ("<a><b/><![CDATA[", 1),
                ("\u{e9}", 149),
                ("\u{1}", 1),
                ("x", 700),
                ("]]></a>", 1),
            ],
            0,
            Damaged,
        ),
        (
            &[
                ("<a><b/><![CDATA[", 1),
                ("\u{e9}", 150),
                ("\u{1}", 1),
                ("x", 700),
                ("]]></a>", 1),
            ],
            1,
            Damaged,
        ),
        (
            &[
                ("<a><b/><![CDATA[", 1),
                ("\u{e9}", 151),
                ("\u{1}", 1),
                ("x", 700),
                ("]]></a>", 1),
            ],
            1,
            Damaged,
        ),
        (&[("<a><b c=\"", 1), (">", 10), ("\"/></c>", 1)], 0, Damaged),
        (
            &[("<a><b c=\"", 1), (">", 495), ("\"/></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b c=\"", 1), (">", 510), ("\"/></c>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<a><b c=\"", 1), (">", 1100), ("\"/></c>", 1)],
            0,
            Damaged,
        ),
        (&[("<a>&", 1), ("n", 10), (";</a>", 1)], 0, Damaged),
        (&[("<a>&", 1), ("n", 510), (";</a>", 1)], 0, Damaged),
        (&[("<a>&", 1), ("n", 1100), (";</a>", 1)], 0, Damaged),
        (&[("<a><b/>x", 1), ("y", 10), ("&c;</a>", 1)], 0, Damaged),
        (&[("<a><b/>x", 1), ("y", 290), ("&c;</a>", 1)], 0, Damaged),
        (&[("<a><b/>x", 1), ("y", 295), ("&c;</a>", 1)], 0, Damaged),
        (&[("<a><b/>x", 1), ("y", 300), ("&c;</a>", 1)], 0, Damaged),
        (&[("<a><b/>x", 1), ("y", 500), ("&c;</a>", 1)], 0, Damaged),
        (&[("<a><b/>x", 1), ("y", 505), ("&c;</a>", 1)], 0, Damaged),
        (&[("<a><b/>x", 1), ("y", 510), ("&c;</a>", 1)], 1, Damaged),
        (&[("<!-->", 1), (" ", 10), ("--><a/>", 1)], 1, Whole),
        (&[("<!-->", 1), (" ", 510), ("--><a/>", 1)], 0, Damaged),
        (&[("<a><b/><!-->", 1), (" ", 10), ("--></a>", 1)], 2, Whole),
        (&[("<a><b/><!-->", 1), (" ", 510), ("--></a>", 1)], 2, Whole),
        (&[("<a><?p ", 1), ("i", 10), ("?></b>", 1)], 0, Damaged),
        (&[("<a><?p ", 1), ("i", 510), ("?></b>", 1)], 0, Damaged),
        (&[("<a><?p ", 1), ("i", 600), ("?></b>", 1)], 0, Damaged),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 10), (" --><a/>]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 10), (" -->]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 10), (" ]> --> ]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 505), (" --><a/>]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 505), (" -->]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 505), (" ]> --> ]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 600), (" --><a/>]><a/>", 1)],
            0,
            Damaged,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 600), (" -->]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[("<!DOCTYPE a [<!-- ", 1), ("c", 600), (" ]> --> ]><a/>", 1)],
            1,
            Whole,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY c \"", 1),
                ("c", 10),
                ("\">]><a/>", 1),
            ],
            1,
            Whole,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY c \"", 1),
                ("c", 505),
                ("\">]><a/>", 1),
            ],
            1,
            Whole,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY c \"", 1),
                ("c", 600),
                ("\">]><a/>", 1),
            ],
            1,
            Whole,
        ),
        (&[("<a>", 1), ("\r\n", 700), ("</a>", 1)], 1, Whole),
        (&[("<a>", 1), ("x", 512), ("\r", 1), ("</a>", 1)], 1, Whole),
        (
            &[("<a>", 1), ("x", 511), ("\r", 1), ("\n</a>", 1)],
            1,
            Whole,
        ),
        (&[("<a>", 1), ("\u{20ac}", 300), ("</a>", 1)], 1, Whole),
        (&[("<a>", 1), ("\u{20ac}", 300), ("</b>", 1)], 0, Damaged),
        (&[("<a>", 1), (" ", 1011), ("</a>", 1), (" ", 5)], 1, Whole),
        (&[("<a>", 1), (" ", 1017), ("</a>", 1)], 1, Whole),
        (&[("<a><b>", 1), (" ", 1010), ("</b></a>", 1)], 2, Whole),
        (&[("<a>", 256), ("t", 1), ("</a>", 256)], 256, Whole),
        (&[("<a>", 257), ("t", 1), ("</a>", 257)], 257, Whole),
        (&[("<a>", 258), ("t", 1), ("</a>", 258)], 171, Damaged),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY c \"", 1),
                ("<d>", 256),
                ("</d>", 256),
                ("\">]><a>&c;</a>", 1),
            ],
            1,
            Whole,
        ),
        (
            &[
                ("<!DOCTYPE a [<!ENTITY c \"", 1),
                ("<d>", 257),
                ("</d>", 257),
                ("\">]><a>&c;</a>", 1),
            ],
            0,
            Damaged,
        ),
        (&[("<", 1), ("n", 50000), ("/>", 1)], 1, Whole),
        (&[("<", 1), ("n", 50001), ("/>", 1)], 0, Damaged),
        (
            &[
                ("<!-- ", 1),
                ("c", 5000),
                (" --><a>", 1),
                ("t", 300),
                ("<b/></c>", 1),
            ],
            0,
            Damaged,
        ),
    ]);
}

#[test]
fn chains_of_entities_end() {
    are_read(&[
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"x\">]><a>&e0;</a>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"&e10;\"><!ENTITY e10 \"&e11;\"><!ENTITY e11 \"&e12;\"><!ENTITY e12 \"&e13;\"><!ENTITY e13 \"&e14;\"><!ENTITY e14 \"&e15;\"><!ENTITY e15 \"&e16;\"><!ENTITY e16 \"&e17;\"><!ENTITY e17 \"&e18;\"><!ENTITY e18 \"&e19;\"><!ENTITY e19 \"&e20;\"><!ENTITY e20 \"&e21;\"><!ENTITY e21 \"&e22;\"><!ENTITY e22 \"&e23;\"><!ENTITY e23 \"&e24;\"><!ENTITY e24 \"&e25;\"><!ENTITY e25 \"&e26;\"><!ENTITY e26 \"&e27;\"><!ENTITY e27 \"&e28;\"><!ENTITY e28 \"&e29;\"><!ENTITY e29 \"&e30;\"><!ENTITY e30 \"&e31;\"><!ENTITY e31 \"&e32;\"><!ENTITY e32 \"&e33;\"><!ENTITY e33 \"&e34;\"><!ENTITY e34 \"&e35;\"><!ENTITY e35 \"&e36;\"><!ENTITY e36 \"&e37;\"><!ENTITY e37 \"&e38;\"><!ENTITY e38 \"x\">]><a>&e0;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"&e10;\"><!ENTITY e10 \"&e11;\"><!ENTITY e11 \"&e12;\"><!ENTITY e12 \"&e13;\"><!ENTITY e13 \"&e14;\"><!ENTITY e14 \"&e15;\"><!ENTITY e15 \"&e16;\"><!ENTITY e16 \"&e17;\"><!ENTITY e17 \"&e18;\"><!ENTITY e18 \"&e19;\"><!ENTITY e19 \"&e20;\"><!ENTITY e20 \"&e21;\"><!ENTITY e21 \"&e22;\"><!ENTITY e22 \"&e23;\"><!ENTITY e23 \"&e24;\"><!ENTITY e24 \"&e25;\"><!ENTITY e25 \"&e26;\"><!ENTITY e26 \"&e27;\"><!ENTITY e27 \"&e28;\"><!ENTITY e28 \"&e29;\"><!ENTITY e29 \"&e30;\"><!ENTITY e30 \"&e31;\"><!ENTITY e31 \"&e32;\"><!ENTITY e32 \"&e33;\"><!ENTITY e33 \"&e34;\"><!ENTITY e34 \"&e35;\"><!ENTITY e35 \"&e36;\"><!ENTITY e36 \"&e37;\"><!ENTITY e37 \"&e38;\"><!ENTITY e38 \"&e39;\"><!ENTITY e39 \"x\">]><a>&e0;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"&e10;\"><!ENTITY e10 \"&e11;\"><!ENTITY e11 \"&e12;\"><!ENTITY e12 \"&e13;\"><!ENTITY e13 \"&e14;\"><!ENTITY e14 \"&e15;\"><!ENTITY e15 \"&e16;\"><!ENTITY e16 \"&e17;\"><!ENTITY e17 \"&e18;\"><!ENTITY e18 \"&e19;\"><!ENTITY e19 \"&e20;\"><!ENTITY e20 \"&e21;\"><!ENTITY e21 \"&e22;\"><!ENTITY e22 \"&e23;\"><!ENTITY e23 \"&e24;\"><!ENTITY e24 \"&e25;\"><!ENTITY e25 \"&e26;\"><!ENTITY e26 \"&e27;\"><!ENTITY e27 \"&e28;\"><!ENTITY e28 \"&e29;\"><!ENTITY e29 \"&e30;\"><!ENTITY e30 \"&e31;\"><!ENTITY e31 \"&e32;\"><!ENTITY e32 \"&e33;\"><!ENTITY e33 \"&e34;\"><!ENTITY e34 \"&e35;\"><!ENTITY e35 \"&e36;\"><!ENTITY e36 \"&e37;\"><!ENTITY e37 \"&e38;\"><!ENTITY e38 \"&e39;\"><!ENTITY e39 \"&e40;\"><!ENTITY e40 \"x\">]><a>&e0;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"&e10;\"><!ENTITY e10 \"&e11;\"><!ENTITY e11 \"&e12;\"><!ENTITY e12 \"&e13;\"><!ENTITY e13 \"&e14;\"><!ENTITY e14 \"&e15;\"><!ENTITY e15 \"&e16;\"><!ENTITY e16 \"&e17;\"><!ENTITY e17 \"&e18;\"><!ENTITY e18 \"&e19;\"><!ENTITY e19 \"&e20;\"><!ENTITY e20 \"&e21;\"><!ENTITY e21 \"&e22;\"><!ENTITY e22 \"&e23;\"><!ENTITY e23 \"&e24;\"><!ENTITY e24 \"&e25;\"><!ENTITY e25 \"&e26;\"><!ENTITY e26 \"&e27;\"><!ENTITY e27 \"&e28;\"><!ENTITY e28 \"&e29;\"><!ENTITY e29 \"&e30;\"><!ENTITY e30 \"&e31;\"><!ENTITY e31 \"&e32;\"><!ENTITY e32 \"&e33;\"><!ENTITY e33 \"&e34;\"><!ENTITY e34 \"&e35;\"><!ENTITY e35 \"&e36;\"><!ENTITY e36 \"&e37;\"><!ENTITY e37 \"&e38;\"><!ENTITY e38 \"&e39;\"><!ENTITY e39 \"&e40;\"><!ENTITY e40 \"&e41;\"><!ENTITY e41 \"x\">]><a>&e0;</a>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"x\">]><a b=\"&e0;\"/>",
                1,
            )],
            1,
            Whole,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"x\">]><a b=\"&e0;\"/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"&e10;\"><!ENTITY e10 \"x\">]><a b=\"&e0;\"/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"&e10;\"><!ENTITY e10 \"&e11;\"><!ENTITY e11 \"x\">]><a b=\"&e0;\"/>",
                1,
            )],
            0,
            Damaged,
        ),
        (
            &[(
                "<!DOCTYPE a [<!ENTITY e0 \"&e1;\"><!ENTITY e1 \"&e2;\"><!ENTITY e2 \"&e3;\"><!ENTITY e3 \"&e4;\"><!ENTITY e4 \"&e5;\"><!ENTITY e5 \"&e6;\"><!ENTITY e6 \"&e7;\"><!ENTITY e7 \"&e8;\"><!ENTITY e8 \"&e9;\"><!ENTITY e9 \"&e10;\"><!ENTITY e10 \"&e11;\"><!ENTITY e11 \"&e12;\"><!ENTITY e12 \"x\">]><a b=\"&e0;\"/>",
                1,
            )],
            0,
            Damaged,
        ),
    ]);
}

#[test]
fn every_encoding_is_read_as_the_list_says_it_is_written() {
    are_read_in(&[
        (b"<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\x22\x001\x00.\x000\x00\x22\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\x22\x00U\x00T\x00F\x00-\x001\x006\x00\x22\x00?\x00>\x00<\x00a\x00>\x00<\x00b\x00>\x00t\x00\xe9\x00<\x00/\x00b\x00>\x00<\x00/\x00a\x00>\x00", 2, Whole),
        (b"\x00<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\x22\x001\x00.\x000\x00\x22\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\x22\x00U\x00T\x00F\x00-\x001\x006\x00\x22\x00?\x00>\x00<\x00a\x00>\x00<\x00b\x00>\x00t\x00\xe9\x00<\x00/\x00b\x00>\x00<\x00/\x00a\x00>", 2, Whole),
        (b"<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\x22\x001\x00.\x000\x00\x22\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\x22\x00U\x00T\x00F\x00-\x008\x00\x22\x00?\x00>\x00<\x00a\x00>\x00<\x00b\x00>\x00t\x00\xe9\x00<\x00/\x00b\x00>\x00<\x00/\x00a\x00>\x00", 2, Whole),
        (b"<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\x22\x001\x00.\x000\x00\x22\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\x22\x00U\x00T\x00F\x00-\x001\x006\x00L\x00E\x00\x22\x00?\x00>\x00<\x00a\x00>\x00<\x00b\x00>\x00t\x00\xe9\x00<\x00/\x00b\x00>\x00<\x00/\x00a\x00>\x00", 2, Whole),
        (b"<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\x22\x001\x00.\x000\x00\x22\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\x22\x00U\x00T\x00F\x00-\x001\x006\x00B\x00E\x00\x22\x00?\x00>\x00<\x00a\x00>\x00<\x00b\x00>\x00t\x00\xe9\x00<\x00/\x00b\x00>\x00<\x00/\x00a\x00>\x00", 0, Damaged),
        (b"<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\x22\x001\x00.\x000\x00\x22\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\x22\x00I\x00S\x00O\x00-\x008\x008\x005\x009\x00-\x001\x00\x22\x00?\x00>\x00<\x00a\x00>\x00<\x00b\x00>\x00t\x00\xe9\x00<\x00/\x00b\x00>\x00<\x00/\x00a\x00>\x00", 0, Damaged),
        (b"\x00\x00\x00<\x00\x00\x00?\x00\x00\x00x\x00\x00\x00m\x00\x00\x00l\x00\x00\x00 \x00\x00\x00v\x00\x00\x00e\x00\x00\x00r\x00\x00\x00s\x00\x00\x00i\x00\x00\x00o\x00\x00\x00n\x00\x00\x00=\x00\x00\x00\x22\x00\x00\x001\x00\x00\x00.\x00\x00\x000\x00\x00\x00\x22\x00\x00\x00 \x00\x00\x00e\x00\x00\x00n\x00\x00\x00c\x00\x00\x00o\x00\x00\x00d\x00\x00\x00i\x00\x00\x00n\x00\x00\x00g\x00\x00\x00=\x00\x00\x00\x22\x00\x00\x00U\x00\x00\x00C\x00\x00\x00S\x00\x00\x00-\x00\x00\x004\x00\x00\x00\x22\x00\x00\x00?\x00\x00\x00>\x00\x00\x00<\x00\x00\x00a\x00\x00\x00>\x00\x00\x00<\x00\x00\x00b\x00\x00\x00>\x00\x00\x00t\x00\x00\x00\xe9\x00\x00\x00<\x00\x00\x00/\x00\x00\x00b\x00\x00\x00>\x00\x00\x00<\x00\x00\x00/\x00\x00\x00a\x00\x00\x00>", 2, Whole),
        (b"\x00\x00\x00<\x00\x00\x00?\x00\x00\x00x\x00\x00\x00m\x00\x00\x00l\x00\x00\x00 \x00\x00\x00v\x00\x00\x00e\x00\x00\x00r\x00\x00\x00s\x00\x00\x00i\x00\x00\x00o\x00\x00\x00n\x00\x00\x00=\x00\x00\x00\x22\x00\x00\x001\x00\x00\x00.\x00\x00\x000\x00\x00\x00\x22\x00\x00\x00 \x00\x00\x00e\x00\x00\x00n\x00\x00\x00c\x00\x00\x00o\x00\x00\x00d\x00\x00\x00i\x00\x00\x00n\x00\x00\x00g\x00\x00\x00=\x00\x00\x00\x22\x00\x00\x00U\x00\x00\x00T\x00\x00\x00F\x00\x00\x00-\x00\x00\x001\x00\x00\x006\x00\x00\x00\x22\x00\x00\x00?\x00\x00\x00>\x00\x00\x00<\x00\x00\x00a\x00\x00\x00>\x00\x00\x00<\x00\x00\x00b\x00\x00\x00>\x00\x00\x00t\x00\x00\x00\xe9\x00\x00\x00<\x00\x00\x00/\x00\x00\x00b\x00\x00\x00>\x00\x00\x00<\x00\x00\x00/\x00\x00\x00a\x00\x00\x00>", 2, Whole),
        (b"<\x00\x00\x00?\x00\x00\x00x\x00\x00\x00m\x00\x00\x00l\x00\x00\x00 \x00\x00\x00v\x00\x00\x00e\x00\x00\x00r\x00\x00\x00s\x00\x00\x00i\x00\x00\x00o\x00\x00\x00n\x00\x00\x00=\x00\x00\x00\x22\x00\x00\x001\x00\x00\x00.\x00\x00\x000\x00\x00\x00\x22\x00\x00\x00 \x00\x00\x00e\x00\x00\x00n\x00\x00\x00c\x00\x00\x00o\x00\x00\x00d\x00\x00\x00i\x00\x00\x00n\x00\x00\x00g\x00\x00\x00=\x00\x00\x00\x22\x00\x00\x00U\x00\x00\x00C\x00\x00\x00S\x00\x00\x00-\x00\x00\x004\x00\x00\x00\x22\x00\x00\x00?\x00\x00\x00>\x00\x00\x00<\x00\x00\x00a\x00\x00\x00>\x00\x00\x00<\x00\x00\x00b\x00\x00\x00>\x00\x00\x00t\x00\x00\x00\xe9\x00\x00\x00<\x00\x00\x00/\x00\x00\x00b\x00\x00\x00>\x00\x00\x00<\x00\x00\x00/\x00\x00\x00a\x00\x00\x00>\x00\x00\x00", 0, Damaged),
        (b"Lo\xa7\x94\x93@\xa5\x85\x99\xa2\x89\x96\x95~\x7f\xf1K\xf0\x7f@\x85\x95\x83\x96\x84\x89\x95\x87~\x7f\xc9\xc2\xd4\xf0\xf3\xf7\x7fonL\x81nL\x82n\xa3QLa\x82nLa\x81n", 2, Whole),
        (b"Lo\xa7\x94\x93@\xa5\x85\x99\xa2\x89\x96\x95~\x7f\xf1K\xf0\x7f@\x85\x95\x83\x96\x84\x89\x95\x87~\x7f\xe4\xe3\xc6`\xf8\x7fonL\x81nL\x82n\xa3QLa\x82nLa\x81n", 0, Damaged),
        (b"Lo\xa7\x94\x93@\xa5\x85\x99\xa2\x89\x96\x95~\x7f\xf1K\xf0\x7f@\x85\x95\x83\x96\x84\x89\x95\x87~\x7f\xc9\xc2\xd4\xf5\xf0\xf0\x7fonL\x81nL\x82n\xa3QLa\x82nLa\x81n", 2, Whole),
        (b"Lo\xa7\x94\x93@\xa5\x85\x99\xa2\x89\x96\x95~\x7f\xf1K\xf0\x7f@\x85\x95\x83\x96\x84\x89\x95\x87~\x7f\xc3\xd7\xf2\xf7\xf3\x7fonL\x81nL\x82n\xa3QLa\x82nLa\x81n", 2, Whole),
        (b"<?xml version=\x221.0\x22 encoding=\x22ISO-8859-1\x22?><a><b>t\xe9</b></a>", 2, Whole),
        (b"<?xml version=\x221.0\x22 encoding=\x22UTF-8\x22?><a><b>t\xe9</b></a>", 0, Damaged),
        (b"<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\x22\x001\x00.\x000\x00\x22\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\x22\x00o\x00t\x00h\x00e\x00r\x00\x22\x00?\x00>\x00<\x00a\x00>\x00<\x00b\x00>\x00t\x00\xe9\x00<\x00/\x00b\x00>\x00<\x00/\x00a\x00>\x00", 0, Damaged),
    ]);
}
