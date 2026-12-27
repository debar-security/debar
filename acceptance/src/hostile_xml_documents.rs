use std::fmt::Write as _;

use crate::xml_document::{Language, base64, base64_lines, stored_deflate};

const NUMBERS: [&str; 10] = ["b", "c", "d", "e", "f", "g", "h", "i", "j", "k"];

fn repeated(piece: &str, bytes: usize) -> String {
    piece.repeat(bytes.div_ceil(piece.len().max(1)))
}

fn numbered(bytes: usize, mut each: impl FnMut(&mut String, usize)) -> String {
    let mut text = String::new();
    for number in 0.. {
        if text.len() >= bytes {
            break;
        }
        each(&mut text, number);
    }
    text
}

fn name(number: usize) -> String {
    number
        .to_string()
        .bytes()
        .filter_map(|digit| NUMBERS.get(usize::from(digit.wrapping_sub(b'0'))).copied())
        .collect()
}

fn noise(bytes: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state.to_le_bytes()[1]
    })
    .take(bytes)
    .collect()
}

fn markup(bytes: usize) -> Vec<(&'static str, String)> {
    vec![
        (
            "plain text",
            format!("<t>{}</t>", repeated("words and words, ", bytes)),
        ),
        (
            "text of wide characters",
            format!("<t>{}</t>", repeated("\u{ac00}\u{e9}", bytes)),
        ),
        ("references", format!("<t>{}</t>", repeated("&amp;", bytes))),
        (
            "numeric references",
            format!("<t>{}</t>", repeated("&#x41;", bytes)),
        ),
        ("line ends", format!("<t>{}</t>", repeated("\r\n", bytes))),
        (
            "closing brackets",
            format!("<t>{}</t>", repeated("]] ", bytes)),
        ),
        ("comments", repeated("<!---->", bytes)),
        (
            "a long comment",
            format!("<!--{}-->", repeated("- ", bytes)),
        ),
        ("instructions", repeated("<?a?>", bytes)),
        (
            "a long instruction",
            format!("<?a {}?>", repeated("? ", bytes)),
        ),
        (
            "character data",
            format!("<t>{}</t>", repeated("<![CDATA[]]>", bytes)),
        ),
        (
            "a long character data section",
            format!("<t><![CDATA[{}]]></t>", repeated("] ", bytes)),
        ),
        (
            "references with many zeros",
            format!(
                "<t>{}</t>",
                repeated(&format!("&#{}65;", "0".repeat(50)), bytes)
            ),
        ),
        (
            "character data of brackets",
            format!("<t><![CDATA[{}</t>", repeated("]]", bytes)),
        ),
        (
            "an instruction of question marks",
            format!("<?a {}?>", repeated("?", bytes)),
        ),
        (
            "a text of single wide characters",
            format!("<t>{}</t>", repeated("\u{e9}a", bytes)),
        ),
    ]
}

fn tags(bytes: usize) -> Vec<(&'static str, String)> {
    let deep = 200;
    let nested = format!("{}{}", "<a>".repeat(deep), "</a>".repeat(deep));
    vec![
        ("empty elements", repeated("<a/>", bytes)),
        ("elements", repeated("<a></a>", bytes)),
        ("nested elements", repeated(&nested, bytes)),
        ("attributes", repeated("<a b='' c='' d=''/>", bytes)),
        (
            "many attributes in a tag",
            repeated(
                &format!(
                    "<a{}/>",
                    (0..4_000).fold(String::new(), |mut all, number| {
                        let _ = write!(all, " {}=''", name(number));
                        all
                    })
                ),
                bytes,
            ),
        ),
        (
            "a long attribute",
            format!("<a b='{}'/>", repeated("value ", bytes)),
        ),
        (
            "attributes of 510 ampersands",
            repeated(&format!("<a b='{}'/>", "&amp;".repeat(102)), bytes),
        ),
        ("spaces in a tag", format!("<a{}/>", repeated(" ", bytes))),
        (
            "long names",
            repeated(&format!("<{}/>", "n".repeat(5_000)), bytes),
        ),
        (
            "many prefixes in scope",
            format!(
                "<a{}>{}</a>",
                (0..1_000).fold(String::new(), |mut all, number| {
                    let _ = write!(all, " xmlns:{}='u'", name(number));
                    all
                }),
                repeated("<z:binData/>", bytes)
            ),
        ),
        (
            "prefixes declared again and again",
            repeated("<a xmlns:b='u' xmlns:c='u'/>", bytes),
        ),
        (
            "wide names",
            repeated(&format!("<{}/>", "\u{ac00}".repeat(5_000)), bytes),
        ),
        (
            "references inside an attribute",
            format!("<a b='{}'/>", repeated("&#65;", bytes)),
        ),
        ("tags nothing closes", repeated("<a>", bytes)),
        (
            "attributes of one letter",
            repeated("<a a='' b='' c='' d='' e='' f=''/>", bytes),
        ),
        (
            "attributes of the longest short value",
            repeated("<a b='xxxxxxxxxxxxxxxxxxxxxxxx'/>", bytes),
        ),
        (
            "attributes that may be content",
            repeated(&format!("<a b='{}'/>", "QUJD".repeat(32)), bytes),
        ),
        (
            "short names of wide letters",
            repeated("<\u{e9}\u{e9}/>", bytes),
        ),
        (
            "names that change between narrow and wide letters",
            repeated(&format!("<{}/>", "e\u{e9}".repeat(2_000)), bytes),
        ),
        ("names of many parts", repeated("<a:b:c:d:e:f:g:h/>", bytes)),
        (
            "prefixes given the address of declarations",
            repeated("<a xmlns:b='http://www.w3.org/2000/xmlns/'/>", bytes),
        ),
        (
            "prefixes given addresses of 510 letters",
            repeated(&format!("<a xmlns:b='{}'/>", "u".repeat(510)), bytes),
        ),
        (
            "prefixes given addresses of references",
            repeated(&format!("<a xmlns:b='{}'/>", "&#65;".repeat(102)), bytes),
        ),
    ]
}

fn after_a_fault(bytes: usize) -> Vec<(&'static str, String)> {
    vec![
        (
            "after a fault, text",
            format!("<a b></c>{}", repeated("words ", bytes)),
        ),
        (
            "after a fault, tags",
            format!("<a b></c>{}", repeated("<a>", bytes)),
        ),
        (
            "after a fault, opening marks",
            format!("<a b></c>{}", repeated("<", bytes)),
        ),
        (
            "after a fault, open comments",
            format!("<a b></c>{}", repeated("<!--", bytes)),
        ),
        (
            "after a fault, a long value",
            format!("<a b></c><a b='{}'/>", repeated("value ", bytes)),
        ),
        (
            "after a fault, tags that close only inside quotes",
            format!("<a b></c>{}", repeated("<a b='>' ", bytes)),
        ),
        (
            "after a fault, spaces in a tag",
            format!("<a b></c><a{}/>", repeated(" ", bytes)),
        ),
        (
            "after a fault, attributes of 510 ampersands",
            format!(
                "<a b>{}",
                repeated(&format!("<a b='{}'/>", "&".repeat(510)), bytes)
            ),
        ),
        (
            "after a fault, quotes",
            format!("<a b></c>{}", repeated("<a '", bytes)),
        ),
        (
            "after a fault, a comment of dashes",
            format!("<a b></c><!--{}", repeated("-", bytes)),
        ),
        (
            "after a fault, an instruction of question marks",
            format!("<a b></c><?{}", repeated("?", bytes)),
        ),
        (
            "after a fault, character data of brackets",
            format!("<a b></c><![CDATA[{}", repeated("]", bytes)),
        ),
        (
            "after a fault, attributes",
            format!("<a b></c><a {}", repeated("b=c ", bytes)),
        ),
        (
            "after a fault, names of attributes",
            format!("<a b></c><a {}", repeated("b ", bytes)),
        ),
        (
            "after a fault, equals signs",
            format!("<a b></c><a {}", repeated("b=", bytes)),
        ),
        (
            "after a fault, values that hold closing marks",
            format!("<a b></c>{}", repeated("<a b='>>>>>>>>>>>>>>>>", bytes)),
        ),
        (
            "after a fault, contents nothing closes",
            format!("<a b></c>{}", repeated("<w:binData>QUJD\n", bytes)),
        ),
        (
            "after a fault, content of opening marks",
            format!("<a b></c><w:binData>{}</w:binData>", repeated("A<", bytes)),
        ),
        (
            "after a fault, closing tags",
            format!("<a b></c>{}", repeated("</binData>", bytes)),
        ),
        (
            "after a fault, drawings",
            format!("<a b></c>{}", repeated("<a gfxdata=QUJD>", bytes)),
        ),
    ]
}

fn office(bytes: usize) -> Vec<(&'static str, String)> {
    let coded = base64_lines(&noise(bytes / 2));
    let inside = |text: &str| format!("<w:binData>{text}</w:binData>");
    vec![
        ("one large content", inside(&coded)),
        (
            "content on one line",
            inside(&(base64(&noise(bytes / 2)) + "\n")),
        ),
        ("a digit a line", inside(&repeated("Q\n", bytes))),
        (
            "content between comments",
            inside(&repeated("QUJD\n<!---->", bytes)),
        ),
        (
            "content that is no base64",
            inside(&repeated("*!*!*", bytes)),
        ),
        (
            "content of references of 200 digits",
            inside(&repeated(&format!("&#{}65;", "0".repeat(198)), bytes)),
        ),
        (
            "content of a reference without an end",
            inside(&format!("&#{}", repeated("0", bytes))),
        ),
        ("content of references", inside(&repeated("&#65;", bytes))),
        ("content of padding", inside(&repeated("QQ==\n", bytes))),
        ("blank content", inside(&repeated("\n", bytes))),
        ("content nothing closes", format!("<w:binData>{coded}")),
        (
            "elements inside content",
            inside(&repeated("QUJD\n<a/>", bytes)),
        ),
        (
            "tiny contents",
            repeated("<w:binData>QUJDREVGR0hJ\n</w:binData>", bytes),
        ),
        (
            "tiny contents beyond the reference",
            repeated("<binaryData>QUJD</binaryData>", bytes),
        ),
        (
            "contents of contents",
            repeated(
                &format!(
                    "{}QQ{}",
                    "<w:binData>".repeat(200),
                    "</w:binData>".repeat(200)
                ),
                bytes,
            ),
        ),
        ("drawings", repeated("<a o:gfxdata='QUJD'/>", bytes)),
        (
            "a long drawing",
            format!("<a o:gfxdata='{}'/>", repeated("QUJD", bytes)),
        ),
        (
            "a drawing of references",
            format!("<a o:gfxdata='{}'/>", repeated("&#81;", bytes)),
        ),
        (
            "content of an instruction of question marks",
            inside(&format!("QUJD\n<?a {}?>", repeated("?", bytes))),
        ),
        (
            "content of character data of brackets",
            inside(&format!("QUJD\n<![CDATA[{}]]>", repeated("]", bytes))),
        ),
        (
            "content of small character data",
            inside(&repeated("<![CDATA[QQ]]>", bytes)),
        ),
        ("content of dashes", inside(&repeated("-\n", bytes))),
        ("content of equals signs", inside(&repeated("=", bytes))),
        (
            "content between carriage returns",
            inside(&repeated("QUJD\r", bytes)),
        ),
    ]
}

fn hangul(bytes: usize) -> Vec<(&'static str, String)> {
    let inside = |attributes: &str, text: &str| format!("<BINDATA{attributes}>{text}</BINDATA>");
    let packed = " Encoding=\"Base64\" Compress=\"true\"";
    vec![
        ("raw content", inside("", &repeated("var a = 1; ", bytes))),
        (
            "raw content between comments",
            inside("", &repeated("var a;<!---->", bytes)),
        ),
        (
            "stored blocks",
            inside(packed, &base64_lines(&stored_deflate(&noise(bytes / 2)))),
        ),
        (
            "empty stored blocks",
            inside(
                packed,
                &base64_lines(&[0, 0, 0, 0xff, 0xff].repeat(bytes / 8)),
            ),
        ),
        (
            "noise said to be deflated",
            inside(packed, &base64_lines(&noise(bytes / 2))),
        ),
        (
            "content not said to be compressed",
            inside(" Encoding=\"Base64\"", &base64_lines(&noise(bytes / 2))),
        ),
        (
            "small empty deflated contents",
            repeated(&inside(packed, "AwA=\n"), bytes),
        ),
        (
            "small raw contents",
            repeated("<SCRIPTSOURCE>a</SCRIPTSOURCE>", bytes),
        ),
        (
            "small noise tried as deflated",
            repeated(
                &inside(" Encoding=\"Base64\"", &base64_lines(&noise(30))),
                bytes,
            ),
        ),
    ]
}

fn package(bytes: usize) -> Vec<(&'static str, String)> {
    let pdf = [b"%PDF-1.4\n".as_slice(), &noise(bytes / 2)].concat();
    let chunks = |of: usize| -> String {
        pdf.chunks(of).fold(String::new(), |mut all, part| {
            let _ = write!(all, "<chunk>{}</chunk>", base64_lines(part));
            all
        })
    };
    vec![
        ("a chunk", chunks(pdf.len())),
        ("chunks", format!("<document>{}</document>", chunks(1_500))),
        (
            "small chunks",
            format!("<document>{}</document>", chunks(24)),
        ),
        (
            "empty chunks",
            format!("<document>{}</document>", repeated("<chunk/>", bytes)),
        ),
        (
            "open chunks",
            numbered(bytes, |text, _| text.push_str("<chunk>")),
        ),
        (
            "elements inside a chunk",
            format!("<chunk>{}</chunk>", repeated("JVBE\n<a/>", bytes)),
        ),
        (
            "elements transferred in base64",
            repeated(
                &format!(
                    "{}QQ{}",
                    "<a transferEncoding='base64'>".repeat(200),
                    "</a>".repeat(200)
                ),
                bytes,
            ),
        ),
        (
            "elements transferred in base64 inside a chunk",
            format!(
                "<chunk>{}</chunk>",
                repeated("<a transferEncoding='base64'>QUJD</a>", bytes)
            ),
        ),
        (
            "images of one odd character",
            repeated("<image>!</image>", bytes),
        ),
        (
            "small documents",
            repeated(
                "<document><chunk>A</chunk><chunk>B</chunk></document>",
                bytes,
            ),
        ),
        (
            "small pdf chunks",
            repeated("<chunk>JVBERi0x\n</chunk>", bytes),
        ),
    ]
}

fn prologs(bytes: usize) -> Vec<(&'static str, String)> {
    let inside = |subset: &str| format!("<!DOCTYPE a [{subset}]>");
    vec![
        (
            "a document type of opening marks",
            inside(&repeated("<", bytes)),
        ),
        ("a document type of letters", inside(&repeated("x", bytes))),
        (
            "a document type of literals",
            format!("<!DOCTYPE a {}>", repeated("''", bytes)),
        ),
        (
            "a document type of a comment",
            inside(&format!("<!--{}-->", repeated("words ", bytes))),
        ),
        (
            "a document type of a comment of dashes",
            inside(&format!("<!--{}-->", repeated("- ", bytes))),
        ),
        (
            "a document type of a comment nothing closes",
            format!("<!DOCTYPE a [<!--{}", repeated("-", bytes)),
        ),
        (
            "a document type of small comments",
            inside(&repeated("<!---->", bytes)),
        ),
        (
            "a document type of small instructions",
            inside(&repeated("<?a?>", bytes)),
        ),
        (
            "a document type of an instruction of question marks",
            inside(&format!("<?a {}?>", repeated("?", bytes))),
        ),
        (
            "a document type of entities",
            inside(&repeated("<!ENTITY a ''>", bytes)),
        ),
        (
            "a document type of an entity of opening marks",
            inside(&format!("<!ENTITY a '{}'>", repeated("<", bytes))),
        ),
        (
            "a document type of a declaration of literals",
            inside(&format!("<!ENTITY a {}>", repeated("''", bytes))),
        ),
        (
            "a document type of parameter entities",
            inside(&repeated("%a;", bytes)),
        ),
        ("a document type of spaces", inside(&repeated(" ", bytes))),
    ]
}

fn declared_in(encoding: &str, document: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(document)
        .replacen("UTF-8", encoding, 1)
        .into_bytes()
}

fn declared_with(encoding: &str, characters: &[u8], bytes: usize) -> Vec<u8> {
    let document = declared_in(encoding, &Language::Word.document("<t>~</t>"));
    let at = document.iter().position(|byte| *byte == b'~');
    let (before, after) = document.split_at(at.unwrap_or(0));
    let times = bytes.div_euclid(characters.len());
    [
        before,
        &characters.repeat(times),
        after.get(1..).unwrap_or_default(),
    ]
    .concat()
}

fn changed_after_the_name(encoding: &str, words: &str, bytes: usize) -> Vec<u8> {
    let document = declared_in(
        encoding,
        &Language::Word.document(&format!("<t>{}</t>", repeated(words, bytes))),
    );
    let name = format!("{encoding}\"");
    let text = String::from_utf8_lossy(&document);
    let (before, after) = text.split_once(&name).unwrap_or_default();
    let after = after.encode_utf16().flat_map(u16::to_le_bytes);
    before.bytes().chain(name.bytes()).chain(after).collect()
}

fn in_encodings_that_join_letters(bytes: usize) -> Vec<(Language, &'static str, Vec<u8>)> {
    vec![
        (
            Language::Word,
            "a text in TCVN of letters with their marks",
            declared_with("TCVN", b"a\xb3", bytes),
        ),
        (
            Language::Word,
            "a text in windows-1255 of letters without points",
            declared_with("windows-1255", b"\xe0", bytes),
        ),
        (
            Language::Word,
            "a text in windows-1255 of letters with their points",
            declared_with("windows-1255", b"\xe0\xc7", bytes),
        ),
        (
            Language::Word,
            "a text in windows-1255 of letters with two points",
            declared_with("windows-1255", b"\xf9\xcc\xd1", bytes),
        ),
        (
            Language::Word,
            "a text in windows-1258 of letters without tones",
            declared_with("windows-1258", b"A", bytes),
        ),
        (
            Language::Word,
            "a text in windows-1258 of tones without letters",
            declared_with("windows-1258", b"\xcc", bytes),
        ),
        (
            Language::Word,
            "a text in TCVN of tones without letters",
            declared_with("TCVN", b"\xb3", bytes),
        ),
        (
            Language::Word,
            "a text in windows-1255 of bytes that mean nothing",
            declared_with("windows-1255", b"\xd9", bytes),
        ),
    ]
}

fn in_other_encodings(bytes: usize) -> Vec<(Language, &'static str, Vec<u8>)> {
    let words = |text: &str| Language::Word.document(&format!("<t>{}</t>", repeated(text, bytes)));
    vec![
        (
            Language::Word,
            "a text in UTF-7",
            declared_in("UTF-7", &words("+AEEAQQBBAEEAQQBB-")),
        ),
        (
            Language::Word,
            "a text in UTF-7 of plain letters",
            declared_in("UTF-7", &words("words ")),
        ),
        (
            Language::Word,
            "a text in UTF-7 of plus signs",
            declared_in("UTF-7", &words("+-")),
        ),
        (
            Language::Word,
            "a text in ISO-2022-JP",
            declared_in("ISO-2022-JP", &words("\u{1b}$B0!0!\u{1b}(B")),
        ),
        (
            Language::Word,
            "a text in ISO-2022-JP of escapes that lead nowhere",
            declared_in("ISO-2022-JP", &words("\u{1b}$(")),
        ),
        (
            Language::Word,
            "a text in ISO-2022-JP-3 of Katakana",
            declared_in("ISO-2022-JP-3", &words("\u{1b}(I0000000000000000")),
        ),
        (
            Language::Word,
            "a text in ISO-2022-CN of single shifts",
            declared_in("ISO-2022-CN", &words("\u{1b}N0!")),
        ),
        (
            Language::Word,
            "a text in Shift JIS",
            declared_with("Shift_JIS", b"\x83\x5d", bytes),
        ),
        (
            Language::Word,
            "a text in Shift JIS of characters broken off",
            declared_with("Shift_JIS", b"\x83 ", bytes),
        ),
        (
            Language::Word,
            "a text in UCS-2",
            changed_after_the_name("UCS-2", "words ", bytes),
        ),
        (
            Language::Word,
            "a text in EUC-KR",
            declared_with("EUC-KR", b"\xb0\xa1", bytes),
        ),
        (
            Language::Word,
            "a text in GB 18030",
            declared_with("GB18030", b"\x81\x30\x81\x30", bytes),
        ),
        (
            Language::Hangul,
            "a text in ISO-8859-1",
            declared_in(
                "ISO-8859-1",
                &Language::Hangul.document(&repeated("\u{e9}", bytes)),
            ),
        ),
    ]
}

#[must_use]
pub fn hostile_documents(bytes: usize) -> Vec<(Language, &'static str, Vec<u8>)> {
    [
        (Language::Word, markup(bytes)),
        (Language::Word, tags(bytes)),
        (Language::Word, after_a_fault(bytes)),
        (Language::Word, office(bytes)),
        (Language::Hangul, hangul(bytes)),
        (Language::Package, package(bytes)),
    ]
    .into_iter()
    .flat_map(|(language, bodies)| {
        bodies
            .into_iter()
            .map(move |(named, body)| (language, named, language.document(&body)))
    })
    .chain(prologs(bytes).into_iter().map(|(named, prolog)| {
        (
            Language::Word,
            named,
            Language::Word.document_after(&prolog, "<a/>"),
        )
    }))
    .chain(in_other_encodings(bytes))
    .chain(in_encodings_that_join_letters(bytes))
    .collect()
}
