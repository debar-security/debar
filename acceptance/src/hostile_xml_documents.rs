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
            "after a fault, quotes",
            format!("<a b></c>{}", repeated("<a '", bytes)),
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
        ("content of references", inside(&repeated("&#65;", bytes))),
        ("content of padding", inside(&repeated("QQ==\n", bytes))),
        ("blank content", inside(&repeated("\n", bytes))),
        ("content nothing closes", format!("<w:binData>{coded}")),
        (
            "elements inside content",
            inside(&repeated("QUJD\n<a/>", bytes)),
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
    .collect()
}
