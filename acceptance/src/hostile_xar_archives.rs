use std::io;

use crate::xar_archive::{Method, Place, archive_around, data, table_of_contents, zlib_stored};

const MOST_STREAMS_AT_THE_END: usize = 4_096;
const TINY: &[u8] = b"tiny";
const BYTES_OF_A_MEMBER_ELEMENT: usize = 120;
const LARGEST_DICTIONARY_DECLARED: [u8; 4] = [0xff, 0xff, 0xff, 0x3f];
const HANDED_ON_AS_THEY_LIE: [&str; 2] = ["a large stored member", "bytes no member holds"];
const UNPACK_TO_FAR_MORE: [&str; 5] = [
    "a large zlib member of words",
    "a large LZMA member of words",
    "a large LZMA member of bits and pieces",
    "a large LZMA member of short matches",
    "members that share one stream",
];
const LZMA_STREAM_OF_NO_STATED_LENGTH: &[u8] = b"\x5d\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x3a\x1a\x4a\x20\xc2\xcb\x5e\x42\x03\x77\xff\xff\xeb\x48\x80\x00";
const LZMA_PROPERTIES: u8 = 0x5d;

pub struct HostileArchive {
    pub named: &'static str,
    pub grows_with_its_length: bool,
    pub is_read_whole: bool,
    pub bytes: Vec<u8>,
}

fn repeated(piece: &str, bytes: usize) -> String {
    piece.repeat(bytes.div_ceil(piece.len().max(1)))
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

fn members(bytes: usize) -> usize {
    bytes.div_ceil(BYTES_OF_A_MEMBER_ELEMENT)
}

fn place(offset: usize, length: usize) -> Place {
    Place {
        offset,
        length,
        size: length,
    }
}

fn each_member(count: usize, apart: usize, packed: &[u8], method: Method) -> (String, Vec<u8>) {
    let filled = packed.len().saturating_add(apart);
    let mut table = String::new();
    let mut heap = Vec::new();
    for at in 0..count {
        table.push_str(&data(
            "data",
            place(at.saturating_mul(filled), packed.len()),
            method.style(),
        ));
        heap.extend_from_slice(packed);
        heap.extend(std::iter::repeat_n(b'g', apart));
    }
    (table, heap)
}

fn tables(bytes: usize) -> Vec<(&'static str, String)> {
    let nested = format!("{}{}", "<file>".repeat(100), "</file>".repeat(100));
    let unfinished = "<data><length>4</length><offset>0</offset></data>";
    let whole = data("data", place(0, 1), Method::Stored.style());
    let many_names = (0..120)
        .map(|at| format!("<e{at} a{at}=\"\"/>"))
        .collect::<Vec<_>>()
        .concat();
    let many_runs_of_spaces = (1..60)
        .map(|spaces| format!("<a/>{}", " ".repeat(spaces)))
        .collect::<Vec<_>>()
        .concat();
    vec![
        ("plain text", repeated("words and words, ", bytes)),
        ("references", repeated("&amp;", bytes)),
        ("comments", repeated("<!---->", bytes)),
        ("empty elements", repeated("<a/>", bytes)),
        ("attributes", repeated("<a b='' c='' d=''/>", bytes)),
        (
            "attributes in the plain form",
            repeated(
                "<a b=\"\" c=\"\" d=\"\" e=\"\" f=\"\" g=\"\" h=\"\" i=\"\"/>",
                bytes,
            ),
        ),
        (
            "characters by their numbers in the plain form",
            repeated(
                "<a b=\"&#xE9;&#xE9;&#xE9;&#xE9;&#xE9;&#xE9;&#xE9;&#xE9;\"/>",
                bytes,
            ),
        ),
        ("many names in the plain form", repeated(&many_names, bytes)),
        (
            "runs of spaces in the plain form",
            repeated(&many_runs_of_spaces, bytes),
        ),
        (
            "large characters by their numbers in the plain form",
            repeated(&format!("<a b=\"{}\"/>", "&#x1F600;".repeat(100)), bytes),
        ),
        ("letters between references", repeated("a&amp;", bytes)),
        ("characters of three bytes", repeated("\u{f900}", bytes)),
        ("elements of one letter", repeated("<a>a</a>", bytes)),
        ("nested files", repeated(&nested, bytes)),
        ("empty data elements", repeated("<data/>", bytes)),
        ("data elements", repeated("<data></data>", bytes)),
        ("data elements never closed", repeated("<data>", bytes)),
        (
            "data and attributes in turn",
            repeated("<data><ea></ea></data>", bytes),
        ),
        ("unfinished members", repeated(unfinished, bytes)),
        ("one byte again and again", repeated(&whole, bytes)),
        (
            "fields again and again",
            format!(
                "<data>{}</data>",
                repeated("<length>1</length><offset>1</offset><size>1</size>", bytes)
            ),
        ),
        (
            "encodings again and again",
            format!(
                "<data>{}</data>",
                repeated("<encoding style='application/x-gzip'/>", bytes)
            ),
        ),
        (
            "a long number",
            format!("<data><length>{}</length></data>", repeated("0", bytes)),
        ),
        (
            "a long encoding",
            format!("<data><encoding style='{}'/></data>", repeated("a", bytes)),
        ),
        (
            "checksums",
            repeated(
                "<checksum style='sha1'><offset>0</offset><size>20</size></checksum>",
                bytes,
            ),
        ),
        (
            "members after a fault",
            format!("<&>{}", repeated(&whole, bytes)),
        ),
    ]
}

fn heaps(bytes: usize) -> io::Result<Vec<(&'static str, String, Vec<u8>)>> {
    let count = members(bytes);
    let small = Method::Zlib.packed(TINY)?;
    let small_lzma = Method::LzmaAlone.packed(TINY)?;
    let mut large_dictionary = vec![LZMA_PROPERTIES];
    large_dictionary.extend_from_slice(&LARGEST_DICTIONARY_DECLARED);
    large_dictionary.extend_from_slice(small_lzma.get(5..).unwrap_or_default());
    let looks_like_zlib = [0x78, 0x9c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let mut all = Vec::new();
    for (named, packed, apart, method) in [
        ("small stored members", TINY, 0, Method::Stored),
        ("small stored members apart", TINY, 9, Method::Stored),
        ("small zlib members", small.as_slice(), 0, Method::Zlib),
        (
            "small LZMA members",
            small_lzma.as_slice(),
            0,
            Method::LzmaAlone,
        ),
        (
            "small LZMA members with large dictionaries",
            large_dictionary.as_slice(),
            0,
            Method::LzmaAlone,
        ),
        (
            "damaged zlib members",
            looks_like_zlib.as_slice(),
            0,
            Method::Zlib,
        ),
        ("damaged LZMA members", TINY, 13, Method::LzmaAlone),
    ] {
        let (table, heap) = each_member(count, apart, packed, method);
        all.push((named, table, heap));
    }
    let (backwards, heap) = each_member(count, 1, TINY, Method::Stored);
    let mut backwards: Vec<&str> = backwards.split_inclusive("</data>").collect();
    backwards.reverse();
    all.push((
        "members from the last to the first",
        backwards.concat(),
        heap,
    ));
    let gaps = [TINY, &looks_like_zlib].concat();
    let between = (0..count)
        .map(|at| {
            data(
                "data",
                place(at.saturating_mul(gaps.len()), TINY.len()),
                Method::Stored.style(),
            )
        })
        .collect();
    all.push((
        "gaps that start as compressed data",
        between,
        gaps.repeat(count),
    ));
    let words = repeated("words and words, ", bytes).into_bytes();
    for (named, contents, method) in [
        ("a large stored member", noise(bytes), Method::Stored),
        ("a large zlib member", noise(bytes), Method::Zlib),
        ("a large LZMA member", noise(bytes), Method::LzmaAlone),
        ("a large zlib member of words", words.clone(), Method::Zlib),
        ("a large LZMA member of words", words, Method::LzmaAlone),
        (
            "a large LZMA member of bits and pieces",
            noise(bytes).iter().map(|byte| byte & 1).collect(),
            Method::LzmaAlone,
        ),
        (
            "a large LZMA member of short matches",
            (0..bytes.div_euclid(4))
                .flat_map(|at| {
                    (at.wrapping_mul(2_654_435_761) >> 7)
                        .to_le_bytes()
                        .into_iter()
                        .take(3)
                        .chain([0])
                })
                .collect(),
            Method::LzmaAlone,
        ),
    ] {
        let packed = method.packed(&contents)?;
        all.push((
            named,
            data("data", place(0, packed.len()), method.style()),
            packed,
        ));
    }
    all.push(("bytes no member holds", String::new(), noise(bytes)));
    all.push(("zeros no member holds", String::new(), vec![0; bytes]));
    Ok(all)
}

fn subdocuments(bytes: usize) -> Vec<(&'static str, String)> {
    let one = |inside: &str| format!("<subdoc>{inside}</subdoc>");
    vec![
        (
            "documents before the table",
            repeated("<subdoc>a</subdoc>\n", bytes),
        ),
        (
            "documents of ten letters before the table",
            repeated("<subdoc>ten letter</subdoc>\n", bytes),
        ),
        (
            "a document of words",
            one(&repeated("words and words, ", bytes)),
        ),
        ("a document of references", one(&repeated("&lt;", bytes))),
        ("a document of brackets", one(&repeated(">", bytes))),
        (
            "a document of empty elements",
            one(&repeated("<a/>", bytes)),
        ),
        (
            "a document of elements closed at once",
            one(&repeated("<a></a>", bytes)),
        ),
        (
            "a document of attributes",
            one(&repeated("<a b='\"' xmlns='\"' c='>'/>", bytes)),
        ),
        (
            "a document of a long attribute",
            one(&format!("<a b='{}'/>", repeated("&#10;\" ", bytes))),
        ),
        (
            "a document of a long namespace",
            one(&format!("<a xmlns='{}'/>", repeated("&amp;\"\n", bytes))),
        ),
        (
            "a document of letters between marks",
            one(&repeated("a>", bytes)),
        ),
        (
            "a document of letters between line ends",
            one(&repeated("a\r", bytes)),
        ),
        (
            "a document of an attribute of letters between marks",
            one(&format!("<a b='{}'/>", repeated("a>", bytes))),
        ),
        (
            "a document of a namespace of letters between marks",
            one(&format!("<a xmlns='{}'/>", repeated("a>", bytes))),
        ),
        (
            "a document of a character between marks",
            one(&repeated("\u{e9}>", bytes)),
        ),
        (
            "a document of long names",
            one(&format!(
                "<{0} {0}=''/><{0} {0}=''/>",
                repeated("name", bytes.div_euclid(4))
            )),
        ),
        ("a document of comments", one(&repeated("<!---->", bytes))),
        (
            "a document of character data",
            one(&repeated("<![CDATA[]]>", bytes)),
        ),
        (
            "a document of a comment of letters between line ends",
            one(&format!("<!--{}-->", repeated("a\r", bytes))),
        ),
        (
            "a document of line ends",
            one(&format!("<!--{}-->", repeated("\r", bytes))),
        ),
    ]
}

pub fn hostile_archives(bytes: usize) -> io::Result<Vec<HostileArchive>> {
    let built = |table: &[u8], heap: &[u8]| -> io::Result<Vec<u8>> {
        Ok(archive_around(&zlib_stored(table)?, table.len(), heap))
    };
    let mut all = Vec::new();
    for (named, table) in tables(bytes) {
        all.push(HostileArchive {
            named,
            grows_with_its_length: true,
            is_read_whole: true,
            bytes: built(&table_of_contents(&table), TINY)?,
        });
    }
    for (named, table, heap) in heaps(bytes)? {
        all.push(HostileArchive {
            named,
            grows_with_its_length: !UNPACK_TO_FAR_MORE.contains(&named),
            is_read_whole: !HANDED_ON_AS_THEY_LIE.contains(&named),
            bytes: built(&table_of_contents(&table), &heap)?,
        });
    }
    for (named, inside) in subdocuments(bytes) {
        let table = String::from_utf8_lossy(&table_of_contents(""))
            .replace("<toc>", &format!("{inside}<toc>"));
        all.push(HostileArchive {
            named,
            grows_with_its_length: true,
            is_read_whole: true,
            bytes: built(table.as_bytes(), TINY)?,
        });
    }
    let characters = repeated("\u{e9}", bytes);
    all.push(HostileArchive {
        named: "a document of characters written as numbers",
        grows_with_its_length: true,
        is_read_whole: true,
        bytes: built(
            format!("<xar><subdoc><a b='{characters}'/></subdoc><toc></toc></xar>").as_bytes(),
            TINY,
        )?,
    });
    for (named, stream) in [
        ("tiny zlib streams at the end", Method::Zlib.packed(TINY)?),
        (
            "tiny LZMA streams at the end",
            Method::LzmaAlone.packed(TINY)?,
        ),
        (
            "tiny LZMA streams of no stated length at the end",
            LZMA_STREAM_OF_NO_STATED_LENGTH.to_vec(),
        ),
        (
            "LZMA streams of zeros at the end",
            Method::LzmaAlone.packed(&vec![0; bytes])?,
        ),
    ] {
        let heap = stream.repeat(bytes.div_ceil(stream.len()).min(MOST_STREAMS_AT_THE_END));
        all.push(HostileArchive {
            named,
            grows_with_its_length: false,
            is_read_whole: true,
            bytes: built(&table_of_contents(""), &heap)?,
        });
    }
    let shared = Method::Zlib.packed(&noise(bytes / 8))?;
    let one = data("data", place(0, shared.len()), Method::Zlib.style());
    all.push(HostileArchive {
        named: "members that share one stream",
        grows_with_its_length: false,
        is_read_whole: true,
        bytes: built(&table_of_contents(&one.repeat(members(bytes) / 8)), &shared)?,
    });
    Ok(all)
}
