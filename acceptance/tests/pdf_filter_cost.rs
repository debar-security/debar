#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::{
    CompiledImage, compile, instruction_counter, lowercase_hex, release_binaries, run,
    scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::Value;

#[allow(dead_code, clippy::arithmetic_side_effects)]
#[path = "builders/encrypted_pdf.rs"]
mod encrypted_pdf;

use encrypted_pdf::{
    Ending, Handler, HandlerWritten, Part, Stored, pdf_whose_security_handler_is_written,
};

const FILE_TYPES: &str = "0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
const EIGHT_CLEAR_CODES_OF_LZW: [u8; 9] = [0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01, 0x00];
const BYTES_PASSED_ON: usize = 4 << 20;

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn pdf_attaching(filters: &str, data: &[u8]) -> Vec<u8> {
    let mut pdf = format!(
        "%PDF-1.7\n1 0 obj\n<< /Type /EmbeddedFile /Filter [{filters}] /Length {} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    pdf.extend_from_slice(data);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<<>>\n%%EOF\n");
    pdf
}

fn work_units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

fn instructions_to_scan(image: &Path, input: &Path, into: &Path) -> u64 {
    let profile = into.join("callgrind.out");
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["scan", "--confinement.required=false", "--image"])
        .arg(image)
        .arg(input)
        .output()
        .unwrap();
    assert!(!output.stdout.is_empty(), "the scan wrote no result");
    let text = std::fs::read_to_string(&profile).unwrap();
    text.lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

fn image_matching_nothing(directory: &Path) -> CompiledImage {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let absent = format!("Test.Absent:0:*:{}\n", lowercase_hex(b"debar measurement"));
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), absent.as_bytes()).unwrap();
    compile(&databases, directory, "loose").unwrap()
}

fn too_costly_for_their_charge(
    documents: &[(&str, Vec<u8>)],
    image: &Path,
    directory: &Path,
) -> Vec<String> {
    let input = directory.join("scanned.pdf");
    write_file(&input, &pdf_attaching("/FlateDecode", &zlib(b""))).unwrap();
    let started = instructions_to_scan(image, &input, directory);
    let mut too_costly = Vec::new();
    for (name, document) in documents {
        write_file(&input, document).unwrap();
        let spent = instructions_to_scan(image, &input, directory).saturating_sub(started);
        let charged = work_units_to_scan(image, &input);
        let paid_for = charged
            .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
            .saturating_mul(MOST_WORK_DONE_FOR_THE_WORK_CHARGED);
        let line = format!("{name}: {spent} instructions for {charged} units");
        println!("{line}");
        if spent > paid_for {
            too_costly.push(line);
        }
    }
    too_costly
}

fn repeated(count: usize, object: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let mut pdf = b"%PDF-1.7\n".to_vec();
    for number in 1..=count {
        pdf.extend_from_slice(&object(number));
    }
    pdf.extend_from_slice(b"\ntrailer\n<<>>\n%%EOF\n");
    pdf
}

fn attached(number: usize, keys: &str, data: &[u8]) -> Vec<u8> {
    let mut object =
        format!("{number} 0 obj\n<< /Type /EmbeddedFile {keys} >>\nstream\n").into_bytes();
    object.extend_from_slice(data);
    object.extend_from_slice(b"\nendstream\nendobj\n");
    object
}

fn documents_costly_by_their_objects() -> Vec<(&'static str, Vec<u8>)> {
    let members = (0..2_000_usize).fold(String::new(), |members, at| {
        members + &format!("{} {at} ", at.saturating_add(10))
    });
    let object_stream = [members.as_bytes(), &[b'1'; 4_000]].concat();
    let listed = (0..20_000_usize).fold(String::new(), |listed, row| {
        listed + &format!("{:010} 00000 n \n", row.saturating_mul(7))
    });
    vec![
        (
            "heads of objects",
            repeated(20_000, |number| format!("{number} 0 obj ").into_bytes()),
        ),
        (
            "heads behind comments",
            repeated(20_000, |number| format!("{number} % \n0 obj ").into_bytes()),
        ),
        (
            "objects inside a string that never ends",
            repeated(5_000, |_| b"9 0 obj << /X (endobj\n".to_vec()),
        ),
        (
            "streams that never end",
            repeated(5_000, |number| {
                format!("{number} 0 obj<</Filter/AHx>>stream\n4").into_bytes()
            }),
        ),
        (
            "lengths by reference",
            repeated(1_500, |number| {
                attached(number, "/Length 1 0 R /Filter /AHx", b"41>")
            }),
        ),
        (
            "every object of one number",
            repeated(1_500, |number| {
                format!("7 0 obj {number} endobj\n").into_bytes()
            })
            .into_iter()
            .chain(attached(8, "/Length 7 0 R /Filter /FlateDecode", b"x"))
            .collect(),
        ),
        (
            "members of object streams",
            repeated(20, |number| {
                attached(
                    number,
                    &format!(
                        "/Type /ObjStm /N 2000 /First {} /Filter /FlateDecode",
                        members.len()
                    ),
                    &zlib(&object_stream),
                )
            }),
        ),
        (
            "rows of a table",
            repeated(1, |_| {
                format!("1 0 obj << /EF 2 0 R >> endobj\nxref\n0 20000\n{listed}").into_bytes()
            }),
        ),
        (
            "brackets that never close",
            repeated(1, |_| {
                [b"1 0 obj << /A ".as_slice(), &b"[ ".repeat(60_000)].concat()
            }),
        ),
    ]
}

fn documents_costly_by_what_they_refer_to() -> Vec<(&'static str, Vec<u8>)> {
    const IMAGE: &str = "8 0 obj<</Subtype/Image/Length 1>>stream\na\nendstream endobj\n";
    let files =
        (9..30_000_usize).fold(String::new(), |files, file| files + &format!("{file} 0 R "));
    let counts = "5 0 ".repeat(8_000);
    let counts_of_one_number = attached(
        1,
        &format!(
            "/Type /ObjStm /N 8000 /First {} /Filter /FlateDecode",
            counts.len()
        ),
        &zlib(&[counts.as_bytes(), b"7"].concat()),
    );
    let nothing_compressed = zlib(b"");
    let shorter_lengths = (0..15_usize).fold(String::new(), |lengths, length| {
        lengths
            + &format!(
                "7 0 obj {} endobj\n",
                length.saturating_mul(150).saturating_add(9)
            )
    });
    let text = b"some text ".repeat(300);
    vec![
        (
            "files attached by one list",
            repeated(1, |_| {
                format!("{IMAGE}1 0 obj << /EF [ {files} ] >> endobj\n").into_bytes()
            }),
        ),
        (
            "files attached one by one",
            repeated(20_000, |file| {
                let image = if file == 1 { IMAGE } else { "" };
                format!("{image}/EF {} 0 R ", file.saturating_add(9)).into_bytes()
            }),
        ),
        (
            "lengths held by members of one number",
            repeated(500, |number| {
                if number == 1 {
                    counts_of_one_number.clone()
                } else {
                    b"9 0 obj<</Length 5 0 R/Filter/Fl>>stream\nx\nendstream endobj\n".to_vec()
                }
            }),
        ),
        (
            "streams that hold nothing",
            repeated(1_500, |number| {
                attached(number, "/Filter /FlateDecode", &nothing_compressed)
            }),
        ),
        (
            "streams with shorter lengths",
            [
                repeated(60, |number| {
                    attached(number.saturating_add(9), "/Length 7 0 R", &text)
                }),
                shorter_lengths.into_bytes(),
            ]
            .concat(),
        ),
    ]
}

fn documents_costly_by_their_filters() -> Vec<(&'static str, Vec<u8>)> {
    let inflated_six_times = (0..6).fold(b"41".to_vec(), |data, _| zlib(&data));
    let six_filters = format!("/Filter [{}]", "/FlateDecode ".repeat(6));
    let rows = zlib(&vec![0; 1 << 20]);
    let outgrowing = zlib(&vec![b' '; 2 * BYTES_PASSED_ON]);
    let runs = zlib(&b"\x81a".repeat(1 << 18));
    let clear_codes = zlib(&EIGHT_CLEAR_CODES_OF_LZW.repeat(1 << 16));
    vec![
        (
            "small streams",
            repeated(500, |number| {
                attached(number, "/Filter /FlateDecode", &zlib(b"a"))
            }),
        ),
        (
            "streams that outgrow the memory for more content",
            repeated(24, |number| attached(number, "/Filter 99 0 R", &outgrowing))
                .into_iter()
                .chain(*b"99 0 obj /FlateDecode endobj\n")
                .collect(),
        ),
        (
            "filters in a chain",
            repeated(200, |number| {
                attached(number, &six_filters, &inflated_six_times)
            }),
        ),
        (
            "predictions of short rows",
            repeated(1, |number| {
                attached(
                    number,
                    "/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >>",
                    &rows,
                )
            }),
        ),
        (
            "predictions of a picture",
            repeated(1, |number| {
                attached(
                    number,
                    "/Filter /FlateDecode /DecodeParms << /Predictor 2 /Columns 1 >>",
                    &rows,
                )
            }),
        ),
        (
            "repeated runs",
            repeated(1, |number| {
                attached(number, "/Filter [/FlateDecode /RunLengthDecode]", &runs)
            }),
        ),
        (
            "clear codes of LZW",
            repeated(1, |number| {
                attached(number, "/Filter [/FlateDecode /LZWDecode]", &clear_codes)
            }),
        ),
    ]
}

#[test]
fn no_shape_of_a_pdf_costs_more_than_twice_what_it_is_charged() {
    let directory = scratch_directory("pdf-shape-cost").unwrap();
    let compiled = image_matching_nothing(&directory);
    let documents = [
        documents_costly_by_their_objects(),
        documents_costly_by_what_they_refer_to(),
        documents_costly_by_their_filters(),
    ]
    .concat();
    let too_costly = too_costly_for_their_charge(&documents, &compiled.image, &directory);
    assert_eq!(too_costly, Vec::<String>::new());
}

#[test]
fn bytes_one_pdf_filter_passes_to_the_next_never_cost_more_than_twice_what_they_are_charged() {
    let directory = scratch_directory("pdf-filter-cost").unwrap();
    let compiled = image_matching_nothing(&directory);
    let spaces = zlib(&vec![b' '; BYTES_PASSED_ON]);
    let zeros = zlib(&vec![0; BYTES_PASSED_ON]);
    let chains = [
        ("/FlateDecode /ASCIIHexDecode", spaces.clone()),
        ("/FlateDecode /ASCII85Decode", spaces.clone()),
        ("/FlateDecode /FlateDecode /ASCII85Decode", zlib(&spaces)),
        ("/FlateDecode /LZWDecode", zeros.clone()),
        ("/FlateDecode /FlateDecode", zeros),
    ];
    let documents = chains.map(|(filters, data)| (filters, pdf_attaching(filters, &data)));
    let too_costly = too_costly_for_their_charge(&documents, &compiled.image, &directory);
    assert_eq!(too_costly, Vec::<String>::new());
}

struct EncryptedAndRepeated<'r> {
    handler: Handler,
    settings: &'r str,
    keys: &'r str,
    streams: usize,
}

impl EncryptedAndRepeated<'_> {
    fn document(&self) -> Vec<u8> {
        let one = format!("<< {} /Length 1 >>\nstream\nx\nendstream", self.keys);
        let mut parts = vec![Part::Plain(b"<< /Type /Catalog >>".as_slice())];
        parts.resize(self.streams.saturating_add(1), Part::Plain(one.as_bytes()));
        pdf_whose_security_handler_is_written(
            self.handler,
            HandlerWritten::Changed("/CF << ", self.settings),
            b"",
            &parts,
            Stored::Enciphered,
            Ending::StartOfTheCrossReferenceAndEndOfFile,
        )
    }
}

fn naming(names: &str) -> String {
    format!("/Type /EmbeddedFile /Filter /Crypt /DecodeParms <<{names}>>")
}

fn listing(filters: &str) -> String {
    format!("/CF << {filters} ")
}

fn settings_and_keys_that_grow(times: usize) -> Vec<(&'static str, String, String, usize)> {
    const NAMES_OF_ONE_STREAM: usize = 32;
    let alike = "/A<<>>".repeat(times) + "/Last<</CFM/V2>>";
    let told_apart = (0..times).fold(String::new(), |listed, filter| {
        listed + &format!("/N{filter}<</CFM/V2>>")
    });
    let beside_the_list = |settings: &str| format!("{settings} /CF << ");
    vec![
        (
            "names beside a list",
            listing(&alike),
            naming(&"/Name/Last ".repeat(times)),
            1,
        ),
        (
            "names the list lacks",
            listing(&told_apart),
            naming(&"/Name/Gone ".repeat(times)),
            1,
        ),
        (
            "streams beside a list",
            listing(&alike),
            naming("/Name/Last "),
            times,
        ),
        (
            "streams naming what the list lacks",
            listing(&told_apart),
            naming("/Name/Gone "),
            times,
        ),
        (
            "names in streams beside a list",
            listing(&alike),
            naming(&"/Name/Last ".repeat(NAMES_OF_ONE_STREAM)),
            times / NAMES_OF_ONE_STREAM,
        ),
        (
            "streams beside a list of recipients",
            beside_the_list(&format!("/Recipients [{}]", "1 ".repeat(times))),
            naming("/Name/StdCF"),
            times,
        ),
    ]
}

#[test]
fn an_encryption_is_read_once_whatever_streams_and_names_ask_of_it() {
    const FEWEST_TIMES: usize = 512;
    const DOUBLINGS: usize = 3;
    const MOST_UNITS_A_BYTE_ADDS: u64 = 100;
    let directory = scratch_directory("pdf-encryption-cost").unwrap();
    let compiled = image_matching_nothing(&directory);
    let input = directory.join("scanned.pdf");
    let mut too_costly = Vec::new();
    for (revision, handler) in [(4, Handler::AesOfRevision4), (6, Handler::AesOfRevision6)] {
        let mut smaller: Vec<(u64, u64)> = Vec::new();
        for doubling in 0..=DOUBLINGS {
            let mut measured = Vec::new();
            for (name, settings, keys, streams) in
                settings_and_keys_that_grow(FEWEST_TIMES << doubling)
            {
                let document = EncryptedAndRepeated {
                    handler,
                    settings: &settings,
                    keys: &keys,
                    streams,
                }
                .document();
                write_file(&input, &document).unwrap();
                let bytes = u64::try_from(document.len()).unwrap();
                let units = work_units_to_scan(&compiled.image, &input);
                if let Some((fewer_bytes, fewer_units)) = smaller.get(measured.len()) {
                    let line = format!(
                        "revision {revision}, {name}: {} units for {} bytes more",
                        units.saturating_sub(*fewer_units),
                        bytes.saturating_sub(*fewer_bytes)
                    );
                    println!("{line}");
                    if units.saturating_sub(*fewer_units)
                        > bytes
                            .saturating_sub(*fewer_bytes)
                            .saturating_mul(MOST_UNITS_A_BYTE_ADDS)
                    {
                        too_costly.push(line);
                    }
                }
                measured.push((bytes, units));
            }
            smaller = measured;
        }
    }
    assert_eq!(too_costly, Vec::<String>::new());
}

#[test]
fn no_crypt_filter_costs_more_than_twice_what_it_is_charged() {
    const TIMES: usize = 8_192;
    const FILTERS_OF_A_STREAM: usize = 63;
    let directory = scratch_directory("pdf-crypt-filter-cost").unwrap();
    let compiled = image_matching_nothing(&directory);
    let mut documents: Vec<(&str, Vec<u8>)> = settings_and_keys_that_grow(TIMES)
        .iter()
        .map(|(name, settings, keys, streams)| {
            let grown = EncryptedAndRepeated {
                handler: Handler::AesOfRevision4,
                settings,
                keys,
                streams: *streams,
            };
            (*name, grown.document())
        })
        .collect();
    let many_filters = EncryptedAndRepeated {
        handler: Handler::AesOfRevision4,
        settings: &listing(""),
        keys: &format!(
            "/Type /EmbeddedFile /Filter [{}] /DecodeParms <</Name/StdCF>>",
            "/Crypt".repeat(FILTERS_OF_A_STREAM)
        ),
        streams: TIMES / FILTERS_OF_A_STREAM,
    };
    documents.push(("streams of many crypt filters", many_filters.document()));
    let too_costly = too_costly_for_their_charge(&documents, &compiled.image, &directory);
    assert_eq!(too_costly, Vec::<String>::new());
}
