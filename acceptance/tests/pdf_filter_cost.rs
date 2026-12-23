#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::{
    compile, instruction_counter, lowercase_hex, release_binaries, run, scratch_directory,
    write_file,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::Value;

const FILE_TYPES: &str = "0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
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

#[test]
fn bytes_one_pdf_filter_passes_to_the_next_never_cost_more_than_twice_what_they_are_charged() {
    let directory = scratch_directory("pdf-filter-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let absent = format!("Test.Absent:0:*:{}\n", lowercase_hex(b"debar measurement"));
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), absent.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let input = directory.join("chain.pdf");
    let spaces = zlib(&vec![b' '; BYTES_PASSED_ON]);
    let zeros = zlib(&vec![0; BYTES_PASSED_ON]);
    let chains = [
        ("/FlateDecode /ASCIIHexDecode", spaces.clone()),
        ("/FlateDecode /ASCII85Decode", spaces.clone()),
        ("/FlateDecode /FlateDecode /ASCII85Decode", zlib(&spaces)),
        ("/FlateDecode /LZWDecode", zeros.clone()),
        ("/FlateDecode /FlateDecode", zeros),
    ];
    write_file(&input, &pdf_attaching("/FlateDecode", &zlib(b""))).unwrap();
    let started = instructions_to_scan(&compiled.image, &input, &directory);
    let mut too_costly = Vec::new();
    for (filters, data) in chains {
        write_file(&input, &pdf_attaching(filters, &data)).unwrap();
        let spent =
            instructions_to_scan(&compiled.image, &input, &directory).saturating_sub(started);
        let charged = work_units_to_scan(&compiled.image, &input);
        let paid_for = charged
            .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
            .saturating_mul(MOST_WORK_DONE_FOR_THE_WORK_CHARGED);
        let line = format!("{filters}: {spent} instructions for {charged} units");
        println!("{line}");
        if spent > paid_for {
            too_costly.push(line);
        }
    }
    assert_eq!(too_costly, Vec::<String>::new());
}
