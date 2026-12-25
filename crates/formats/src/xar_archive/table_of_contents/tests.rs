use debar_matching::WorkMeter;

use super::*;
use crate::xar_archive::extent::Encoding;

const FAR: &str = "{FAR}";
const OFFSETS: [u64; 5] = [0, 20, 40, 60, 80];
const BYTES_FAR_ON: usize = 6_000;

type Case = (&'static str, &'static str, &'static [&'static str], bool);

fn said_of(extent: Extent) -> String {
    let encoding = match extent.encoding {
        Encoding::Stored => String::new(),
        packed => format!(" {packed:?}"),
    };
    format!("{}+{}{encoding}", extent.offset, extent.length)
}

fn read(table: &str) -> (Vec<String>, bool) {
    let mut table = table.replace(FAR, &" ".repeat(BYTES_FAR_ON));
    for offset in OFFSETS {
        let fields = format!("<offset>{offset}</offset><length>20</length><size>20</size>");
        table = table
            .replace(&format!("{{in {offset}}}"), &fields)
            .replace(&format!("{{{offset}}}"), &format!("<data>{fields}</data>"));
    }
    let object = Object::held(table.clone().into_bytes(), WorkMeter::unlimited());
    let mut contents = TableOfContents::new(object, None, true, &BoundedMemory::bounded_by(None));
    let mut said = Vec::new();
    while let Some(found) = contents.next_found().unwrap() {
        let (what, read_by) = match found {
            Found::Member { extent, read_by } => (said_of(extent), read_by),
            Found::OfTheArchiveItself(extent) => {
                (format!("checksum {}", said_of(extent)), ReadBy::DebarAlone)
            }
            Found::Subdocument {
                subdocument,
                read_by,
            } => {
                let from = usize::try_from(subdocument.window.offset).unwrap();
                let to = usize::try_from(subdocument.window.end()).unwrap();
                let within = table.get(from..to).unwrap();
                let inherits = subdocument.may_be_written_otherwise;
                let nearly = if inherits { "nearly " } else { "" };
                (format!("{nearly}<{within}>"), read_by)
            }
        };
        let reader = match read_by {
            ReadBy::Both => "both",
            ReadBy::TheReference => "reference",
            ReadBy::DebarAlone => "debar",
        };
        said.push(format!("{reader} {what}"));
    }
    (said, contents.is_damaged())
}

fn check(cases: &[Case]) {
    for (named, table, found, is_damaged) in cases {
        let (said, damaged) = read(table);
        assert_eq!(said, *found, "{named}");
        assert_eq!(damaged, *is_damaged, "{named}");
    }
}

#[test]
fn members_are_read_as_the_reference_reads_them_and_the_others_beside_them() {
    check(&[
        (
            "two members",
            "<xar><toc>{0}{20}</toc></xar>",
            &["both 0+20", "both 20+20"],
            false,
        ),
        (
            "an extended attribute",
            "<xar><toc>{0}<ea>{in 20}</ea>{40}</toc></xar>",
            &["both 0+20", "both 20+20", "both 40+20"],
            false,
        ),
        (
            "a member within a file and one within a member",
            "<xar><toc><file>{0}</file><data>{20}{in 40}</data></toc></xar>",
            &["both 0+20", "both 20+20", "debar 40+20"],
            false,
        ),
        (
            "no size",
            "<xar><toc>{0}<data><offset>20</offset><length>20</length></data>{40}</toc></xar>",
            &["both 0+20", "debar 20+20", "debar 40+20"],
            false,
        ),
        (
            "no length",
            "<xar><toc>{0}<data><offset>20</offset><size>20</size></data>{40}</toc></xar>",
            &["both 0+20", "debar 40+20"],
            true,
        ),
        (
            "an empty member",
            "<xar><toc><data/>{0}<data></data>{20}</toc></xar>",
            &["both 0+20", "debar 20+20"],
            false,
        ),
        (
            "an empty offset",
            "<xar><toc>{0}<data><offset/><length>20</length><size>20</size></data>{40}</toc></xar>",
            &["both 0+20", "debar 40+20"],
            true,
        ),
        (
            "no number",
            "<xar><toc>{0}<data><offset>many</offset><length>20</length><size>20</size></data>{40}</toc></xar>",
            &["both 0+20", "debar 40+20"],
            true,
        ),
        (
            "a number with letters after it",
            "<xar><toc>{0}<data><offset>20zz</offset><length>20</length><size>20</size></data>{40}</toc></xar>",
            &["both 0+20", "reference 20+20", "both 40+20"],
            true,
        ),
        (
            "a number in two pieces",
            "<xar><toc>{0}<data><offset>2<!---->0</offset><length>20</length><size>20</size></data>{40}</toc></xar>",
            &["both 0+20", "both 2+20", "both 40+20"],
            true,
        ),
        (
            "a number given twice",
            "<xar><toc><data><offset>40</offset>{in 20}</data>{0}</toc></xar>",
            &["both 20+20", "both 0+20"],
            false,
        ),
        (
            "a length in the checksum of a member",
            "<xar><toc><data>{in 0}<archived-checksum><length>5</length></archived-checksum></data><data>{in 20}<extracted-checksum><length>5</length></extracted-checksum></data><data>{in 40}<unarchived-checksum><length>5</length></unarchived-checksum></data><data>{in 60}<other-checksum><length>5</length></other-checksum></data></toc></xar>",
            &[
                "reference 0+20",
                "debar 0+5",
                "reference 20+20",
                "debar 20+5",
                "reference 40+20",
                "debar 40+5",
                "both 60+5",
            ],
            false,
        ),
        (
            "encodings",
            "<xar><toc><data>{in 0}<encoding style=\"application/x-gzip\"/></data><data>{in 20}<encoding style=\"Application/X-GZIP\"/></data><data>{in 40}<encoding style=\"application/zlib\"/></data><data>{in 60}<encoding/></data><data>{in 80}<encoding style=\"application/x-lzma\"/></data></toc></xar>",
            &[
                "both 0+20 Zlib",
                "reference 20+20 Unknown",
                "debar 20+20 Zlib",
                "both 40+20 Unknown",
                "both 60+20",
                "both 80+20 LzmaAlone",
            ],
            false,
        ),
    ]);
}

#[test]
fn prefixes_checksums_and_the_place_of_a_member_are_told_apart() {
    check(&[
        (
            "a style of another namespace",
            "<xar xmlns:x=\"u\"><toc><data>{in 0}<encoding x:style=\"application/x-gzip\"/></data>{20}</toc></xar>",
            &["both 0+20", "both 20+20"],
            false,
        ),
        (
            "prefixes",
            "<xar xmlns:x=\"u\"><toc><x:data>{in 0}</x:data><y:data>{in 20}</y:data>{40}</toc></xar>",
            &["both 0+20", "debar 20+20", "both 40+20"],
            false,
        ),
        (
            "checksum and signature",
            "<xar><toc><checksum><offset>0</offset><size>20</size></checksum><signature><offset>20</offset><size>20</size></signature>{40}</toc></xar>",
            &["debar checksum 0+20", "debar checksum 20+20", "both 40+20"],
            false,
        ),
        (
            "a checksum without a place",
            "<xar><toc><checksum><offset>0</offset></checksum>{40}</toc></xar>",
            &["both 40+20"],
            true,
        ),
        ("no table", "<xar>{0}</xar>", &["debar 0+20"], false),
        (
            "a member before the table",
            "<xar>{0}<toc>{20}</toc></xar>",
            &["debar 0+20", "both 20+20"],
            false,
        ),
        (
            "an archive inside the table",
            "<xar><toc><xar></xar>{0}</toc></xar>",
            &["debar 0+20"],
            false,
        ),
        (
            "a member after the table",
            "<xar><toc>{0}</toc>{20}</xar>",
            &["both 0+20", "both 20+20"],
            false,
        ),
        (
            "a member after an empty archive element",
            "<xar><toc><xar/>{0}</toc></xar>",
            &["both 0+20"],
            false,
        ),
    ]);
}

#[test]
fn documents_before_the_table_are_read_whole() {
    check(&[
        (
            "a document",
            "<xar><subdoc>a document</subdoc>\n<toc>{0}</toc></xar>",
            &["reference <a document>", "both 0+20"],
            false,
        ),
        (
            "a document that touches the table",
            "<xar><subdoc>a document</subdoc><toc>{0}</toc></xar>",
            &["reference <a document>", "debar 0+20"],
            false,
        ),
        (
            "two documents that touch",
            "<xar><subdoc>a document</subdoc><subdoc>b document</subdoc>\n<toc>{0}</toc></xar>",
            &["reference <a document>", "debar <b document>", "both 0+20"],
            false,
        ),
        (
            "a document within a document",
            "<xar><subdoc>a <subdoc>b document</subdoc> c</subdoc>\n<toc>{0}</toc></xar>",
            &[
                "debar <a <subdoc>b document>",
                "reference <a <subdoc>b document</subdoc> c>",
                "both 0+20",
            ],
            false,
        ),
        (
            "a document of elements",
            "<xar><subdoc><a><b/><toc></toc></a></subdoc>\n<toc>{0}</toc></xar>",
            &["reference <<a><b/><toc></toc></a>>", "both 0+20"],
            false,
        ),
        (
            "an empty document",
            "<xar><subdoc/>\n<toc>{0}</toc></xar>",
            &["both 0+20"],
            false,
        ),
        (
            "an empty document that touches the table",
            "<xar><subdoc/><toc>{0}</toc></xar>",
            &["debar 0+20"],
            false,
        ),
        (
            "a document inside the table",
            "<xar><toc><subdoc>a document</subdoc>{0}</toc></xar>",
            &["debar <a document>", "both 0+20"],
            false,
        ),
        (
            "a document under a namespace",
            "<xar xmlns=\"u\"><subdoc>a document</subdoc>\n<toc>{0}</toc></xar>",
            &["reference nearly <a document>", "both 0+20"],
            false,
        ),
    ]);
}

#[test]
fn what_the_reference_would_not_have_read_is_found_by_debar_alone() {
    check(&[
        (
            "nine members open at once",
            "<xar><toc><data><data><data><data><data><data><data><data>{0}</data></data></data></data></data></data></data></data></toc></xar>",
            &["both 0+20"],
            true,
        ),
        (
            "eight members open at once",
            "<xar><toc><data><data><data><data><data><data><data>{0}</data></data></data></data></data></data></data></toc></xar>",
            &["both 0+20"],
            false,
        ),
        (
            "a document type that declares an entity",
            "<!DOCTYPE xar [<!ENTITY e \"text\">]><xar><toc>{0}</toc></xar>",
            &["debar 0+20"],
            false,
        ),
        (
            "a document type that declares an element",
            "<!DOCTYPE xar [<!ENTITY e \"<data/>\">]><xar><toc>{0}</toc></xar>",
            &["debar 0+20"],
            false,
        ),
        (
            "a document type that declares nothing",
            "<!DOCTYPE xar><xar><toc>{0}</toc></xar>",
            &["both 0+20"],
            false,
        ),
        (
            "a document under a document type",
            "<!DOCTYPE xar><xar><subdoc>a document</subdoc>\n<toc>{0}</toc></xar>",
            &["reference nearly <a document>", "both 0+20"],
            false,
        ),
        (
            "the word before the encoding twice",
            "<?xml version=\"1.0\" encoding encoding=\"UTF-8\"?><xar><toc>{0}</toc></xar>",
            &["debar 0+20"],
            false,
        ),
        (
            "a declaration that ends badly",
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"maybe\"?><xar><toc>{0}</toc></xar>",
            &["debar 0+20"],
            false,
        ),
        (
            "a version that is not read",
            "<?xml version=\"2.0\"?><xar><toc>{0}</toc></xar>",
            &["debar 0+20"],
            false,
        ),
        (
            "a fault near the start",
            "<xar><toc>{0}<&>{20}</toc></xar>",
            &["debar 0+20", "debar 20+20"],
            true,
        ),
        (
            "a fault far on",
            "<xar><toc>{0}{FAR}{20}<&>{40}</toc></xar>",
            &["both 0+20", "debar 20+20", "debar 40+20"],
            true,
        ),
        (
            "a fault far on inside a member",
            "<xar><toc>{0}<data>{in 20}{FAR}<&></data>{40}</toc></xar>",
            &["both 0+20", "reference 20+20", "debar 20+20", "debar 40+20"],
            true,
        ),
        (
            "a fault far on after a number",
            "<xar><toc>{0}<data><offset>20</offset><length>20</length><size>20{FAR}<&></size></data>{40}</toc></xar>",
            &["both 0+20", "debar 20+20", "debar 40+20"],
            true,
        ),
        (
            "a fault far on after a longer number",
            "<xar><toc>{0}<data>{in 20}<length>5</length>{FAR}<&></data>{40}</toc></xar>",
            &["both 0+20", "reference 20+5", "debar 20+5", "debar 40+20"],
            true,
        ),
    ]);
}

#[test]
fn a_table_that_is_cut_short_or_goes_on_is_read_up_to_there() {
    check(&[
        (
            "cut after a number",
            "<xar><toc>{0}{FAR}<data><offset>20</offset><length>20</length><size>20{FAR}",
            &["both 0+20", "debar 20+20"],
            true,
        ),
        (
            "cut in a number",
            "<xar><toc>{0}{FAR}<data><offset>20</offset><size>20</size><length>20",
            &["both 0+20", "debar 20+20"],
            true,
        ),
        (
            "cut after the end of a number",
            "<xar><toc>{0}{FAR}<data><offset>20</offset><size>20</size><length>20</length>",
            &["both 0+20", "debar 20+20"],
            true,
        ),
        (
            "cut in a second number",
            "<xar><toc>{0}{FAR}<data>{in 20}<length>5",
            &["both 0+20", "reference 20+20", "debar 20+5"],
            true,
        ),
        (
            "cut in a second number after a push",
            "<xar><toc>{0}{FAR}<data>{in 20}{FAR}<length>5",
            &["both 0+20", "reference 20+20", "debar 20+5"],
            true,
        ),
        (
            "cut after the end of a second number",
            "<xar><toc>{0}{FAR}<data>{in 20}{FAR}<length>5</length>",
            &["both 0+20", "reference 20+20", "debar 20+5"],
            true,
        ),
        (
            "cut in a member",
            "<xar><toc>{0}{FAR}<data>{in 20}",
            &["both 0+20", "debar 20+20"],
            true,
        ),
        (
            "cut after a member",
            "<xar><toc>{0}{FAR}{20}",
            &["both 0+20", "both 20+20"],
            true,
        ),
        (
            "bytes after the archive",
            "<xar><toc>{0}</toc></xar>zz",
            &["debar 0+20"],
            true,
        ),
        (
            "bytes after a long archive",
            "<xar><toc>{0}{FAR}</toc></xar>zz",
            &["both 0+20"],
            true,
        ),
        (
            "blanks after the archive",
            "<xar><toc>{0}</toc></xar>\n<!-- -->\n",
            &["both 0+20"],
            false,
        ),
    ]);
}
