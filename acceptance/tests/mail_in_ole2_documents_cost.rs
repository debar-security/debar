#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use acceptance::ole2_document::{Node, ole2_document};
use base64ct::{Base64, Encoding as _};
use work_cost::{Shape, each_costs_what_it_is_charged_at_doubling_sizes};

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

const FILE_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:46726f6d20:MBox:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const BYTES: usize = 64 * 1024;
const HEADED: &str = "From: a@b.c\nSubject: s\nMIME-Version: 1.0\n";
const NUMBER: &str = "NUMBER";
const BASE64_BODY_LINE_BYTES: usize = 57;

fn numbered(text: &str, count: usize) -> String {
    (0..count).fold(String::new(), |mut all, number| {
        all.push_str(&text.replace(NUMBER, &format!("{number:06}")));
        all
    })
}

fn mail(headers: &str, repeated: &str, bytes: usize) -> String {
    let once = numbered(repeated, 1).len();
    [HEADED, headers, &numbered(repeated, bytes.div_ceil(once))].concat()
}

fn in_a_document(mail: &str) -> Vec<u8> {
    ole2_document(&[Node::stream("Mail", mail.as_bytes())])
}

fn in_a_document_with(named: &'static str, headers: &str, repeated: &str) -> Shape {
    let (headers, repeated) = (headers.to_owned(), repeated.to_owned());
    Shape::new(named, BYTES, move |bytes| {
        in_a_document(&mail(&headers, &repeated, bytes))
    })
    .mostly_small_objects()
}

fn in_parts(named: &'static str, part: &str) -> Shape {
    in_a_document_with(
        named,
        "Content-Type: multipart/mixed; boundary=b\n\n",
        &format!("--b\n{part}\n"),
    )
}

fn text_before_encoded_blocks(bytes: usize) -> Vec<u8> {
    let blocks = "begin 644 a\n#86)C\n`\nend\n";
    let mail = [
        &mail("\n", "words\n", bytes / 2),
        &blocks.repeat(bytes / 2 / blocks.len()),
    ]
    .map(String::as_str)
    .concat();
    in_a_document(&mail)
}

fn a_message_of_parts_inside_two_documents(bytes: usize) -> Vec<u8> {
    let inner = in_a_document(&mail(
        "Content-Type: multipart/mixed; boundary=b\n\n",
        "--b\nContent-Type: message/rfc822\n\nFrom: NUMBER\n\nw\n",
        bytes,
    ));
    ole2_document(&[Node::stream("Document", &inner)])
}

#[test]
fn mail_in_an_ole2_document_costs_what_it_is_charged_and_twice_as_much_at_twice_the_size() {
    let encoded_line = Base64::encode_string(&[b'a'; BASE64_BODY_LINE_BYTES]);
    let sixty_sections = numbered(
        "Content-Type: multipart/mixed; boundary=bNUMBER

--bNUMBER
",
        60,
    );
    let many_boundaries = numbered("; boundary=bNUMBER", 400);
    let shapes = [
        in_parts(
            "small attached files",
            "Content-Type: a/b; name=nNUMBER\n\nxNUMBER",
        ),
        in_parts(
            "attached messages",
            "Content-Type: message/rfc822\n\nFrom: NUMBER\n\nw",
        ),
        in_parts(
            "small base64 parts",
            "Content-Transfer-Encoding: base64\n\nQUJDREVGR0g=",
        ),
        in_parts(
            "small quoted-printable parts",
            "Content-Transfer-Encoding: quoted-printable\n\n=41NUMBER=\nc",
        ),
        in_parts(
            "base64 parts of a kilobyte",
            &format!(
                "Content-Transfer-Encoding: base64\n\n{}",
                format!("{encoded_line}\n").repeat(18)
            ),
        ),
        in_a_document_with(
            "sections one inside another",
            "",
            "Content-Type: multipart/mixed; boundary=bNUMBER\n\n--bNUMBER\n",
        ),
        in_a_document_with(
            "parts inside sixty sections",
            &sixty_sections,
            "x\n--b000059\n\n",
        ),
        in_a_document_with(
            "parts under many boundaries",
            &format!("Content-Type: multipart/mixed{many_boundaries}\n\n"),
            "--b000007\n\nx\n",
        ),
        in_a_document_with(
            "one long folded header",
            "X-Long: a",
            "\n and one more folded line",
        ),
        in_a_document_with("many headers", "", "X-NUMBER: a value\n"),
        in_a_document_with("empty lines", "\n", "\n"),
        in_a_document_with(
            "lines of text",
            "\n",
            "An ordinary line of words of a message.\n",
        ),
        in_a_document_with(
            "one base64 body",
            "Content-Transfer-Encoding: base64\n\n",
            &format!("{encoded_line}\n"),
        ),
        in_a_document_with(
            "one quoted-printable body",
            "Content-Transfer-Encoding: quoted-printable\n\n",
            "words=20and=3D more=\n",
        ),
        in_a_document_with("uuencoded blocks", "\n", "begin 644 a\n#86)C\n`\nend\n"),
        in_a_document_with("yEnc blocks", "\n", "=ybegin a\nkkkkkkkkkk\n=yend\n"),
        Shape::new(
            "text before uuencoded blocks",
            BYTES,
            text_before_encoded_blocks,
        )
        .mostly_small_objects(),
        Shape::new(
            "a document in a document",
            BYTES,
            a_message_of_parts_inside_two_documents,
        )
        .mostly_small_objects(),
    ];
    each_costs_what_it_is_charged_at_doubling_sizes(
        "mail-in-ole2-documents-cost",
        FILE_TYPES,
        &shapes,
    );
}
