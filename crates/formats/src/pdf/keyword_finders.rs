use std::sync::OnceLock;

use memchr::memmem::Finder;

const KEYWORDS_SOUGHT: [&[u8]; 33] = [
    b"endstream",
    b"endobj",
    b"obj",
    b"stream",
    b"/Length",
    b"/Encrypt",
    b"%PDF-",
    b"/XRef",
    b"trailer",
    b"/Type/ObjStm",
    b"/First",
    b"/N",
    b"/JavaScript",
    b"/JS",
    b"%%EOF",
    b">",
    b"~>",
    b"/EncryptMetadata",
    b"/ID",
    b"/Standard",
    b"/R",
    b"/P",
    b"/O",
    b"/U",
    b"/OE",
    b"/UE",
    b"/CF",
    b"/CFM",
    b"/StmF",
    b"/StrF",
    b"/EFF",
    b"Identity",
    b"false",
];

static FINDERS_OF_THE_KEYWORDS: [OnceLock<Finder<'static>>; KEYWORDS_SOUGHT.len()] =
    [const { OnceLock::new() }; KEYWORDS_SOUGHT.len()];

pub fn finder_of(needle: &[u8]) -> Option<&'static Finder<'static>> {
    KEYWORDS_SOUGHT
        .iter()
        .zip(&FINDERS_OF_THE_KEYWORDS)
        .find(|(keyword, _)| **keyword == needle)
        .map(|(keyword, finder)| finder.get_or_init(|| Finder::new(*keyword)))
}
