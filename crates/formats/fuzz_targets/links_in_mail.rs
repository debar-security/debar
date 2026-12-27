#![forbid(unsafe_code)]
#![no_main]

use std::sync::OnceLock;

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_formats::{
    BoundedMemory, CharacterReferences, ContentBeingScanned, SoughtInAText, text_read_as_a_page,
};
use debar_image::{Image, ImageBuilder};
use debar_matching::{LinkRules, WorkMeter};

const LONGEST_ADDRESS_HELD: usize = 1024;
const LARGEST_TEXT_CHECKED: usize = 100 * 1024;
const WORK_FOR_A_BYTE: u64 = 200_000;
const WORK_FOR_ANY_TEXT: u64 = 10_000_000;
const MONITORED: &[u8] =
    b"H:bank.com\nH:shop.co.uk\nH:a b.com\nR:.+\\.lure\\.net([/?].*)?:.+\\.shown\\.org\n\
S1:F:ca978112ca1bbdcafac231b39a23dc4da786eff8147c4f72b9807785afee48bb\n";
const ALLOWED: &[u8] =
    b"M:mailer.net:www.bank.com\nX:.+\\.fine\\.com([/?].*)?:.+\\.bank\\.com([/?].*)?\n";

#[expect(clippy::unwrap_used)]
fn compiled_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let files = [("own.pdb", MONITORED), ("own.wdb", ALLOWED)]
            .map(|(name, contents)| DatabaseFile { name, contents });
        let mut builder = ImageBuilder::new();
        compile(&files, &mut builder).unwrap();
        builder.finish().unwrap()
    })
}

#[expect(clippy::unwrap_used)]
fn check_the_links_in(text: &[u8]) -> u64 {
    let image = Image::open(compiled_image()).unwrap();
    let work = WorkMeter::unlimited();
    let rules = LinkRules::of(&image, &work).unwrap();
    let read = text_read_as_a_page(
        text.to_vec(),
        SoughtInAText::StyleImagesAndLinks,
        CharacterReferences::NamedAndNumeric,
        ContentBeingScanned::Extra,
        &work,
        &BoundedMemory::bounded_by(None),
    )
    .unwrap();
    assert!(read.style_had_room());
    for link in read.links {
        assert!(link.goes_to.len() <= LONGEST_ADDRESS_HELD);
        assert!(link.shows.len() <= LONGEST_ADDRESS_HELD + 1);
        rules.finding_in(&link, &work).unwrap();
    }
    work.spent()
}

fn fuzzed(data: &[u8]) {
    let Some((repeated, piece)) = data.split_first() else {
        return;
    };
    let times = if repeated & 1 == 1 {
        LARGEST_TEXT_CHECKED.checked_div(piece.len()).unwrap_or(0)
    } else {
        1
    };
    let text = piece.repeat(times);
    let spent = check_the_links_in(&text);
    let length = u64::try_from(text.len()).unwrap_or(u64::MAX);
    assert!(
        spent
            <= length
                .saturating_mul(WORK_FOR_A_BYTE)
                .saturating_add(WORK_FOR_ANY_TEXT)
    );
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
