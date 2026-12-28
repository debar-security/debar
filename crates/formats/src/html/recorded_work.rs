#![allow(clippy::unwrap_used)]

use std::cell::Cell;

use debar_matching::{PageStep, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use super::{
    Normalising, Object, PageReading, Reread, ScriptBounds, ScriptsOfThePage, UnpackingBound, View,
    produce_a_view,
};
use crate::byte_store::ProducedInMemory;
use crate::context::{CharacterReferences, ContentBeingScanned};
use crate::held_bytes::BoundedMemory;
use crate::html::page_chunks::PageInChunks;
use crate::html::tag_arguments::ScriptTagMemory;

const PACKED: &str = "function x(p,a,c,k,e,d){}";

struct Shape {
    name: &'static str,
    page: fn() -> String,
    units: u64,
}

fn scripted(text: &str) -> String {
    format!("<html><script>{text}</script>")
}

fn numbered(count: usize, unit: impl Fn(usize) -> String) -> String {
    (0..count).map(unit).collect()
}

const SHAPES: &[Shape] = &[
    Shape {
        name: "text",
        page: || format!("<html>{}", "words and more ".repeat(2_000)),
        units: 177_786,
    },
    Shape {
        name: "tags with arguments and references",
        page: || format!("<html>{}", "<a b='c' d>&amp;&#65;&#8364;</a>".repeat(400)),
        units: 465_556,
    },
    Shape {
        name: "zeros after a chunk one byte short",
        page: || format!("<html> {}{}", "a".repeat(8_183), "\0".repeat(60_000)),
        units: 359_864,
    },
    Shape {
        name: "data files",
        page: || format!("<html>{}", "<a b='data:x;base64,QUJD'>".repeat(300)),
        units: 448_088,
    },
    Shape {
        name: "small scripts",
        page: || format!("<html>{}", "<script>a</script>".repeat(300)),
        units: 413_330,
    },
    Shape {
        name: "names declared in functions inside one another",
        page: || {
            let declared = numbered(300, |at| format!("var n{at};function f{at}(g){{n{at};"));
            scripted(&format!("{declared}{}", "}".repeat(300)))
        },
        units: 255_468,
    },
    Shape {
        name: "numbers, strings and operators",
        page: || scripted(&"1.5;27;'a'+'b';c>>>=d;".repeat(500)),
        units: 412_998,
    },
    Shape {
        name: "escaped text",
        page: || scripted(&"unescape('%41%u0042 text');".repeat(400)),
        units: 177_654,
    },
    Shape {
        name: "decoding calls among ordinary code",
        page: || {
            let code = "a(b);c=d;".repeat(120);
            scripted(&format!("{code}eval('e=1;f()');dF('%61%620');").repeat(12))
        },
        units: 716_291,
    },
    Shape {
        name: "a packed function called many times",
        page: || {
            scripted(&format!(
                "{PACKED};{}",
                "x('0 1',9,1,'a|b',0,0);".repeat(500)
            ))
        },
        units: 489_218,
    },
    Shape {
        name: "packed functions without a call",
        page: || {
            scripted(&numbered(300, |at| {
                format!("function x{at}(p,a,c,k,e,d){{}}")
            }))
        },
        units: 352_408,
    },
    Shape {
        name: "a packed function called far away",
        page: || {
            scripted(&format!(
                "{PACKED}{}x('0 1',9,1,'a|b',0,0);",
                "a+b;".repeat(3_000)
            ))
        },
        units: 853_954,
    },
    Shape {
        name: "words packed among many separators",
        page: || {
            let words = "|".repeat(5_000);
            scripted(&format!(
                "{PACKED}x('{}',62,1,'{words}',0,0);",
                "47 ".repeat(1_000)
            ))
        },
        units: 372_964,
    },
    Shape {
        name: "packed code decoded into many tokens",
        page: || {
            let word = "g(1,h);".repeat(60);
            let packed = format!("eval({PACKED}('{}',9,1,'{word}',0,0));", "0 ".repeat(40));
            scripted(&format!("{}{packed}", "a=b;".repeat(500)).repeat(3))
        },
        units: 371_578,
    },
];

struct CountingReads {
    bytes: Vec<u8>,
    reads: Cell<u64>,
}

impl ObjectBytes for CountingReads {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes.as_slice())
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.reads.set(self.reads.get().saturating_add(1));
        self.bytes.as_slice().read_at(offset, into)
    }
}

fn scripts_normalised() -> PageReading {
    PageReading {
        references: CharacterReferences::NamedAndNumeric,
        script_tags: ScriptTagMemory::within(&BoundedMemory::default()),
        content: ContentBeingScanned::Required,
        scripts: ScriptsOfThePage::Normalised {
            bounds: ScriptBounds::default(),
            unpacking: UnpackingBound::NONE,
        },
        _room_lent_to_scripts: None,
    }
}

fn scripts_passed_over() -> PageReading {
    PageReading::passing_over_scripts(
        CharacterReferences::NamedAndNumeric,
        ContentBeingScanned::Required,
    )
}

fn units_and_reads_to_make_every_view(page: &str) -> (u64, u64) {
    let counting = CountingReads {
        bytes: page.as_bytes().to_vec(),
        reads: Cell::new(0),
    };
    let work = WorkMeter::unlimited();
    let object = Object::borrowed(&counting, work.clone());
    for (view, normalising, scripts) in [
        (
            View::WithoutComments,
            Normalising::First {
                hold_without_tags: true,
            },
            scripts_normalised(),
        ),
        (View::WithoutTags, Normalising::Again, scripts_passed_over()),
        (View::Scripts, Normalising::Again, scripts_normalised()),
    ] {
        let mut production = ProducedInMemory::default();
        produce_a_view(
            &object,
            view,
            normalising,
            &scripts,
            &mut production,
            u64::MAX,
            &|_| None,
        )
        .unwrap();
    }

    let mut chunks = PageInChunks::new(object, &scripts_passed_over());
    while chunks.normalise_a_chunk(Reread::No).unwrap() {
        chunks.data_uri_files().let_go();
    }
    (work.spent(), counting.reads.get())
}

#[test]
fn every_step_of_making_a_pages_views_is_charged_as_recorded() {
    let measured: Vec<(&str, u64)> = SHAPES
        .iter()
        .map(|shape| {
            let (units, _) = units_and_reads_to_make_every_view(&(shape.page)());
            (shape.name, units)
        })
        .collect();
    let recorded: Vec<(&str, u64)> = SHAPES
        .iter()
        .map(|shape| (shape.name, shape.units))
        .collect();
    assert_eq!(measured, recorded);
}

#[test]
fn a_page_is_read_in_few_reads_each_of_them_charged() {
    const PASSES: u64 = 4;
    const BYTES_FOR_EACH_READ: usize = 1_024;
    const UNITS_IN_INSTRUCTIONS: u64 = 35;
    for page in [
        format!("<html> {}{}", "a".repeat(8_183), "\0".repeat(400_000)),
        format!("<html> {}", "a\0".repeat(200_000)),
        format!("<html> {}", "\0".repeat(400_000)),
        format!("<html> {}", "a".repeat(400_000)),
        format!(
            "<html> {}",
            format!("{}{}", "a".repeat(8_190), "\0".repeat(3)).repeat(50)
        ),
    ] {
        let (units, reads) = units_and_reads_to_make_every_view(&page);
        let few = u64::try_from(page.len() / BYTES_FOR_EACH_READ).unwrap() * PASSES;
        assert!(reads <= few, "{reads} reads, {few} at most");
        assert!(
            units * UNITS_IN_INSTRUCTIONS >= PageStep::PageRead.instructions(1) * reads,
            "{reads} reads charged as {units} units"
        );
    }
}
