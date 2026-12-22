#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

use std::alloc::System;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, HTML_PAGES, ModuleContext, ModuleOutput, Object, PartOutcome,
    ProducedBytesHeld, Production, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const SCRIPT_BYTES: usize = 4 * 1024 * 1024;
const BESIDE_THE_SCRIPT: usize = 512 * 1024;
const MOST_DECODED: u64 = 1024 * 1024;
const MOST_TIMES_THE_SCRIPT: usize = 6;

type Outcome = Result<(), Box<dyn std::error::Error>>;

struct CountingOnly;

struct Counted(u64);

impl ByteStore for CountingOnly {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Counted(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Counted {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self.0.saturating_add(bytes.length());
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: 0,
        })
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(OfLength(self.0))
    }
}

struct OfLength(u64);

impl ObjectBytes for OfLength {
    fn length(&self) -> u64 {
        self.0
    }

    fn read_at(&self, _offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        into.fill(0);
        Ok(())
    }
}

fn context(held: &ProducedBytesHeld, last_part: Option<PartOutcome>) -> ModuleContext<'_> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: 0,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: Some(MOST_DECODED),
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            largest_decoder_history: 0,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Html,
            text_normalised_in_pieces_of: None,
        },
        last_part,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&CountingOnly)
}

fn every_view_is_pulled(page: &[u8]) -> Outcome {
    let held = ProducedBytesHeld::default();
    let page = Object::borrowed(&page, WorkMeter::unlimited());
    let mut views = HTML_PAGES.open(page, &mut context(&held, None))?;
    let mut last_part = None;
    while let Some(output) = views.next(&mut context(&held, last_part))? {
        if let ModuleOutput::Part(_) = output {
            last_part = Some(PartOutcome::Scanned);
        }
    }
    Ok(())
}

fn a_script_holds_a_small_multiple_of_its_size(script: &[u8]) -> Outcome {
    let page = [b"<html><script>", script, b"</script></html>"].concat();
    let before = ALLOCATOR.allocated();
    every_view_is_pulled(&page)?;
    let most = ALLOCATOR.max_allocated().saturating_sub(before);
    assert!(
        most <= MOST_TIMES_THE_SCRIPT * script.len() + BESIDE_THE_SCRIPT,
        "{most} bytes held at once for a script of {} bytes",
        script.len()
    );
    Ok(())
}

fn repeated(unit: &str) -> Vec<u8> {
    unit.as_bytes()
        .iter()
        .copied()
        .cycle()
        .take(SCRIPT_BYTES)
        .collect()
}

fn numbered(unit: impl Fn(usize) -> String) -> Vec<u8> {
    let mut script = String::new();
    let mut number = 0;
    while script.len() < SCRIPT_BYTES {
        script.push_str(&unit(number));
        number += 1;
    }
    script.into_bytes()
}

#[test]
fn a_script_of_one_name_again_and_again_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("a;"))
}

#[test]
fn a_script_of_punctuation_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("([;"))
}

#[test]
fn a_script_of_distinct_names_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&numbered(|n| format!("{n:x}z;")))?;
    a_script_holds_a_small_multiple_of_its_size(&numbered(|n| format!("a{n:x} ")))
}

#[test]
fn a_script_of_distinct_variables_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&numbered(|n| format!("var a{n:x};")))
}

#[test]
fn a_script_of_nested_functions_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("function(a){"))
}

#[test]
fn a_script_of_functions_side_by_side_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("function a(b){b}"))
}

#[test]
fn a_script_of_joined_strings_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("a=\"b\"+\"c\";"))
}

#[test]
fn a_script_of_escaped_strings_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("unescape(\"%41%42\");"))
}

#[test]
fn a_script_of_evaluated_strings_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("eval(\"a;b;c;d\");"))
}

#[test]
fn a_script_of_one_long_unclosed_string_holds_a_small_multiple_of_it() -> Outcome {
    let mut script = repeated("a");
    if let Some(quote) = script.first_mut() {
        *quote = b'"';
    }
    a_script_holds_a_small_multiple_of_its_size(&script)
}

#[test]
fn a_script_of_one_long_string_holds_a_small_multiple_of_it() -> Outcome {
    let mut script = repeated("a");
    if let Some(quote) = script.first_mut() {
        *quote = b'"';
    }
    if let Some(quote) = script.last_mut() {
        *quote = b'"';
    }
    a_script_holds_a_small_multiple_of_its_size(&script)
}

#[test]
fn a_packed_script_whose_words_outgrow_it_holds_a_small_multiple_of_it() -> Outcome {
    let packed = "0 ".repeat(SCRIPT_BYTES / 4);
    let word = "x".repeat(SCRIPT_BYTES / 2);
    a_script_holds_a_small_multiple_of_its_size(
        format!(
            "eval(function(p,a,c,k,e,d){{return p}}('{packed}',9,1,'{word}'.split('|'),0,{{}}));"
        )
        .as_bytes(),
    )
}

#[test]
fn a_script_of_numbers_holds_a_small_multiple_of_it() -> Outcome {
    a_script_holds_a_small_multiple_of_its_size(&repeated("1.5,2e9,0x7;"))
}
