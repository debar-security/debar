#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

use std::alloc::System;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, HTML_PAGES, Limit, ModuleContext, ModuleOutput, Object, Part,
    PartOutcome, PartRole, ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const SCRIPT_BYTES: usize = 1024 * 1024;
const BESIDE_THE_SCRIPT: usize = 512 * 1024;
const FINEST_BOUND_TRIED: u64 = 256 * 1024;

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

fn context(
    held: &ProducedBytesHeld,
    most_held: Option<u64>,
    last_part: Option<PartOutcome>,
) -> ModuleContext<'_> {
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
            most_decoded_script_bytes: None,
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
    .holding_a_script_within(most_held)
}

fn a_script_is_left_out(
    page: &[u8],
    most_held: Option<u64>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let held = ProducedBytesHeld::default();
    let page = Object::borrowed(&page, WorkMeter::unlimited());
    let mut left_out = false;
    let mut opening = context(&held, most_held, None);
    let mut views = HTML_PAGES.open(page, &mut opening)?;
    let mut last_part = None;
    loop {
        let mut pulling = context(&held, most_held, last_part);
        let output = views.next(&mut pulling)?;
        left_out |= pulling
            .into_refusals()
            .iter()
            .any(|reached| matches!(reached, Reached::Silently(Limit::ScriptMemory)));
        match output {
            Some(ModuleOutput::Part(_)) => last_part = Some(PartOutcome::Scanned),
            Some(_) => {}
            None => return Ok(left_out),
        }
    }
}

fn a_script_holds_no_more_than_the_least_bound_that_admits_it(script: &[u8]) -> Outcome {
    let page = [b"<html><script>", script, b"</script></html>"].concat();
    let mut refused = 0;
    let mut admitted = FINEST_BOUND_TRIED;
    while a_script_is_left_out(&page, Some(admitted))? {
        refused = admitted;
        admitted *= 2;
    }
    while admitted - refused > FINEST_BOUND_TRIED {
        let middle = refused + (admitted - refused) / 2;
        if a_script_is_left_out(&page, Some(middle))? {
            refused = middle;
        } else {
            admitted = middle;
        }
    }
    let before = ALLOCATOR.allocated();
    assert!(!a_script_is_left_out(&page, None)?);
    let most = ALLOCATOR.max_allocated().saturating_sub(before);
    assert!(
        most <= usize::try_from(admitted)? + BESIDE_THE_SCRIPT,
        "{most} bytes held at once for a script admitted at {admitted}"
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
fn a_script_of_one_name_again_and_again_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("a;"))
}

#[test]
fn a_script_of_punctuation_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("([;"))
}

#[test]
fn a_script_of_distinct_names_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&numbered(|n| format!("{n:x}z;")))?;
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&numbered(|n| format!("a{n:x} ")))
}

#[test]
fn a_script_of_distinct_variables_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&numbered(|n| {
        format!("var a{n:x};")
    }))
}

#[test]
fn a_script_of_nested_functions_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("function(a){"))
}

#[test]
fn a_script_of_functions_side_by_side_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("function a(b){b}"))
}

#[test]
fn a_script_of_joined_strings_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("a=\"b\"+\"c\";"))
}

#[test]
fn a_script_of_escaped_strings_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("unescape(\"%41%42\");"))
}

#[test]
fn a_script_of_evaluated_strings_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("eval(\"a;b;c;d\");"))
}

#[test]
fn a_script_of_one_long_unclosed_string_holds_what_admits_it() -> Outcome {
    let mut script = repeated("a");
    if let Some(quote) = script.first_mut() {
        *quote = b'"';
    }
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&script)
}

#[test]
fn a_script_of_one_long_string_holds_what_admits_it() -> Outcome {
    let mut script = repeated("a");
    if let Some(quote) = script.first_mut() {
        *quote = b'"';
    }
    if let Some(quote) = script.last_mut() {
        *quote = b'"';
    }
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&script)
}

#[test]
fn a_script_of_numbers_holds_what_admits_it() -> Outcome {
    a_script_holds_no_more_than_the_least_bound_that_admits_it(&repeated("1.5,2e9,0x7;"))
}

#[test]
fn a_script_after_a_data_uri_is_not_held_while_the_data_uris_are_walked() -> Outcome {
    let page = [
        b"<html><img src=\"data:;base64,QUJD\"><script>".as_slice(),
        &repeated("a;"),
        b"</script></html>",
    ]
    .concat();
    let page = page.as_slice();
    let held = ProducedBytesHeld::default();
    let mut views = HTML_PAGES.open(
        Object::borrowed(&page, WorkMeter::unlimited()),
        &mut context(&held, None, None),
    )?;
    let mut last_part = None;
    loop {
        match views.next(&mut context(&held, None, last_part))? {
            Some(ModuleOutput::Part(Part {
                role: PartRole::NormalisedChild,
                ..
            })) => break,
            Some(ModuleOutput::Part(_)) => last_part = Some(PartOutcome::Scanned),
            Some(_) => {}
            None => return Err("the page's data URI was not walked".into()),
        }
    }
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(BESIDE_THE_SCRIPT))
        .map_err(|()| "the limit is below what is held")?;
    let after_the_data_uri = views.next(&mut context(&held, None, Some(PartOutcome::Scanned)));
    ALLOCATOR
        .set_limit(usize::MAX)
        .map_err(|()| "the limit is below what is held")?;
    assert!(after_the_data_uri?.is_none());
    Ok(())
}
