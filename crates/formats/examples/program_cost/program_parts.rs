#[path = "../../tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_image::{
    Argument, ContentKinds, ContentScannedAs, Fact, FactField, FactRegion, HookRules, HostAnswers,
    HostWord, Indicator, NameClasses, Operand, PointerNumbering, ProgramBody, ProgramFunction,
    ProgramGlobals, ProgramKind, ProgramRules, SectionRecord, SignatureProgram, Width,
};
use x86_instruction_form::form;

pub const GLOBALS: i32 = 7;
const FACTS: i32 = 5;
const CONTENT_KINDS_FROM: u32 = 500;
const CONTENT_KINDS_UP_TO: u32 = 588;
const LARGEST_FRAME: u32 = 65_535;
const MOST_ACTIVE_FRAMES: u32 = 10_001;

pub fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules {
            content_kinds: ContentKinds {
                by_ascending_number: (CONTENT_KINDS_FROM..CONTENT_KINDS_UP_TO)
                    .map(|number| (number, ContentScannedAs::WhatItIsRecognisedAs))
                    .collect(),
                last_number: CONTENT_KINDS_UP_TO,
            },
            host_description: vec![0; 12],
            host_answers: HostAnswers {
                host_words: [0, 4, 8]
                    .into_iter()
                    .map(|offset| HostWord {
                        offset,
                        fields: vec![0xff00_0000, 0x00f0_0000, 0x000f_0000, 0xff00, 0xff],
                    })
                    .collect(),
                ..HostAnswers::default()
            },
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: vec![FactRegion {
            number: FACTS,
            bytes: 4,
            fields: vec![FactField {
                fact: Fact::ObjectLength,
                offset: 0,
                width: Width::Word,
                count: 1,
                absent: 0,
            }],
        }],
        section_record: SectionRecord::default(),
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: MOST_ACTIVE_FRAMES,
        largest_frame: LARGEST_FRAME,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

pub fn program(globals: ProgramGlobals, functions: Vec<ProgramFunction>) -> SignatureProgram {
    SignatureProgram {
        identifier: "program-cost".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody { globals, functions }),
    }
}

pub fn no_globals() -> ProgramGlobals {
    ProgramGlobals {
        length: 0,
        spans: Vec::new(),
    }
}

pub fn word_argument(value: Operand, to: u32) -> Argument {
    Argument {
        value,
        width: Width::Word,
        to,
    }
}
