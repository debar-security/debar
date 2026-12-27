pub const TRIGGERED: u64 = 256;
pub const PDF_HOOK: u64 = 258;
pub const ELF_HOOK: u64 = 261;
pub const START_UP: u64 = 1;
pub const METADATA_HOOK: u64 = 260;

pub struct Unbuilt {
    pub number: u64,
    pub needs: &'static str,
}

pub const A_CALL_NOT_BUILT_YET: Unbuilt = Unbuilt {
    number: 24,
    needs: "the call hashset_new",
};

pub const A_CALL_NO_DEBAR_KNOWS: Unbuilt = Unbuilt {
    number: 200,
    needs: "calls up to number 200, where this Debar knows 107",
};

pub const PLACES_NOT_BUILT_YET: [Unbuilt; 1] = [Unbuilt {
    number: PDF_HOOK,
    needs: "running programs on PDF documents",
}];

const FIRST_LEVEL_WITH_PROGRAMS: u64 = 51;
const LEVEL_LATER_THAN_DEBARS: u64 = 1_000;
const HIGHEST_CALL_OF_THE_FORMAT: u64 = 107;
const TYPES_BUILT_IN: u64 = 5;
const FIRST_DEFINED_TYPE: u64 = 69;
const FUNCTION_TYPE: u64 = 1;
const COPY: u64 = 34;
const JUMP: u64 = 18;
const RETURN: u64 = 19;
const I32: u64 = 32;
const RESULT_THAT_STOPS: u64 = 0x000c_ea5e;
const ARRAY_TYPE: u64 = 4;
const BYTE: u64 = 8;
const POINTER_TO_BYTES: u64 = 65;
const NO_TYPE: u64 = 0;
const CALL_THE_SCANNER: u64 = 33;
const NAME_A_DETECTION: u64 = 5;
const TURN_PROGRAMS_OFF: u64 = 73;

fn number(value: u64) -> String {
    let mut nibbles = String::new();
    let mut rest = value;
    while rest > 0 {
        nibbles.push(char::from(b'`' | u8::try_from(rest & 0xf).unwrap()));
        rest = rest.wrapping_shr(4);
    }
    format!(
        "{}{nibbles}",
        char::from(b'`' | u8::try_from(nibbles.len()).unwrap())
    )
}

fn fixed(value: u64, width: u32) -> String {
    (0..width)
        .map(|index| {
            char::from(
                b'`' | u8::try_from(value.wrapping_shr(index.wrapping_mul(4)) & 0xf).unwrap(),
            )
        })
        .collect()
}

fn constant(value: u64, bytes: u64) -> String {
    let mut marked = number(value).into_bytes();
    marked[0] &= !0x20;
    format!("{}{}", String::from_utf8(marked).unwrap(), fixed(bytes, 1))
}

fn empty_string() -> String {
    format!("|{}", number(0))
}

fn header(kind: u64, from_level: u64, types: u64) -> String {
    [
        "ClamBC".to_owned(),
        number(7),
        number(0),
        empty_string(),
        number(0),
        number(kind),
        number(from_level),
        number(0),
        number(0),
        empty_string(),
        number(types.wrapping_add(TYPES_BUILT_IN)),
        number(1),
        number(0x53e5_493e_9f3d_1c30),
        fixed(42, 2),
        ":4096".to_owned(),
    ]
    .concat()
}

fn returning(value: u64) -> String {
    format!(
        "BT{}{}{}E",
        fixed(RETURN, 2),
        number(I32),
        constant(value, 4)
    )
}

fn text(lines: &[String]) -> String {
    lines.join("\n") + "\n"
}

pub fn that_stops_what_runs_it(kind: u64, trigger: &str, call: Option<&Unbuilt>) -> String {
    stopping_what_runs_it(kind, FIRST_LEVEL_WITH_PROGRAMS, trigger, call)
}

pub fn using_a_call_not_built_yet(trigger: &str) -> String {
    that_stops_what_runs_it(TRIGGERED, trigger, Some(&A_CALL_NOT_BUILT_YET))
}

pub fn using_a_call_no_debar_knows(trigger: &str) -> String {
    that_stops_what_runs_it(TRIGGERED, trigger, Some(&A_CALL_NO_DEBAR_KNOWS))
}

pub fn for_a_later_functionality_level(trigger: &str) -> String {
    stopping_what_runs_it(
        TRIGGERED,
        LEVEL_LATER_THAN_DEBARS,
        trigger,
        Some(&A_CALL_NO_DEBAR_KNOWS),
    )
}

fn stopping_what_runs_it(
    kind: u64,
    from_level: u64,
    trigger: &str,
    call: Option<&Unbuilt>,
) -> String {
    let (types, calls) = match call {
        None => (String::new(), format!("{}{}", number(0), number(0))),
        Some(call) => (
            format!("{}{}{}", fixed(FUNCTION_TYPE, 1), number(1), number(I32)),
            [
                number(HIGHEST_CALL_OF_THE_FORMAT.max(call.number)),
                number(1),
                number(call.number),
                number(FIRST_DEFINED_TYPE),
                empty_string(),
            ]
            .concat(),
        ),
    };
    text(&[
        header(kind, from_level, u64::from(call.is_some())),
        trigger.to_owned(),
        format!("T{}{types}", fixed(FIRST_DEFINED_TYPE, 2)),
        format!("E{calls}"),
        format!("G{}{}", number(0), number(0)),
        format!(
            "A{}{}L{}F{}{}",
            fixed(0, 1),
            number(I32),
            number(0),
            number(1),
            number(1)
        ),
        returning(RESULT_THAT_STOPS),
        "S source".to_owned(),
    ])
}

pub fn that_names(kind: u64, trigger: &str, name: &str) -> String {
    giving_a_text_to(kind, trigger, NAME_A_DETECTION, name, &[])
}

pub fn that_turns_every_program_off(kind: u64, trigger: &str) -> String {
    giving_a_text_to(kind, trigger, TURN_PROGRAMS_OFF, "why", &[1])
}

fn giving_a_text_to(
    kind: u64,
    trigger: &str,
    call: u64,
    given: &str,
    further_numbers: &[u64],
) -> String {
    let held = u64::try_from(given.len()).unwrap();
    let shape = [I32, POINTER_TO_BYTES, I32]
        .into_iter()
        .chain(further_numbers.iter().map(|_| I32));
    let array_type = FIRST_DEFINED_TYPE.wrapping_add(1);
    let function_type = [
        fixed(FUNCTION_TYPE, 1),
        number(u64::try_from(shape.clone().count()).unwrap()),
        shape.map(number).collect(),
    ]
    .concat();
    let bare = |value| {
        let constant = constant(value, 0);
        constant
            .chars()
            .take(constant.len().wrapping_sub(1))
            .collect::<String>()
    };
    let text_bytes: String = given.bytes().map(|byte| bare(u64::from(byte))).collect();
    let numbers: String = [held]
        .iter()
        .chain(further_numbers)
        .map(|value| constant(*value, 4))
        .collect();
    text(&[
        header(kind, FIRST_LEVEL_WITH_PROGRAMS, 2),
        trigger.to_owned(),
        [
            "T".to_owned(),
            fixed(FIRST_DEFINED_TYPE, 2),
            function_type,
            fixed(ARRAY_TYPE, 1),
            number(held),
            number(BYTE),
        ]
        .concat(),
        [
            "E".to_owned(),
            number(HIGHEST_CALL_OF_THE_FORMAT),
            number(1),
            number(call),
            number(FIRST_DEFINED_TYPE),
            empty_string(),
        ]
        .concat(),
        [
            "G".to_owned(),
            number(0),
            number(3),
            number(NO_TYPE),
            "@`".to_owned(),
            number(array_type),
            text_bytes,
            number(0),
            number(POINTER_TO_BYTES),
            bare(0),
            bare(1),
            number(0),
        ]
        .concat(),
        [
            "A".to_owned(),
            fixed(0, 1),
            number(I32),
            "L".to_owned(),
            number(1),
            number(I32),
            fixed(0, 1),
            "F".to_owned(),
            number(2),
            number(1),
        ]
        .concat(),
        [
            "B".to_owned(),
            number(I32),
            number(0),
            fixed(CALL_THE_SCANNER, 2),
            fixed(
                u64::try_from(further_numbers.len().wrapping_add(2)).unwrap(),
                1,
            ),
            number(call),
            constant(2, 0),
            numbers,
            returning(0).chars().skip(1).collect(),
        ]
        .concat(),
        "S source".to_owned(),
    ])
}

pub fn triggerless_pdf_hook_copying_into_one_more_value_in_each_of(blocks: u64) -> String {
    let locals: String = (0..blocks)
        .map(|_| [number(I32), fixed(0, 1)].concat())
        .collect();
    let function = format!(
        "A{}{}L{}{locals}F{}{}",
        fixed(0, 1),
        number(I32),
        number(blocks),
        number(blocks.wrapping_mul(2).wrapping_add(1)),
        number(blocks.wrapping_add(1))
    );
    let mut lines = vec![
        header(PDF_HOOK, FIRST_LEVEL_WITH_PROGRAMS, 0),
        String::new(),
        format!("T{}", fixed(FIRST_DEFINED_TYPE, 2)),
        format!("E{}{}", number(0), number(0)),
        format!("G{}{}", number(0), number(0)),
        function,
    ];
    for block in 0..blocks {
        lines.push(format!(
            "B{}{}{}{}{}T{}{}",
            number(I32),
            number(0),
            fixed(COPY, 2),
            constant(block.wrapping_add(1), 4),
            number(block),
            fixed(JUMP, 2),
            number(block.wrapping_add(1))
        ));
    }
    lines.push(returning(0));
    lines.push("S source".to_owned());
    text(&lines)
}
