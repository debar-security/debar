pub const TRIGGERED: u64 = 256;
pub const PDF_HOOK: u64 = 258;

pub struct Unbuilt {
    pub number: u64,
    pub needs: &'static str,
}

pub const A_CALL_NO_DEBAR_KNOWS: Unbuilt = Unbuilt {
    number: 200,
    needs: "calls up to number 200, where this Debar knows 107",
};

pub const COPYING_INTO_A_CONSTANT: &str = "support for a copy into a constant or global";

pub const THE_PDF_PLACE: Unbuilt = Unbuilt {
    number: PDF_HOOK,
    needs: "running programs on PDF documents",
};

pub const A_CALL_THE_PDF_PLACE_WAITS_FOR: Unbuilt = Unbuilt {
    number: 80,
    needs: "the call pdf_lookupobj",
};

pub const PLACES_NOT_BUILT_YET: [Unbuilt; 3] = [
    Unbuilt {
        number: 1,
        needs: "running programs when the databases are loaded",
    },
    THE_PDF_PLACE,
    Unbuilt {
        number: 260,
        needs: "running programs on every file before its kind is known",
    },
];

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

pub fn using_a_call_no_debar_knows(trigger: &str) -> String {
    that_stops_what_runs_it(TRIGGERED, trigger, Some(&A_CALL_NO_DEBAR_KNOWS))
}

pub fn using_an_operation_not_supported_yet(trigger: &str) -> String {
    text(&[
        header(TRIGGERED, FIRST_LEVEL_WITH_PROGRAMS, 0),
        trigger.to_owned(),
        format!("T{}", fixed(FIRST_DEFINED_TYPE, 2)),
        format!("E{}{}", number(0), number(0)),
        format!("G{}{}", number(0), number(0)),
        format!(
            "A{}{}L{}F{}{}",
            fixed(0, 1),
            number(I32),
            number(0),
            number(2),
            number(1)
        ),
        format!(
            "B{}{}{}{}{}T{}{}{}E",
            number(I32),
            number(0),
            fixed(COPY, 2),
            constant(1, 4),
            constant(2, 4),
            fixed(RETURN, 2),
            number(I32),
            constant(RESULT_THAT_STOPS, 4)
        ),
        "S source".to_owned(),
    ])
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
            [fixed(FUNCTION_TYPE, 1), number(2), number(I32), number(I32)].concat(),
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
