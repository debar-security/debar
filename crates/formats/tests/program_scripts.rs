#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "modules/program_of_calls.rs"]
mod program_of_calls;
#[path = "modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use debar_formats::{
    DecoderMemory, Limit, ProgramBounds, ProgramBuffersInMemory, ProgramLimit, RunEnd,
    ScriptsOfARun,
};
use debar_image::{HostCall, PipeCall, ScriptCall};
use program_of_calls::{Given, Ran, RunsWithin, Step, ran};

const FAILED: u32 = u32::MAX;
const MOST_OFFERED: usize = 8_192;
const BOUNDS: ProgramBounds = ProgramBounds {
    work: 100_000_000,
    state_bytes: 32 << 20,
};
const SPLIT: &[u8] = br#"var a = "jsn" + "ormmark";"#;
const JOINED: &str = r#"<script>var n000="jsnormmark";</script>"#;
const EMPTY: &str = "<script></script>";

fn on_scripts(call: ScriptCall, word: u32) -> Step {
    Step::Asks(HostCall::OnScripts(call), vec![Given::Word(word)])
}

fn begin(pipe: u32) -> Step {
    on_scripts(ScriptCall::BeginScript, pipe)
}

fn read(script: u32) -> Step {
    on_scripts(ScriptCall::ReadScript, script)
}

fn finish(script: u32) -> Step {
    on_scripts(ScriptCall::FinishScript, script)
}

fn on_pipes(call: PipeCall, words: &[u32]) -> Step {
    let words = words.iter().map(|word| Given::Word(*word)).collect();
    Step::Asks(HostCall::OnPipes(call), words)
}

fn new_pipe(length: u32) -> Step {
    on_pipes(PipeCall::MakePipe, &[length])
}

fn over_the_input(at: u32) -> Step {
    on_pipes(PipeCall::MakePipeOverInput, &[at])
}

fn unread(pipe: u32) -> Step {
    on_pipes(PipeCall::UnreadBytes, &[pipe])
}

fn finish_pipe(pipe: u32) -> Step {
    on_pipes(PipeCall::FinishPipe, &[pipe])
}

fn count(length: usize) -> u32 {
    u32::try_from(length).unwrap()
}

fn fill(steps: &mut Vec<Step>, pipe: u32, object_at: usize, length: usize) {
    let room = steps.len() + 1;
    steps.extend([
        Step::Asks(
            HostCall::SeekObject,
            vec![Given::Word(count(object_at)), Given::Word(0)],
        ),
        on_pipes(PipeCall::PointToRoom, &[pipe, count(length)]),
        Step::Asks(
            HostCall::ReadObject,
            vec![Given::Answer(room), Given::Word(count(length))],
        ),
        on_pipes(PipeCall::BytesWereWritten, &[pipe, count(length)]),
    ]);
}

fn ran_within(object: &[u8], steps: &[Step], bounds: ProgramBounds, scripts: ScriptsOfARun) -> Ran {
    ran(
        steps,
        object,
        RunsWithin {
            buffers: &ProgramBuffersInMemory::bounded_by(None),
            bounds,
            decoder_memory: DecoderMemory::of_its_own(u64::MAX),
            scripts,
        },
    )
}

fn ran_with_decoder_memory(object: &[u8], steps: &[Step], bytes: u64) -> Ran {
    ran(
        steps,
        object,
        RunsWithin {
            buffers: &ProgramBuffersInMemory::bounded_by(None),
            bounds: BOUNDS,
            decoder_memory: DecoderMemory::of_its_own(bytes),
            scripts: ScriptsOfARun::default(),
        },
    )
}

fn ran_with_script_memory(object: &[u8], steps: &[Step], bytes: u64) -> Ran {
    let scripts = ScriptsOfARun {
        most_held: Some(bytes),
        most_decoded_bytes_of_one: None,
    };
    ran_within(object, steps, BOUNDS, scripts)
}

fn finished_over(object: &[u8], steps: &[Step]) -> Ran {
    let ran = ran_within(object, steps, BOUNDS, ScriptsOfARun::default());
    assert!(is_finished(&ran.run.end), "{:?}", ran.run.end);
    ran
}

fn is_finished(end: &RunEnd) -> bool {
    matches!(end, RunEnd::Finished { .. })
}

fn words(answers: &[u64]) -> Vec<u32> {
    answers
        .iter()
        .map(|answer| u32::try_from(answer & u64::from(u32::MAX)).unwrap())
        .collect()
}

fn text_of(ran: &Ran) -> String {
    String::from_utf8_lossy(&ran.content.scripts).into_owned()
}

fn answers_over(object: &[u8], asked: &[(Step, u32)], text: &str) {
    let steps: Vec<Step> = asked.iter().map(|(step, _)| step.clone()).collect();
    let expected: Vec<u32> = asked.iter().map(|(_, answer)| *answer).collect();
    let ran = finished_over(object, &steps);
    assert_eq!(words(&ran.answers), expected);
    assert_eq!(text_of(&ran), text);
}

fn normalised(script: &[u8]) -> String {
    let steps = [over_the_input(0), begin(0), read(0), finish(0)];
    text_of(&finished_over(script, &steps))
}

fn normalised_in_pieces(pieces: &[&[u8]]) -> String {
    let object = pieces.concat();
    let mut steps = vec![new_pipe(count(object.len())), begin(0)];
    let mut at = 0;
    for piece in pieces {
        fill(&mut steps, 0, at, piece.len());
        steps.push(read(0));
        at += piece.len();
    }
    steps.push(finish(0));
    text_of(&finished_over(&object, &steps))
}

#[test]
fn a_script_read_from_a_pipe_and_finished_is_normalised_as_a_pages_script() {
    answers_over(
        SPLIT,
        &[
            (over_the_input(0), 0),
            (begin(0), 0),
            (read(0), 0),
            (finish(0), 0),
        ],
        JOINED,
    );
}

#[test]
fn a_script_that_is_not_finished_gives_nothing() {
    answers_over(
        SPLIT,
        &[(over_the_input(0), 0), (begin(0), 0), (read(0), 0)],
        "",
    );
}

#[test]
fn a_script_is_begun_on_any_pipe_that_was_made_and_numbers_go_on() {
    answers_over(
        SPLIT,
        &[
            (begin(0), FAILED),
            (begin(FAILED), FAILED),
            (new_pipe(16), 0),
            (begin(1), FAILED),
            (begin(0), 0),
            (read(0), FAILED),
            (finish(0), 0),
            (begin(0), 1),
            (finish(1), 0),
            (finish_pipe(0), 0),
            (begin(0), 2),
        ],
        &format!("{EMPTY}\n{EMPTY}"),
    );
}

#[test]
fn a_number_that_is_none_or_is_finished_answers_that_it_failed() {
    answers_over(
        SPLIT,
        &[
            (read(0), FAILED),
            (finish(0), FAILED),
            (over_the_input(0), 0),
            (begin(0), 0),
            (read(1), FAILED),
            (finish(1), FAILED),
            (read(FAILED), FAILED),
            (finish(FAILED), FAILED),
            (read(0), 0),
            (finish(0), 0),
            (read(0), FAILED),
            (finish(0), FAILED),
        ],
        JOINED,
    );
}

#[test]
fn reading_takes_everything_unread_and_fails_when_nothing_is_new() {
    let mut steps = vec![new_pipe(100), begin(0)];
    fill(&mut steps, 0, 0, SPLIT.len());
    steps.extend([unread(0), read(0), unread(0), read(0), finish(0)]);
    let ran = finished_over(SPLIT, &steps);
    assert_eq!(
        words(&ran.answers[6..]),
        [count(SPLIT.len()), 0, 0, FAILED, 0]
    );
    assert_eq!(text_of(&ran), JOINED);
}

#[test]
fn bytes_left_unread_when_a_script_is_finished_stay_in_the_pipe() {
    let mut steps = vec![new_pipe(100), begin(0)];
    fill(&mut steps, 0, 0, SPLIT.len());
    steps.extend([finish(0), unread(0)]);
    let ran = finished_over(SPLIT, &steps);
    assert_eq!(words(&ran.answers[6..]), [0, count(SPLIT.len())]);
    assert_eq!(text_of(&ran), EMPTY);
}

#[test]
fn a_pipe_filled_again_carries_the_script_on() {
    assert_eq!(
        normalised_in_pieces(&[b"var a = \"jsnor", b"mmark\";b = 12", b"34;/* x *", b"/ c;"]),
        r#"<script>var n000="jsnormmark";b=1234;</script>"#
    );
}

#[test]
fn a_pipe_finished_before_or_between_reads_the_object() {
    let steps = [new_pipe(16), finish_pipe(0), begin(0), read(0), finish(0)];
    assert_eq!(text_of(&finished_over(SPLIT, &steps)), JOINED);
    let mut steps = vec![new_pipe(64), begin(0)];
    fill(&mut steps, 0, 0, 10);
    steps.extend([read(0), finish_pipe(0), read(0), finish(0)]);
    assert_eq!(
        text_of(&finished_over(b"abcdefghijklmnop;", &steps)),
        "<script>abcdefghijklmnop;</script>"
    );
}

#[test]
fn scripts_stand_in_the_order_they_are_finished_each_numbering_its_own_names() {
    let first = SPLIT.len();
    let object = [SPLIT, br#"var b = "sec" + "ondmark"; first(b);"#].concat();
    let mut steps = vec![new_pipe(64), new_pipe(64), begin(0), begin(1)];
    fill(&mut steps, 0, 0, first);
    fill(&mut steps, 1, first, object.len() - first);
    let second = r#"<script>var n000="secondmark";first(n000);</script>"#;
    for (order, text) in [
        ([0, 1], format!("{JOINED}\n{second}")),
        ([1, 0], format!("{second}\n{JOINED}")),
    ] {
        let mut steps = steps.clone();
        steps.extend([read(1), read(0), finish(order[0]), finish(order[1])]);
        assert_eq!(text_of(&finished_over(&object, &steps)), text);
    }
}

#[test]
fn what_stands_open_at_the_end_is_closed_and_a_nul_in_a_string_is_a_one() {
    for (script, text) in [
        (&b"a='xyz"[..], "a=\"xyz\""),
        (b"abc;def", "abc;"),
        (b"f(g(x;", "f(g(x;))"),
        (b"a=\"x\0y\"+\"z\0\";b;", "a=\"x\u{1}yz\u{1}\";b;"),
        (b"a='\\x41\\u0042\\0';", "a=\"ab\u{1}\";"),
        (b"a;//one\ntwo;\nthree;", "a;two;three;"),
        (b"a;//one\rtwo three;", "a;three;"),
        (b"ab\0cd;", "ab cd;"),
        (b"a=unescape(\"%6asn%6frmmark\");", "a=\"jsnormmark\";"),
        (b"a;b", "a;"),
    ] {
        assert_eq!(normalised(script), format!("<script>{text}</script>"));
    }
    assert_eq!(
        normalised(b"a=\"x\";</script>"),
        "<script>a=\"x\";</script>"
    );
}

#[test]
fn the_pieces_debar_reads_a_pipe_in_do_not_show_in_the_text() {
    let script: Vec<u8> = br#"v==="a\x41\u0062c";/*x*/w>>>=1.5e+3;u='\'';//y"#
        .iter()
        .copied()
        .chain(*b"\n")
        .cycle()
        .take(40_000)
        .collect();
    let whole = normalised_in_pieces(&[&script]);
    let alone = "v===\"aabc\";w>>>=1500;u=\"'\";";
    assert!(
        whole.starts_with(&format!("<script>{alone}{alone}")),
        "{}",
        whole.split_at(200).0
    );
    let unlike = whole
        .trim_start_matches("<script>")
        .split_inclusive("u=\"'\";")
        .take(800)
        .position(|line| line != alone);
    assert_eq!(unlike, None);
}

#[test]
fn a_quote_behind_a_backslash_does_not_end_its_string_wherever_a_piece_ends() {
    const PIECE: usize = 4_096;
    let behind = "b".repeat(PIECE / 4);
    for (written, read) in [(r"\'", "'"), (r"\\'", r"\'")] {
        for before in PIECE - 20..PIECE + 4 {
            let content = "a".repeat(before);
            let script = format!("'{content}{written}{behind}';c;");
            assert_eq!(
                normalised(script.as_bytes()),
                format!("<script>\"{content}{read}{behind}\";c;</script>"),
                "{written} behind {before} bytes"
            );
        }
    }
}

#[test]
fn the_ends_of_what_a_program_offers_show_in_the_text() {
    assert_eq!(
        normalised_in_pieces(&[b"a=1;=", b"=b;"]),
        "<script>a=1;==b;</script>"
    );
    assert_ne!(
        normalised_in_pieces(&[b"a;/*x*", b"/b;"]),
        normalised_in_pieces(&[b"a;/*x*/b;"])
    );
}

#[test]
fn a_script_is_read_out_of_what_the_program_wrote() {
    let steps = [
        Step::Asks(
            HostCall::WriteContent,
            vec![
                Given::Bytes(SPLIT.to_vec()),
                Given::Word(count(SPLIT.len())),
            ],
        ),
        Step::Asks(HostCall::SwitchInput, vec![Given::Word(1)]),
        over_the_input(0),
        begin(0),
        read(0),
        finish(0),
    ];
    assert_eq!(text_of(&finished_over(b"object", &steps)), JOINED);
}

#[test]
fn a_script_reads_what_a_pointer_changed_and_leaves_the_bytes_where_they_are() {
    let mut steps = vec![new_pipe(8), begin(0)];
    fill(&mut steps, 0, 0, 4);
    steps.extend([
        on_pipes(PipeCall::PointToUnread, &[0, 4]),
        Step::Pokes(6, 0, b'z'),
        read(0),
        Step::Shows(6, 0, 4),
        finish(0),
    ]);
    let ran = finished_over(b"abc;", &steps);
    assert_eq!(ran.content.written, b"zbc;");
    assert_eq!(text_of(&ran), "<script>zbc;</script>");
}

#[test]
fn a_number_whose_point_stands_before_an_end_of_what_is_offered_keeps_its_whole_part() {
    for (before, after, number) in [
        (&b"a=1.5"[..], &b"7;"[..], "1;"),
        (b"a=1.", b"57;", "1;"),
        (b"a=1", b".57;", "1.57;"),
        (b"a=12", b"34;", "1234;"),
        (b"a=1.5", b".25;", "1.5;"),
        (b"a=1.5e+", b"3;", "1;"),
    ] {
        assert_eq!(
            normalised_in_pieces(&[before, after]),
            format!("<script>a={number}</script>")
        );
    }
    assert_eq!(normalised(b"x;dF('b1');3.75"), "<script>x;3</script>");
}

#[test]
fn a_long_object_is_read_as_much_as_a_pipe_offers_at_a_time() {
    let script = b"a;".repeat(MOST_OFFERED);
    let steps = [
        over_the_input(0),
        begin(0),
        read(0),
        read(0),
        read(0),
        finish(0),
    ];
    let ran = finished_over(&script, &steps);
    assert_eq!(words(&ran.answers), [0, 0, 0, 0, FAILED, 0]);
    assert_eq!(ran.content.scripts.len(), script.len() + EMPTY.len());
}

fn repeated(times: usize, each: impl Fn(u32) -> Vec<Step>) -> Vec<Step> {
    let mut steps = vec![over_the_input(0)];
    steps.extend((0..times).flat_map(|script| each(count(script))));
    steps
}

#[test]
fn the_number_of_scripts_is_bounded_by_the_state_each_one_holds() {
    let end = |times: usize| {
        let steps = repeated(times, |script| vec![begin(0), finish(script)]);
        let frame = 8 * u64::try_from(steps.len()).unwrap() * 2 + 64;
        let bounds = ProgramBounds {
            state_bytes: frame + 88 + 96 * 100,
            ..BOUNDS
        };
        ran_within(b"a;", &steps, bounds, ScriptsOfARun::default())
            .run
            .end
    };
    assert!(is_finished(&end(100)));
    assert_eq!(end(102), RunEnd::LimitReached(ProgramLimit::State));
}

#[test]
fn a_script_past_the_memory_for_scripts_is_left_out_and_the_others_are_not() {
    let long: Vec<u8> = (0..1_000)
        .flat_map(|name| format!("name{name};").into_bytes())
        .collect();
    let object = [&long, &b"z;"[..]].concat();
    let steps = [
        over_the_input(0),
        over_the_input(count(long.len())),
        begin(0),
        begin(1),
        read(0),
        read(1),
        finish(0),
        finish(1),
    ];
    let ran = ran_with_script_memory(&object, &steps, 16 << 10);
    assert!(is_finished(&ran.run.end));
    assert_eq!(words(&ran.answers), [0, 1, 0, 1, 0, 0, 0, 0]);
    assert_eq!(text_of(&ran), "<script>z;</script>");
    assert_eq!(ran.content.limits_of_scripts, [Limit::ScriptMemory]);
}

#[test]
fn scripts_held_open_together_share_one_bound() {
    let object = b"abc;".repeat(100);
    let held = |scripts: usize| {
        let steps: Vec<Step> = (0..scripts)
            .flat_map(|script| {
                let script = count(script);
                [over_the_input(0), begin(script), read(script)]
            })
            .collect();
        ran_with_decoder_memory(&object, &steps, 64 << 10)
            .content
            .limits_of_scripts
    };
    assert_eq!(held(1), []);
    let reached = held(200);
    assert_ne!(reached, []);
    assert!(
        reached
            .iter()
            .all(|limit| *limit == Limit::LargestDecoderHistory)
    );
}

fn names(count: usize) -> String {
    let names: Vec<String> = (0..count).map(|name| format!("name{name};")).collect();
    names.concat()
}

#[test]
fn a_script_past_the_memory_for_scripts_when_it_is_finished_is_left_out_and_that_is_told() {
    const ENOUGH_FOR_IT_ALONE: u64 = 60 << 10;
    const ENOUGH_TO_READ_IT: u64 = 28 << 10;
    let unpacked = names(500);
    let object = format!("eval('{unpacked}');");
    let alone = [over_the_input(0), begin(0), read(0), finish(0)];
    let beside_another = [
        over_the_input(0),
        begin(0),
        read(0),
        over_the_input(0),
        begin(1),
        read(1),
        finish(0),
    ];
    let whole = format!("<script>{unpacked}</script>");
    for (steps, memory, text, limits) in [
        (&alone[..], ENOUGH_FOR_IT_ALONE, whole.as_str(), &[][..]),
        (&alone[..3], ENOUGH_TO_READ_IT, "", &[]),
        (&alone, ENOUGH_TO_READ_IT, "", &[Limit::ScriptMemory]),
        (&beside_another[..6], ENOUGH_FOR_IT_ALONE, "", &[]),
        (
            &beside_another,
            ENOUGH_FOR_IT_ALONE,
            "",
            &[Limit::ScriptMemory],
        ),
    ] {
        let ran = ran_with_script_memory(object.as_bytes(), steps, memory);
        assert_eq!(text_of(&ran), text);
        assert_eq!(ran.content.limits_of_scripts, limits, "{memory} bytes");
    }
}

#[test]
fn text_past_the_memory_for_decoders_is_left_out_and_the_text_before_it_is_kept() {
    const ENOUGH_FOR_TWO_PIECES: u64 = 180 << 10;
    const TWO_PIECES: usize = 128 << 10;
    let script = [&[b'a'; MOST_OFFERED - 1][..], b";"].concat();
    let finished = |scripts: usize| {
        let steps = repeated(scripts, |script| {
            vec![
                over_the_input(0),
                begin(script + 1),
                read(script),
                finish(script),
            ]
        });
        ran_with_decoder_memory(&script, &steps, ENOUGH_FOR_TWO_PIECES)
    };
    let within = finished(15);
    assert_eq!(within.content.limits_of_scripts, []);
    let past = finished(20);
    assert!(is_finished(&past.run.end));
    assert_eq!(
        past.content.limits_of_scripts,
        [Limit::LargestDecoderHistory]
    );
    assert_eq!(past.content.scripts.len(), TWO_PIECES);
    assert!(past.content.scripts.starts_with(&within.content.scripts));
}

#[test]
fn a_script_that_unpacks_past_its_allowance_is_cut_and_that_is_told() {
    let script = b"eval('first=1;second=2;');";
    let steps = [over_the_input(0), begin(0), read(0), finish(0)];
    let within = |most| {
        let scripts = ScriptsOfARun {
            most_held: None,
            most_decoded_bytes_of_one: Some(most),
        };
        ran_within(script, &steps, BOUNDS, scripts)
            .content
            .limits_of_scripts
    };
    assert_eq!(within(1_000), []);
    assert_eq!(within(4), [Limit::MostDecodedScriptBytes]);
}

#[test]
fn a_run_out_of_work_in_its_scripts_ends_there_and_keeps_what_was_finished() {
    let script = b"abc=1;".repeat(1_300);
    let steps = repeated(50, |script| {
        vec![
            over_the_input(0),
            begin(script + 1),
            read(script),
            finish(script),
        ]
    });
    let whole = ran_within(&script, &steps, BOUNDS, ScriptsOfARun::default());
    assert!(is_finished(&whole.run.end));
    let work = whole.run.work / 2;
    let bounds = ProgramBounds { work, ..BOUNDS };
    let cut = ran_within(&script, &steps, bounds, ScriptsOfARun::default());
    assert_eq!(cut.run.end, RunEnd::LimitReached(ProgramLimit::Work));
    assert_all_was_counted(&cut, work);
    let scripts = text_of(&cut).matches("</script>").count();
    assert!((10..50).contains(&scripts), "{scripts}");
}

const MOST_LEFT_BY_A_CHARGE_THAT_DID_NOT_FIT: u64 = 64;

fn assert_all_was_counted(cut: &Ran, work: u64) {
    assert!(
        cut.run.work <= work && work - cut.run.work <= MOST_LEFT_BY_A_CHARGE_THAT_DID_NOT_FIT,
        "{} of {work}",
        cut.run.work
    );
}

#[test]
fn a_run_that_ends_inside_a_script_counts_all_the_work_it_had() {
    let script = b"eval('a=1;b(2);');dF('%61%620');first=second;".repeat(180);
    let steps = [over_the_input(0), begin(0), read(0), finish(0)];
    let whole = finished_over(&script, &steps).run.work;
    for tenth in 1..10 {
        let work = whole * tenth / 10;
        let bounds = ProgramBounds { work, ..BOUNDS };
        let cut = ran_within(&script, &steps, bounds, ScriptsOfARun::default());
        assert_eq!(cut.run.end, RunEnd::LimitReached(ProgramLimit::Work));
        assert_all_was_counted(&cut, work);
        assert_eq!(text_of(&cut).matches("</script>").count(), 0);
    }
}

#[test]
fn work_grows_with_what_the_scripts_read_and_no_faster() {
    let work = |times: usize| {
        let script = b"var a = 'b' + unescape('%63');".repeat(273);
        let steps = repeated(times, |script| {
            vec![
                over_the_input(0),
                begin(script + 1),
                read(script),
                finish(script),
            ]
        });
        finished_over(&script, &steps).run.work
    };
    let (some, twice) = (work(20), work(40));
    assert!(
        twice * 10 >= some * 19 && twice * 10 <= some * 21,
        "{some} {twice}"
    );
}

#[test]
fn what_each_call_on_a_script_takes_is_charged_as_recorded() {
    const LONG: usize = 8_190;
    let object = [&[b' '; LONG][..], b"a;"].concat();
    let recorded = [
        ("a pipe over all of the object", over_the_input(0), 9),
        ("a pipe over its end", over_the_input(count(LONG)), 4),
        ("the first script begun", begin(0), 44),
        ("another script begun", begin(1), 4),
        ("a script there is none of", read(9), 4),
        ("two pieces read", read(0), 13_084),
        ("two bytes read", read(1), 139),
        ("a script finished", finish(1), 32),
        ("a script begun after others", begin(1), 4),
        ("a script finished with nothing read", finish(2), 127),
    ];
    let steps: Vec<Step> = recorded.iter().map(|(_, step, _)| step.clone()).collect();
    let mut before = finished_over(&object, &[]).run.work;
    let measured: Vec<(&str, u64)> = recorded
        .iter()
        .enumerate()
        .map(|(at, (named, _, _))| {
            let work = finished_over(&object, &steps[..=at]).run.work;
            (*named, work - std::mem::replace(&mut before, work))
        })
        .collect();
    let recorded: Vec<(&str, u64)> = recorded
        .iter()
        .map(|(named, _, units)| (*named, *units))
        .collect();
    assert_eq!(measured, recorded);
}

#[test]
fn work_on_a_script_whose_text_is_not_kept_is_counted_when_the_run_ends() {
    const TOO_LITTLE_FOR_TEXT: u64 = 32 << 10;
    const LEAST_FOR_A_SCRIPT: u64 = 100;
    let steps = [over_the_input(0), begin(0), begin(0), finish(0), finish(1)];
    let work = |steps: &[Step]| {
        let ran = ran_with_decoder_memory(b"a;", steps, TOO_LITTLE_FOR_TEXT);
        assert_eq!(
            ran.content.limits_of_scripts,
            [Limit::LargestDecoderHistory]
        );
        ran.run.work
    };
    assert!(work(&steps) >= work(&steps[..4]) + LEAST_FOR_A_SCRIPT);
}
