use debar_image::{HostCall, PipeCall, ScriptCall};

use super::loops_over_pipes::Given::{TurnPlus, Word};
use super::loops_over_pipes::{Given, LoopOverPipes, Step, looped, pipe};

const BYTES_A_PIPE_OFFERS: usize = 8_192;

fn script(call: ScriptCall, given: Given) -> Step {
    Step::Asks(HostCall::OnScripts(call), vec![given], 8)
}

fn read_whole(text: &[u8]) -> LoopOverPipes {
    let object = text
        .iter()
        .copied()
        .cycle()
        .take(BYTES_A_PIPE_OFFERS)
        .collect();
    LoopOverPipes {
        program: looped(
            &[],
            &[
                pipe(PipeCall::MakePipeOverInput, &[Word(0)]),
                script(ScriptCall::BeginScript, TurnPlus(0)),
                script(ScriptCall::ReadScript, TurnPlus(0)),
                script(ScriptCall::FinishScript, TurnPlus(0)),
            ],
        ),
        object,
    }
}

pub fn named(kind: &str) -> Option<LoopOverPipes> {
    let of_no_text = |before: &[Step], repeated: &[Step]| LoopOverPipes {
        program: looped(before, repeated),
        object: vec![b'a'; BYTES_A_PIPE_OFFERS],
    };
    Some(match kind {
        "scripts-of-names" => read_whole(b"first=second;third(fourth);"),
        "scripts-of-declarations" => read_whole(b"var a;function b(c){var d;}"),
        "scripts-of-strings" => read_whole(br#"a="some longer text in a string"+"and\x20more";"#),
        "scripts-of-comments" => read_whole(b"/* nothing that is kept */"),
        "scripts-of-one-name" => read_whole(b"a"),
        "scripts-of-short-names" => read_whole(b"a;"),
        "scripts-of-member-names" => read_whole(b"a."),
        "scripts-of-member-names-beside-a-call-to-decode" => {
            read_whole(&[&b"eval;"[..], &b"a.".repeat(BYTES_A_PIPE_OFFERS)].concat())
        }
        "scripts-of-backslashes" => read_whole(b"\\"),
        "scripts-of-punctuation" => read_whole(b"(;)"),
        "scripts-of-punctuation-beside-a-call-to-decode" => {
            read_whole(&[&b"eval;"[..], &[b'('; BYTES_A_PIPE_OFFERS]].concat())
        }
        "scripts-of-calls-to-decode-left-open" => read_whole(b"eval("),
        "scripts-of-calls-to-decode-nothing" => read_whole(b"dF('');"),
        "scripts-of-escapes" => read_whole(br#"unescape("%61%u0062");"#),
        "scripts-that-unpack" => read_whole(b"eval('a=1;b(2);');dF('%61%620');"),
        "scripts-of-nothing" => of_no_text(
            &[pipe(PipeCall::MakePipe, &[Word(16)])],
            &[
                script(ScriptCall::BeginScript, Word(0)),
                script(ScriptCall::FinishScript, TurnPlus(0)),
            ],
        ),
        "scripts-left-open" => of_no_text(
            &[pipe(PipeCall::MakePipeOverInput, &[Word(8_190)])],
            &[
                pipe(PipeCall::MakePipeOverInput, &[Word(8_190)]),
                script(ScriptCall::BeginScript, TurnPlus(1)),
                script(ScriptCall::ReadScript, TurnPlus(0)),
            ],
        ),
        "scripts-read-a-byte-at-a-time" => of_no_text(
            &[
                pipe(PipeCall::MakePipe, &[Word(64)]),
                script(ScriptCall::BeginScript, Word(0)),
            ],
            &[
                pipe(PipeCall::BytesWereWritten, &[Word(0), Word(1)]),
                script(ScriptCall::ReadScript, Word(0)),
            ],
        ),
        "scripts-refused" => of_no_text(&[], &[script(ScriptCall::ReadScript, Word(9))]),
        _ => return None,
    })
}
