use std::fmt::Write as _;

const PAGE: usize = 96 * 1024;
const PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN: usize = 24 * 1024;
const PACKED_PARAMETERS: &str = "(p,a,c,k,e,d)";
const UNPACKED_TIMES: usize = 200;

pub struct HostilePage {
    pub name: &'static str,
    bytes: usize,
    content: fn(usize) -> String,
}

impl HostilePage {
    #[must_use]
    pub fn page(&self) -> String {
        self.page_of(self.bytes)
    }

    #[must_use]
    pub fn page_of(&self, bytes: usize) -> String {
        format!("<html>{}", (self.content)(bytes))
    }
}

fn filled(bytes: usize, unit: &str) -> String {
    unit.repeat(bytes.checked_div(unit.len()).unwrap_or(0))
}

fn numbered(bytes: usize, unit: impl Fn(usize) -> String) -> String {
    let mut content = String::new();
    for number in 0.. {
        if content.len() >= bytes {
            break;
        }
        content.push_str(&unit(number));
    }
    content
}

fn script(text: &str) -> String {
    format!("<script>{text}</script>")
}

fn scripted(bytes: usize, unit: &str) -> String {
    script(&filled(bytes, unit))
}

fn styled(bytes: usize, unit: &str) -> String {
    format!(
        "<style>a{{b:url(data:x;base64,QUJD)}}{}</style>",
        filled(bytes, unit)
    )
}

fn unpacking_many_times(word: &str) -> String {
    script(&format!(
        "eval(function{PACKED_PARAMETERS}{{return p}}('{}',9,1,'{}'.split('|'),0,{{}}));",
        "0 ".repeat(UNPACKED_TIMES),
        filled(2 * UNPACKED_TIMES, word)
    ))
}

fn unpacked_once(packed: &str, words: &str) -> String {
    script(&format!(
        "function x{PACKED_PARAMETERS}{{}}x('{packed}',62,1,'{words}',0,0)"
    ))
}

const ORDINARY_CODE: &str = "var a=b.c(d,\"e\");if(a!==null&&a.length>3){f(a,g[1])}\
                             else{h=function(i,j){return i+j}};";

#[must_use]
pub fn ordinary_code_among_packed_functions(bytes: usize, functions: usize) -> String {
    let between = bytes
        .checked_div(functions.saturating_add(1))
        .unwrap_or(bytes);
    let mut code = filled(between, ORDINARY_CODE);
    let mut calls = String::new();
    for number in 0..functions {
        write!(
            code,
            "function unpack{number}{PACKED_PARAMETERS}{{return p}};"
        )
        .ok();
        code.push_str(&filled(between, ORDINARY_CODE));
        write!(
            calls,
            "unpack{number}('0 1=2;',9,3,'var|total|7'.split('|'),0,{{}});"
        )
        .ok();
    }
    format!("<html>{}", script(&(code + &calls)))
}

pub const HOSTILE_PAGES: [HostilePage; 50] = [
    HostilePage {
        name: "plain words",
        bytes: PAGE,
        content: |bytes| filled(bytes, "word "),
    },
    HostilePage {
        name: "runs of whitespace between letters",
        bytes: PAGE,
        content: |bytes| filled(bytes, "a \t"),
    },
    HostilePage {
        name: "control bytes",
        bytes: PAGE,
        content: |bytes| filled(bytes, "\u{1}"),
    },
    HostilePage {
        name: "letters beyond ASCII, each in a group of its own",
        bytes: PAGE,
        content: |bytes| filled(bytes, "\u{e9}a"),
    },
    HostilePage {
        name: "named references",
        bytes: PAGE,
        content: |bytes| filled(bytes, "&a;"),
    },
    HostilePage {
        name: "numeric references written back in hexadecimal",
        bytes: PAGE,
        content: |bytes| filled(bytes, "&#999;"),
    },
    HostilePage {
        name: "references that never end",
        bytes: PAGE,
        content: |bytes| filled(bytes, "&"),
    },
    HostilePage {
        name: "tags of one letter",
        bytes: PAGE,
        content: |bytes| filled(bytes, "<b>"),
    },
    HostilePage {
        name: "comments",
        bytes: PAGE,
        content: |bytes| filled(bytes, "<!>"),
    },
    HostilePage {
        name: "links",
        bytes: PAGE,
        content: |bytes| filled(bytes, "<a href=x>"),
    },
    HostilePage {
        name: "one tag of many arguments",
        bytes: PAGE,
        content: |bytes| format!("<a{}>", filled(bytes, " b")),
    },
    HostilePage {
        name: "one tag of many quoted values",
        bytes: PAGE,
        content: |bytes| format!("<a{}>", filled(bytes, " b=\"\"")),
    },
    HostilePage {
        name: "encoded script tags written again",
        bytes: PAGE,
        content: |bytes| filled(bytes, "<script language=jscript.encode a=b c=d e></script>"),
    },
    HostilePage {
        name: "encoded scripts one after another",
        bytes: PAGE,
        content: |bytes| {
            format!(
                "<%@ language=jscript.encode %>{}",
                filled(bytes, "#@~^BAAAAA==lx8pVAAAAA==^#~@ ")
            )
        },
    },
    HostilePage {
        name: "arguments an encoded script cuts off",
        bytes: PAGE,
        content: |bytes| {
            format!(
                "<%@ language=jscript.encode %>{}",
                filled(
                    bytes,
                    &format!("<x{} #@~^AAAAAA==AAAAAA==^#~@\n", " a=1".repeat(900))
                )
            )
        },
    },
    HostilePage {
        name: "data URIs that hold no data",
        bytes: PAGE,
        content: |bytes| filled(bytes, "<a b=data:>"),
    },
    HostilePage {
        name: "one data URI of escapes",
        bytes: PAGE,
        content: |bytes| format!("<img src=\"data:,{}\">", filled(bytes, "%41")),
    },
    HostilePage {
        name: "empty scripts",
        bytes: PAGE,
        content: |bytes| filled(bytes, "<script></script>"),
    },
    HostilePage {
        name: "scripts of one token",
        bytes: PAGE,
        content: |bytes| filled(bytes, "<script>a</script>"),
    },
    HostilePage {
        name: "a script of punctuation",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "([;"),
    },
    HostilePage {
        name: "a script of operators",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "~"),
    },
    HostilePage {
        name: "a script of one name",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "a;"),
    },
    HostilePage {
        name: "a script of distinct variables",
        bytes: PAGE,
        content: |bytes| script(&numbered(bytes, |number| format!("var a{number:x};"))),
    },
    HostilePage {
        name: "a script of long names alike to their ends",
        bytes: PAGE,
        content: |bytes| {
            script(&numbered(bytes, |number| {
                format!("{}{number:x};", "a".repeat(200))
            }))
        },
    },
    HostilePage {
        name: "a script of integers",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "1;"),
    },
    HostilePage {
        name: "a script of fractions",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "1.;"),
    },
    HostilePage {
        name: "a script of empty strings",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "'',"),
    },
    HostilePage {
        name: "a script of strings added together",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "'a'+"),
    },
    HostilePage {
        name: "a script of functions side by side",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "function a(b){b}"),
    },
    HostilePage {
        name: "a script of functions inside one another",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "function(a){"),
    },
    HostilePage {
        name: "a script of escaped strings",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "unescape('%41');"),
    },
    HostilePage {
        name: "a script of evaluated strings",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "eval('a');"),
    },
    HostilePage {
        name: "a script of shifted strings",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "dF('b1');"),
    },
    HostilePage {
        name: "packed scripts",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| filled(bytes, &unpacking_many_times("x;")),
    },
    HostilePage {
        name: "scripts packed with fractions",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| filled(bytes, &unpacking_many_times("1.1 ")),
    },
    HostilePage {
        name: "scripts packed with fractions and commas",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| filled(bytes, &unpacking_many_times("1.,")),
    },
    HostilePage {
        name: "scripts packed with operators",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| filled(bytes, &unpacking_many_times("~")),
    },
    HostilePage {
        name: "functions of three packed parameters inside one another",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| scripted(bytes, "function(p,a,c,){"),
    },
    HostilePage {
        name: "packed functions each called once, far on",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| {
            let functions = numbered(bytes / 2, |number| {
                format!("function x{number:x}{PACKED_PARAMETERS}{{}};")
            });
            let calls = numbered(bytes / 2, |number| format!("x{number:x}(1,1,1,1,1,1);"));
            script(&(functions + &calls))
        },
    },
    HostilePage {
        name: "a script of shifted semicolons",
        bytes: PAGE,
        content: |bytes| scripted(bytes, "dF(';;;;;;;;0')"),
    },
    HostilePage {
        name: "packed functions inside one another, never closed",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| scripted(bytes, &format!("function{PACKED_PARAMETERS}{{")),
    },
    HostilePage {
        name: "a packed function called with nothing to unpack",
        bytes: PAGE,
        content: |bytes| {
            let calls = filled(bytes, "x(1,1,1,1,1,1);");
            script(&format!("function x{PACKED_PARAMETERS}{{}};{calls}"))
        },
    },
    HostilePage {
        name: "words packed among separators alone",
        bytes: PAGE,
        content: |bytes| {
            let (packed, words) = (filled(bytes / 2, "5R "), filled(bytes / 2, "|"));
            unpacked_once(&packed, &words)
        },
    },
    HostilePage {
        name: "words packed as a digit and a comma",
        bytes: PAGE,
        content: |bytes| unpacked_once(&filled(bytes, "1,"), "a|b|c"),
    },
    HostilePage {
        name: "zeros after a piece one byte short",
        bytes: PAGE,
        content: |bytes| {
            let piece = format!("{}{}", "a".repeat(8_190), "\0".repeat(9_000));
            format!(" {}", filled(bytes, &piece))
        },
    },
    HostilePage {
        name: "packed functions never called",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| {
            script(&numbered(bytes, |number| {
                format!("function x{number:x}{PACKED_PARAMETERS}{{}};")
            }))
        },
    },
    HostilePage {
        name: "packed functions whose calls never end",
        bytes: PAGE_WHOSE_TOKENS_ARE_SEARCHED_AGAIN,
        content: |bytes| {
            let functions = filled(bytes / 2, &format!("function{PACKED_PARAMETERS}{{}};"));
            script(&format!("{functions}{}", filled(bytes / 2, "a;")))
        },
    },
    HostilePage {
        name: "a style of functions that hold no data",
        bytes: PAGE,
        content: |bytes| styled(bytes, "url()"),
    },
    HostilePage {
        name: "a style of parentheses never closed",
        bytes: PAGE,
        content: |bytes| styled(bytes, "url("),
    },
    HostilePage {
        name: "a style of marks combining with the letter before",
        bytes: PAGE,
        content: |bytes| styled(bytes, "url(a\u{301}\u{302}\u{303})"),
    },
];
