#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, native_verdict, official_image, scratch_directory, write_file,
};
use base64ct::{Base64, Encoding as _};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL\n\
0:0:3c68746d6c:HTML:CL_TYPE_ANY:CL_TYPE_HTML\n";
const SPOOFED: &str = "Heuristics.Phishing.Email.SpoofedDomain";
const INSECURE: &str = "Heuristics.Phishing.Email.SSL-Spoof";
const NULL_BYTE: &str = "Heuristics.Phishing.Email.Cloaked.Null";
const BLOCKED: &str = "Heuristics.Phishing.URL.Blocked";
const SUSPECTED_PHISHING: &str = "Heuristics.Safebrowsing.Suspected-phishing_";
const SUSPECTED_MALWARE: &str = "Heuristics.Safebrowsing.Suspected-malware_";
const ELSEWHERE: &str = "http://elsewhere.test/a";
const LARGEST_PAGE_CHECKED: usize = 100 * 1024;
const FILLING_LINE: &str = "a line of words\n";
const SHORT_SCAN_TIME_MILLISECONDS: &str = "1000";

struct Lists {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

impl Lists {
    fn of(test: &str, files: &[(&str, &str)]) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
        for (name, lines) in files {
            write_file(&databases.join(name), lines.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "links").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn found_in(&self, message: &str) -> Vec<String> {
        found_in(&self.compiled.image, &self.directory, message)
    }

    fn found_in_a_page(&self, body: &str) -> Vec<String> {
        self.found_in(&page_mail(body))
    }

    fn found_for(&self, leads_to: &str, shows: &str) -> Vec<String> {
        self.found_in_a_page(&link(leads_to, shows))
    }
}

fn found_in(image: &Path, directory: &Path, message: &str) -> Vec<String> {
    let input = directory.join("message");
    write_file(&input, message.as_bytes()).unwrap();
    let objects = comparison_report_objects(image, &["--every-match"], &input, directory).unwrap();
    let mut found: Vec<String> = objects.iter().flat_map(detections).collect();
    found.sort();
    found.dedup();
    found
}

fn link(leads_to: &str, shows: &str) -> String {
    format!("<a href=\"{leads_to}\">{shows}</a>")
}

fn mail(headers: &str, body: &str) -> String {
    format!("From: a@sender.test\r\nSubject: s\r\nMIME-Version: 1.0\r\n{headers}\r\n{body}\r\n")
}

fn page_mail(body: &str) -> String {
    mail(
        "Content-Type: text/html\r\n",
        &format!("<html><body>{body}</body></html>"),
    )
}

fn digest(address: &str) -> String {
    lowercase_hex(&Sha256::digest(address))
}

#[test]
fn a_link_in_mail_shown_as_a_monitored_domain_it_does_not_lead_to_is_reported() {
    const REQUIREMENT: &str =
        "A Link In Mail Shown As A Monitored Domain It Does Not Lead To Is Reported";
    let lists = Lists::of(
        "links-shown-as-monitored",
        &[(
            "own.pdb",
            "H:bank.test.com\nH:shop.co.uk\nR:.+\\.lure\\.net([/?].*)?:.+\\.shown\\.org\n",
        )],
    );
    for (leads_to, shows, expected) in [
        (ELSEWHERE, "http://www.bank.test.com/login", Some(SPOOFED)),
        (ELSEWHERE, "bank.test.com", Some(SPOOFED)),
        (ELSEWHERE, "www.<b>bank</b>.test.com", Some(SPOOFED)),
        (ELSEWHERE, "www.shop.co.uk", Some(SPOOFED)),
        ("http://a.other.co.uk/", "www.shop.co.uk", Some(SPOOFED)),
        ("http://a.lure.net/x", "www.shown.org", Some(SPOOFED)),
        (ELSEWHERE, "https://www.bank.test.com/", Some(INSECURE)),
        (
            "http://elsewhere%00.test/",
            "bank.test.com",
            Some(NULL_BYTE),
        ),
        ("http://login.test.com/", "www.bank.test.com", None),
        ("http://a.shop.co.uk/", "www.shop.co.uk", None),
        (ELSEWHERE, "read more", None),
        (ELSEWHERE, "our partner bank.test.com is open", None),
        (ELSEWHERE, "www.mybank.test.com", None),
        (ELSEWHERE, "www.unlisted.com", None),
        ("http://a.lure.net/x", "www.unlisted.com", None),
        ("mailto:help@elsewhere.test", "www.bank.test.com", None),
    ] {
        assert_eq!(
            lists.found_for(leads_to, shows),
            expected.into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: {leads_to} shown as {shows}"
        );
    }
    let shown = "http://www.bank.test.com/";
    for (body, expected) in [
        (
            format!("<a href=\"{ELSEWHERE}\" title=\"{shown}\">go</a>"),
            Some(SPOOFED),
        ),
        (
            link(ELSEWHERE, &format!("<img src=\"{shown}\">")),
            Some(SPOOFED),
        ),
        (
            link(ELSEWHERE, &format!("<iframe src=\"{shown}\">")),
            Some(SPOOFED),
        ),
        (
            link(ELSEWHERE, &format!("<area href=\"{shown}\">")),
            Some(SPOOFED),
        ),
        (
            format!("<form action=\"{ELSEWHERE}\">{}</form>", link(shown, "go")),
            Some(SPOOFED),
        ),
        (
            format!(
                "<form action=\"{ELSEWHERE}\">{}</form>",
                link(ELSEWHERE, &format!("{shown} <img src=\"a.gif\">"))
            ),
            None,
        ),
        (
            format!(
                "<form action=\"{ELSEWHERE}\">{}</form>",
                link(
                    ELSEWHERE,
                    &format!("lost a card? <img src=\"a.gif\"> {shown}")
                )
            ),
            Some(SPOOFED),
        ),
        (
            link(
                ELSEWHERE,
                &format!("lost a card? <img src=\"a.gif\"> {shown}"),
            ),
            None,
        ),
        (format!("<img src=\"{shown}\">"), None),
        (link(shown, &format!("<img src=\"{shown}a.gif\">")), None),
    ] {
        assert_eq!(
            lists.found_in_a_page(&body),
            expected.into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: {body}"
        );
    }

    let input = lists.directory.join("shown");
    let message = page_mail(&link(ELSEWHERE, shown));
    write_file(&input, message.as_bytes()).unwrap();
    let native = native_verdict(&lists.compiled.image, &input).unwrap();
    assert_eq!(native.verdict, "detected", "{REQUIREMENT}: by default");
    path_tail_after_two_bytes_is_still_checked(REQUIREMENT);
}

fn path_tail_after_two_bytes_is_still_checked(requirement: &str) {
    let short_before_the_tail = Lists::of(
        "links-tail-after-two-bytes",
        &[("own.pdb", "R:rg([/?].*)\n")],
    );
    for (shows, expected) in [("www.shown.org", Some(SPOOFED)), ("www.unlisted.com", None)] {
        assert_eq!(
            short_before_the_tail.found_for(ELSEWHERE, shows),
            expected.into_iter().collect::<Vec<_>>(),
            "{requirement}: {shows} by a path tail after two bytes"
        );
    }
}

#[test]
fn a_link_an_allowed_line_names_is_not_reported_as_disguised() {
    const REQUIREMENT: &str = "A Link An Allowed Line Names Is Not Reported As Disguised";
    let lists = Lists::of(
        "links-allowed",
        &[
            ("own.pdb", "H:bank.test.com\n"),
            (
                "own.wdb",
                "M:mailer.net:www.bank.test.com\n\
X:.+\\.partner\\.net([/?].*)?:.+\\.bank\\.test\\.com([/?].*)?\n\
Y:.+\\.agent\\.net:www\\.bank\\.test\\.com\n",
            ),
        ],
    );
    for (leads_to, shows, reported) in [
        ("http://mailer.net/x", "www.bank.test.com", false),
        ("http://mailer.net/x", "bank.test.com", true),
        ("http://a.partner.net/x", "www.bank.test.com", false),
        ("http://partner.net/x", "www.bank.test.com", true),
        ("http://a.agent.net/", "www.bank.test.com", false),
        (ELSEWHERE, "www.bank.test.com", true),
    ] {
        assert_eq!(
            lists.found_for(leads_to, shows),
            reported.then_some(SPOOFED).into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: {leads_to} shown as {shows}"
        );
    }

    for (number, (allowed, reported)) in [
        (r".*partner\.net:www\.bank\.test\.com", false),
        (r"\<a\.partner.*:www\.bank\.test\.com", false),
        (r".*[[:alpha:]]artner.*:www\.bank\.test\.com", false),
        (r".*partner\.net:www\.bank\.test\.com\>", true),
        (r".*partner\.net:www\.bank\.test\.[[:alpha:]]om", true),
        (r".*partner\.net:www\.bank\.test\.[a-c]om", true),
        (r".*partner\.net:www\.bank\.test\.[a-d]om", false),
        (r".*partner\.net:www\.bank\.test\.c[a-o]m", true),
        (r"^a\.partner\.net:www\.bank\.test\.com", false),
        (r"^a\.partner.*:www\.bank\.test\.com", false),
        (r"(?i).*:www\.BANK\.test\.com", true),
        (r"(?i)www\.BANK.*com", false),
        (r".*:ww+\.bank\.test\.com", true),
        (r".*:www\.ban{1}k\.test\.com", true),
    ]
    .into_iter()
    .enumerate()
    {
        let lists = Lists::of(
            &format!("links-allowed-by-expression-{number}"),
            &[
                ("own.pdb", "H:bank.test.com\n"),
                ("own.wdb", &format!("X:{allowed}\n")),
            ],
        );
        assert_eq!(
            lists.found_for("http://a.partner.net/x", "www.bank.test.com"),
            reported.then_some(SPOOFED).into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: {allowed}"
        );
    }

    let without_its_case = Lists::of(
        "links-monitored-without-their-case",
        &[("own.pdb", "R:(?i)bank\\.test\\.com\n")],
    );
    for (shows, reported) in [
        ("www.ibank.test.com", true),
        ("www.bank.test.com", false),
        ("www.i)bank.test.com", false),
    ] {
        assert_eq!(
            without_its_case.found_for(ELSEWHERE, shows),
            reported.then_some(SPOOFED).into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: {shows} by an expression that starts with (?i)"
        );
    }

    for (partner, reported) in [("partne.net", true), ("partner.net", false)] {
        let allowed = partner.replace('.', r"\.");
        let lists = Lists::of(
            &format!("links-allowed-from-their-start-{partner}"),
            &[
                ("own.pdb", "H:bank.test.com\n"),
                (
                    "own.wdb",
                    &format!("X:^a\\.{allowed}:www\\.bank\\.test\\.com\n"),
                ),
            ],
        );
        assert_eq!(
            lists.found_for(&format!("http://a.{partner}/x"), "www.bank.test.com"),
            reported.then_some(SPOOFED).into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: a link of a.{partner}"
        );
    }
}

#[test]
fn a_link_in_mail_to_an_address_listed_by_its_digest_is_reported() {
    const REQUIREMENT: &str = "A Link In Mail To An Address Listed By Its Digest Is Reported";
    let monitored = format!(
        "S1:F:{}\nS2:F:{}\nS:F:{}\nS:W:{}\nS1:F:{}\n",
        digest("blocked.test/"),
        digest("a.lure.test/b/c.html"),
        digest("hostile.test/d/"),
        digest("allowed.test/"),
        digest("allowed.test/"),
    );
    let lists = Lists::of("links-listed", &[("own.gdb", &monitored)]);
    for (leads_to, expected) in [
        ("http://blocked.test/", Some(BLOCKED)),
        ("https://a.b.c.d.blocked.test/e?f", Some(BLOCKED)),
        ("http://a.b.c.d.e.blocked.test/", Some(BLOCKED)),
        ("http://a.b.c.d.unlisted.test/", None),
        ("http://a.lure.test/b/c.html?d", Some(SUSPECTED_PHISHING)),
        ("http://a.lure.test/b/d.html", None),
        ("http://hostile.test/d/e/f", Some(SUSPECTED_MALWARE)),
        ("http://hostile.test/", None),
        ("http://allowed.test/", None),
        ("http://unlisted.test/", None),
    ] {
        let found = lists.found_for(leads_to, "read more");
        assert_eq!(
            found.len(),
            usize::from(expected.is_some()),
            "{REQUIREMENT}: {leads_to}: {found:?}"
        );
        if let Some(expected) = expected {
            assert!(
                found[0].starts_with(expected),
                "{REQUIREMENT}: {leads_to}: {found:?}"
            );
        }
    }
    let listed_twice = |first: &str, second: &str| {
        let digest = digest("twice.test/");
        let lines = format!("{first}{digest}\n{second}{digest}\n");
        Lists::of("links-listed-twice", &[("own.gdb", &lines)])
            .found_for("http://twice.test/", "read more")
    };
    for (first, second) in [("S1:F:", "S:W:"), ("S:W:", "S1:F:"), ("S:F:", "S:W:")] {
        assert!(
            listed_twice(first, second).is_empty(),
            "{REQUIREMENT}: {first} then {second}"
        );
    }
    for (first, second, expected) in [
        ("S1:F:", "S2:F:", SUSPECTED_PHISHING),
        ("S2:F:", "S1:F:", BLOCKED),
        ("S1:F:", "S:F:", SUSPECTED_MALWARE),
    ] {
        let found = listed_twice(first, second);
        assert!(
            found.len() == 1 && found[0].starts_with(expected),
            "{REQUIREMENT}: {first} then {second}: {found:?}"
        );
    }
    let plain = |text: &str| lists.found_in(&mail("Content-Type: text/plain\r\n", text));
    assert_eq!(
        plain("see http://blocked.test/ today"),
        [BLOCKED],
        "{REQUIREMENT}: written in plain text"
    );
    assert!(
        plain("see http://unlisted.test/ today").is_empty(),
        "{REQUIREMENT}"
    );
}

fn no_link_is_checked_in_a_message_not_typed_as_mail(lists: &Lists, page: &str, requirement: &str) {
    let quoted = page.replace('=', "=3D");
    for not_typed_as_mail in [
        format!("name: x\nfrom: a\nto: b\n\n{page}\n"),
        format!("X-Odd: 1\nContent-Transfer-Encoding: quoted-printable\n\n{quoted}\n"),
    ] {
        assert_eq!(
            lists.found_in(&not_typed_as_mail),
            Vec::<String>::new(),
            "{requirement}: {not_typed_as_mail}"
        );
    }
}

#[test]
fn the_links_of_a_messages_text_are_checked_in_each_part_the_signature_format_checks() {
    const REQUIREMENT: &str =
        "The Links Of A Message's Text Are Checked In Each Part The Signature Format Checks";
    let lists = Lists::of("links-in-parts", &[("own.pdb", "H:bank.test.com\n")]);
    let page = format!("<html>{}</html>", link(ELSEWHERE, "www.bank.test.com"));
    let quoted = page.replace('=', "=3D");
    let in_two_parts = |headers: &str, body: &str| {
        mail(
            "Content-Type: multipart/mixed; boundary=B\r\n",
            &format!(
                "--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\n{headers}\r\n{body}\r\n--B--"
            ),
        )
    };
    let encoded = "Content-Transfer-Encoding: quoted-printable\r\n";
    let named = "Content-Type: text/html; name=\"a.html\"\r\n";
    let in_base64 = Base64::encode_string(page.as_bytes());
    let filled_to = |length: usize| {
        let filling = length.saturating_sub(page.len()) / FILLING_LINE.len();
        page.clone() + &FILLING_LINE.repeat(filling)
    };
    for (what, message, checked) in [
        ("a page", mail("Content-Type: text/html\r\n", &page), true),
        (
            "a plain body",
            mail("Content-Type: text/plain\r\n", &page),
            true,
        ),
        ("a body of no stated type", mail("", &page), true),
        (
            "an encoded page",
            mail(&format!("Content-Type: text/html\r\n{encoded}"), &quoted),
            true,
        ),
        (
            "a page part",
            in_two_parts("Content-Type: text/html\r\n", &page),
            true,
        ),
        (
            "an inline part",
            in_two_parts(
                "Content-Type: text/html\r\nContent-Disposition: inline\r\n",
                &page,
            ),
            true,
        ),
        (
            "an encoded plain part",
            in_two_parts(&format!("Content-Type: text/plain\r\n{encoded}"), &quoted),
            true,
        ),
        (
            "an attached page",
            in_two_parts(
                "Content-Type: text/html\r\nContent-Disposition: attachment\r\n",
                &page,
            ),
            false,
        ),
        (
            "a part that is not text",
            in_two_parts("Content-Type: application/octet-stream\r\n", &page),
            false,
        ),
        ("a page outside mail", page.clone(), false),
        (
            "a named part of no stated encoding, as written",
            in_two_parts(named, &page),
            false,
        ),
        (
            "a named part of no stated encoding, in base64",
            in_two_parts(named, &in_base64),
            true,
        ),
        (
            "a page a little smaller than the largest checked",
            mail(
                "Content-Type: text/html\r\n",
                &filled_to(LARGEST_PAGE_CHECKED - 100),
            ),
            true,
        ),
        (
            "a page a little larger than the largest checked",
            mail(
                "Content-Type: text/html\r\n",
                &filled_to(LARGEST_PAGE_CHECKED + 100),
            ),
            false,
        ),
    ] {
        assert_eq!(
            lists.found_in(&message),
            checked.then_some(SPOOFED).into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: {what}"
        );
    }
    no_link_is_checked_in_a_message_not_typed_as_mail(&lists, &page, REQUIREMENT);
}

#[test]
fn a_link_is_checked_beside_a_style_that_holds_images_or_is_not_wholly_read() {
    const REQUIREMENT: &str =
        "The Links Of A Message's Text Are Checked In Each Part The Signature Format Checks";
    const IMAGE: &str = "url(data:;base64,UElYRUxPTkU=)";
    let lists = Lists::of("links-beside-images", &[("own.pdb", "H:bank.test.com\n")]);
    let spoofed = link(ELSEWHERE, "www.bank.test.com");
    for style in [
        String::new(),
        IMAGE.to_owned(),
        format!("{IMAGE}{IMAGE}"),
        format!("url(data:;base64,QR==){IMAGE}"),
    ] {
        assert_eq!(
            lists.found_in_a_page(&format!("<style>{style}</style>{spoofed}")),
            [SPOOFED],
            "{REQUIREMENT}: {style}"
        );
    }
    let opened = format!("<html><body>{spoofed}<style>");
    for (style_ends_at, checked) in [(8_100, true), (8_172, false)] {
        let style = "x".repeat(style_ends_at - opened.len());
        let message = mail(
            "Content-Type: text/html\r\n",
            &format!("{opened}{style}</style> words"),
        );
        assert_eq!(
            lists.found_in(&message),
            checked.then_some(SPOOFED).into_iter().collect::<Vec<_>>(),
            "{REQUIREMENT}: a style that ends at {style_ends_at}"
        );
        let input = lists.directory.join("message");
        let scanned = native_scan(&lists.compiled.image, &[], &input).unwrap();
        assert_eq!(
            scanned["findings"]
                .to_string()
                .contains("web-page-cut-short-at-a-style-end"),
            !checked,
            "{REQUIREMENT}: {scanned}"
        );
    }
}

#[test]
fn checking_the_links_of_a_message_counts_against_the_scan_work_limit() {
    const REQUIREMENT: &str = "Checking The Links Of A Message Counts Against The Scan Work Limit";
    let many = link(ELSEWHERE, "www.unlisted.com").repeat(1_500);
    let part = format!("--B\r\nContent-Type: text/html\r\n\r\n<p>{many}\r\n");
    let message = mail(
        "Content-Type: multipart/mixed; boundary=B\r\n",
        &format!("{}--B--", part.repeat(20)),
    );
    let options = ["--max-scan-time", SHORT_SCAN_TIME_MILLISECONDS];
    let limits_reached = |lists: &Lists| {
        let input = lists.directory.join("many");
        write_file(&input, message.as_bytes()).unwrap();
        comparison_report_objects(&lists.compiled.image, &options, &input, &lists.directory)
            .unwrap()[0]["limits"]
            .clone()
    };
    let monitoring = Lists::of("links-many", &[("own.pdb", "H:bank.test.com\n")]);
    assert_eq!(
        limits_reached(&monitoring),
        serde_json::json!(["scan-time"]),
        "{REQUIREMENT}"
    );
    let not_monitoring = Lists::of(
        "links-many-unread",
        &[("own.ndb", "Own.Mark:0:*:5a5a5a51\n")],
    );
    assert_eq!(
        limits_reached(&not_monitoring),
        serde_json::json!([]),
        "{REQUIREMENT}: with no monitored address"
    );
}

#[test]
fn ordinary_mail_that_links_where_it_says_is_not_reported() {
    const REQUIREMENT: &str = "Ordinary Mail That Links Where It Says Is Not Reported";
    let official = official_image().unwrap();
    let directory = scratch_directory("links-ordinary").unwrap();
    let ordinary = [
        link("http://www.example.com/news", "www.example.com"),
        link("http://track.sender.test/c?id=1", "Read the whole story"),
        link("https://www.paypal.com/help", "https://www.paypal.com/"),
        link("https://history.paypal.com/statement", "www.paypal.com"),
    ]
    .concat();
    assert!(
        found_in(&official.image, &directory, &page_mail(&ordinary)).is_empty(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        found_in(
            &official.image,
            &directory,
            &page_mail(&link(ELSEWHERE, "http://www.paypal.com/"))
        ),
        [SPOOFED],
        "{REQUIREMENT}: while the same shown over a link elsewhere is"
    );
}
