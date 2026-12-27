#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_image::{Image, ImageBuilder, TopLevelDomain, UrlList, UrlPattern, UrlRule};
use debar_matching::{Link, LinkCheckError, LinkFinding, LinkFoundIn, LinkRules, WorkMeter};
use debar_platform::input::InputError;
use regex_syntax::hir::Hir;

const DOMAINS: [(&str, bool); 5] = [
    ("com", false),
    ("net", false),
    ("test", false),
    ("co", true),
    ("uk", true),
];

fn image_monitoring(hosts: &[&str]) -> Vec<u8> {
    image_of(
        hosts
            .iter()
            .map(|host| UrlRule {
                list: UrlList::Monitored,
                pattern: UrlPattern::Host(format!("{host}/").into_bytes()),
                never_matches: false,
            })
            .collect(),
    )
}

fn image_of(rules: Vec<UrlRule>) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    let domains = DOMAINS.map(|(name, belongs_to_a_country)| TopLevelDomain {
        name,
        ends_an_address: true,
        belongs_to_a_country,
    });
    builder.set_top_level_domains(&domains).unwrap();
    for rule in rules {
        builder.add_url_rule(rule);
    }
    builder.finish().unwrap()
}

fn finding(image: &Image<'_>, goes_to: &str, shows: &str) -> Option<LinkFinding> {
    finding_for(image, goes_to, shows.as_bytes(), LinkFoundIn::AnAnchor)
}

fn finding_for(
    image: &Image<'_>,
    goes_to: &str,
    shows: &[u8],
    found_in: LinkFoundIn,
) -> Option<LinkFinding> {
    let link = Link {
        goes_to: goes_to.as_bytes().into(),
        shows: shows.into(),
        found_in,
    };
    let work = WorkMeter::unlimited();
    LinkRules::of(image, &work)
        .unwrap()
        .finding_in(&link, &work)
        .unwrap()
}

#[test]
fn a_shown_address_is_read_through_the_ways_mail_programs_write_it() {
    let image = image_monitoring(&["bank.com", "shop.co.uk"]);
    let image = Image::open(&image).unwrap();
    for (shows, monitored) in [
        ("www.bank.com", true),
        ("HTTP://WWW.BANK.COM/A", true),
        ("http:\\\\www.bank.com\\a", true),
        ("w w w . b a n k . c o m", true),
        ("visit bank.com", true),
        ("<www.bank.com>", true),
        ("www%2ebank%2ecom", true),
        ("(www.bank.com)", true),
        ("http://www.bank.com:80/a?b", true),
        ("www.bank.com.click.here", true),
        ("shop.co.uk", true),
        ("mybank.com", false),
        ("visit bank.com today", false),
        ("me@bank.com", false),
        ("http://me@bank.com/", true),
        ("http://a@b@bank.com/", true),
        ("http://bank.com@unlisted.com/", false),
        ("bank", false),
        ("bank.com.net", false),
        ("", false),
    ] {
        assert_eq!(
            finding(&image, "http://elsewhere.test/", shows),
            monitored.then_some(LinkFinding::ShownAsAMonitoredDomain),
            "{shows}"
        );
    }
}

#[test]
fn a_link_is_compared_by_the_registered_domain_it_leads_to() {
    let image = image_monitoring(&["bank.com", "shop.co.uk"]);
    let image = Image::open(&image).unwrap();
    for (goes_to, shows, reported) in [
        ("http://bank.com/", "www.bank.com", false),
        ("http://a.b.bank.com/", "bank.com", false),
        ("http://a@b.bank.com/", "www.bank.com", false),
        ("http://bank.com@elsewhere.test/", "www.bank.com", true),
        ("http://elsewhere.test@bank.com/", "www.bank.com", false),
        ("http://@@@elsewhere.test/", "www.bank.com", true),
        ("http://elsewhere.test/@bank.com", "www.bank.com", true),
        ("http://:80@elsewhere.test/", "www.bank.com", true),
        ("http://10.0.0.1/", "www.bank.com", true),
        ("http://a.shop.co.uk/", "www.shop.co.uk", false),
        ("http://a.other.co.uk/", "www.shop.co.uk", true),
        ("bank.com", "www.bank.com", false),
        ("elsewhere.test/a", "www.bank.com", true),
        ("/a/b", "www.bank.com", false),
        ("http://a..test/", "www.bank.com", false),
        ("mailto:a@elsewhere.test", "www.bank.com", false),
    ] {
        assert_eq!(
            finding(&image, goes_to, shows),
            reported.then_some(LinkFinding::ShownAsAMonitoredDomain),
            "{goes_to} shown as {shows}"
        );
    }
}

#[test]
fn a_shown_byte_is_read_by_its_low_seven_bits() {
    let image = image_monitoring(&["bank.com"]);
    let image = Image::open(&image).unwrap();

    assert_eq!(
        finding_for(
            &image,
            "http://elsewhere.test/",
            b"www.b\xe1nk.com",
            LinkFoundIn::AnAnchor
        ),
        Some(LinkFinding::ShownAsAMonitoredDomain)
    );
}

#[test]
fn only_the_text_of_a_link_is_said_to_be_shown_as_secure() {
    let image = image_monitoring(&["bank.com"]);
    let image = Image::open(&image).unwrap();
    for (found_in, expected) in [
        (LinkFoundIn::AnAnchor, Some(LinkFinding::ShownAsSecure)),
        (LinkFoundIn::APicture, None),
        (LinkFoundIn::AnotherElement, None),
    ] {
        assert_eq!(
            finding_for(
                &image,
                "http://www.bank.com/",
                b"https://www.bank.com/",
                found_in
            ),
            expected,
            "{found_in:?}"
        );
    }
}

#[test]
fn only_an_image_that_monitors_an_address_asks_for_links() {
    let monitoring = image_monitoring(&["bank.com"]);
    assert!(
        Image::open(&monitoring)
            .unwrap()
            .monitors_addresses()
            .unwrap()
    );
    let not_monitoring = image_monitoring(&[]);
    assert!(
        !Image::open(&not_monitoring)
            .unwrap()
            .monitors_addresses()
            .unwrap()
    );
}

fn hir(expression: &str) -> Hir {
    regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(expression)
        .unwrap()
}

fn image_monitoring_expression(expression: &str, ending: Option<&str>) -> Vec<u8> {
    image_of(vec![UrlRule {
        list: UrlList::Monitored,
        pattern: UrlPattern::Expression {
            text: expression.as_bytes().to_vec(),
            expression: hir(expression),
            ending: ending.map(hir),
        },
        never_matches: false,
    }])
}

fn link_shown_as(shows: &str) -> Link {
    Link {
        goes_to: b"http://elsewhere.test/".as_slice().into(),
        shows: shows.as_bytes().into(),
        found_in: LinkFoundIn::AnAnchor,
    }
}

fn units_of_each_check(image: &[u8], checks: usize) -> Vec<u64> {
    let image = Image::open(image).unwrap();
    let work = WorkMeter::unlimited();
    let rules = LinkRules::of(&image, &work).unwrap();
    let link = link_shown_as("www.bank.com");
    (0..checks)
        .map(|_| {
            let before = work.spent();
            assert_eq!(
                rules.finding_in(&link, &work).unwrap(),
                Some(LinkFinding::ShownAsAMonitoredDomain)
            );
            work.spent().saturating_sub(before)
        })
        .collect()
}

const LONG_CHOICE: &str = "(?:[a-z]{40}[0-9]{40}){40}|[.]com/";
const TOO_LARGE_FOR_THE_IMAGE: &str = "[.]com/|a.{60}[a-f].{60}[a-f].{60}";
const TOO_LARGE_WITH_MANY_STATES: &str = "[.]com/|a.{60}[a-f].{60}[a-f].{60}|q{30000}";
const MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 70;
const FEWEST_INSTRUCTIONS_MAKING_ROOM_FOR_A_STATE: u64 = 5;
const FEWEST_INSTRUCTIONS_MAKING_A_STATE: u64 = 2_000;
const FEWEST_INSTRUCTIONS_COMPILING_A_STATE: u64 = 700;

#[test]
fn an_expression_compiled_for_the_first_link_is_charged_once_by_its_size() {
    for (image, states_at_least) in [
        (
            image_monitoring_expression("[.]com/", Some(LONG_CHOICE)),
            3_200,
        ),
        (
            image_monitoring_expression(TOO_LARGE_FOR_THE_IMAGE, None),
            180,
        ),
        (
            image_monitoring_expression(TOO_LARGE_WITH_MANY_STATES, None),
            30_000,
        ),
    ] {
        let units = units_of_each_check(&image, 3);
        let compiling = units[0].saturating_sub(units[1]);
        assert!(
            compiling * MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR
                >= states_at_least * FEWEST_INSTRUCTIONS_COMPILING_A_STATE,
            "{units:?}"
        );
        assert!(units[1].abs_diff(units[2]) <= 1, "{units:?}");
    }
}

fn units_of_making_room_for(states: u64) -> u64 {
    states * FEWEST_INSTRUCTIONS_MAKING_ROOM_FOR_A_STATE / MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR
}

#[test]
fn each_later_search_for_an_ending_is_charged_for_room_for_every_state_of_it() {
    let few = image_monitoring_expression("[.]com/", Some("[.]com/"));
    let many = image_monitoring_expression("[.]com/", Some("[.]com/|q{30000}"));
    let few = units_of_each_check(&few, 2)[1];
    let many = units_of_each_check(&many, 2)[1];
    assert!(
        many.saturating_sub(few) >= units_of_making_room_for(30_000),
        "{few} {many}"
    );
}

#[test]
fn the_room_an_expression_is_searched_in_is_charged_once_since_it_is_kept() {
    let few = image_monitoring_expression(TOO_LARGE_FOR_THE_IMAGE, None);
    let many = image_monitoring_expression(TOO_LARGE_WITH_MANY_STATES, None);
    let few = units_of_each_check(&few, 3);
    let many = units_of_each_check(&many, 3);
    let to_compile =
        30_000 * FEWEST_INSTRUCTIONS_COMPILING_A_STATE / MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR;
    assert!(
        many[0].saturating_sub(few[0]) >= to_compile + units_of_making_room_for(30_000),
        "{few:?} {many:?}"
    );
    for later in [1, 2] {
        assert!(
            many[later].abs_diff(few[later]) <= units_of_making_room_for(30_000) / 10,
            "{few:?} {many:?}"
        );
    }
}

#[test]
fn the_states_a_search_for_an_ending_makes_are_charged() {
    let without = image_monitoring_expression("[.]com/", None);
    let with = image_monitoring_expression("[.]com/", Some("[.]com/"));
    let without = units_of_each_check(&without, 2)[1];
    let with = units_of_each_check(&with, 2)[1];
    assert!(
        with.saturating_sub(without) * MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR
            >= 5 * FEWEST_INSTRUCTIONS_MAKING_A_STATE,
        "{without} {with}"
    );
}

#[test]
fn an_expression_is_not_compiled_for_a_link_once_the_work_allowed_is_spent() {
    let image = image_monitoring_expression("[.]com/", Some(LONG_CHOICE));
    let image = Image::open(&image).unwrap();
    let work = WorkMeter::allowing(5_000);
    let rules = LinkRules::of(&image, &work).unwrap();
    assert!(matches!(
        rules.finding_in(&link_shown_as("www.bank.com"), &work),
        Err(LinkCheckError::Input(InputError::WorkSpent))
    ));
}

#[test]
fn an_address_is_compared_with_the_text_it_must_end_with() {
    for (ending, shows, reported) in [
        ("bank[.]com/", "www.bank.com", true),
        ("bank[.]net/", "www.bank.com", false),
        ("bank", "www.bank.com", true),
        ("[a-z]{3,}[.]com/", "ab.com", false),
        ("[a-z]{3,}[.]com/", "www.abc.com", true),
    ] {
        let image = image_monitoring_expression("[.]com/", Some(ending));
        let image = Image::open(&image).unwrap();
        assert_eq!(
            finding(&image, "http://elsewhere.test/", shows).is_some(),
            reported,
            "{shows} by {ending}"
        );
    }
}

#[test]
fn a_line_whose_ending_the_address_lacks_leaves_the_lines_after_it_to_be_tried() {
    let expression = |list, expression: &str, ending: Option<&str>| UrlRule {
        list,
        pattern: UrlPattern::Expression {
            text: expression.as_bytes().to_vec(),
            expression: hir(expression),
            ending: ending.map(hir),
        },
        never_matches: false,
    };
    let lacking = || expression(UrlList::Allowed, "bank[.]com/", Some("bank[.]net/"));
    let allowing = || expression(UrlList::Allowed, "www[.]bank[.]com/", None);
    for (allowed, reported) in [
        (vec![lacking()], true),
        (vec![lacking(), allowing()], false),
        (vec![allowing(), lacking()], false),
    ] {
        let monitored = expression(UrlList::Monitored, "[.]com/", None);
        let image = image_of(std::iter::once(monitored).chain(allowed).collect());
        let image = Image::open(&image).unwrap();
        assert_eq!(
            finding(&image, "http://elsewhere.test/", "www.bank.com").is_some(),
            reported
        );
    }
}

#[test]
fn an_address_that_could_still_end_as_asked_is_taken_to_from_its_thirty_second_byte() {
    let image = image_monitoring_expression("[.]com/", Some("q[a-z.]{40}[.]com/"));
    let image = Image::open(&image).unwrap();
    for (letters, bytes_looked_up, reported) in [(22, 31, false), (23, 32, true)] {
        let shows = format!("www.{}.com", "a".repeat(letters));
        assert_eq!(shows.len() + 1, bytes_looked_up);
        assert_eq!(
            finding(&image, "http://elsewhere.test/", &shows).is_some(),
            reported,
            "{shows}"
        );
    }
}

#[test]
fn an_ending_of_more_states_than_a_search_usually_keeps_room_for_is_still_searched() {
    let image = image_monitoring_expression("[.]com/", Some("[.]com/|q{150000}"));
    let image = Image::open(&image).unwrap();
    assert_eq!(
        finding(&image, "http://elsewhere.test/", "www.bank.com"),
        Some(LinkFinding::ShownAsAMonitoredDomain)
    );
}
