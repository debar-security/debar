#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use debar_image::{Image, ImageBuilder, TopLevelDomain, UrlList, UrlPattern, UrlRule};
use debar_matching::{Link, LinkFinding, LinkFoundIn, LinkRules, WorkMeter};

const DOMAINS: [(&str, bool); 5] = [
    ("com", false),
    ("net", false),
    ("test", false),
    ("co", true),
    ("uk", true),
];

fn image_monitoring(hosts: &[&str]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    let domains = DOMAINS.map(|(name, belongs_to_a_country)| TopLevelDomain {
        name,
        ends_an_address: true,
        belongs_to_a_country,
    });
    builder.set_top_level_domains(&domains).unwrap();
    for host in hosts {
        builder.add_url_rule(UrlRule {
            list: UrlList::Monitored,
            pattern: UrlPattern::Host(format!("{host}/").into_bytes()),
            never_matches: false,
        });
    }
    builder.finish().unwrap()
}

fn finding(image: &Image<'_>, goes_to: &str, shows: &str) -> Option<LinkFinding> {
    let link = Link {
        goes_to: goes_to.as_bytes().into(),
        shows: shows.as_bytes().into(),
        found_in: LinkFoundIn::AnAnchor,
    };
    LinkRules::of(image)
        .unwrap()
        .finding_in(&link, &WorkMeter::unlimited())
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
