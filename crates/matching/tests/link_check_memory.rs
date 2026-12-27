#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::alloc::System;

use cap::Cap;
use debar_image::{Image, ImageBuilder, TopLevelDomain, UrlList, UrlPattern, UrlRule};
use debar_matching::{Link, LinkFinding, LinkFoundIn, LinkRules, WorkMeter};
use regex_syntax::hir::Hir;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MOST_KEPT_BETWEEN_LINKS: usize = 4 * 1024 * 1024;

fn hir(expression: &str) -> Hir {
    regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(expression)
        .unwrap()
}

fn image_allowing(expressions: usize, too_large_for_a_table: &str) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    let domains = ["org", "test"].map(|name| TopLevelDomain {
        name,
        ends_an_address: true,
        belongs_to_a_country: false,
    });
    builder.set_top_level_domains(&domains).unwrap();
    builder.add_url_rule(UrlRule {
        list: UrlList::Monitored,
        pattern: UrlPattern::Expression {
            text: b"[.]org/".to_vec(),
            expression: hir("[.]org/"),
            ending: None,
        },
        never_matches: false,
    });
    for index in 0..expressions {
        let expression = format!("{too_large_for_a_table}z{index}/");
        builder.add_url_rule(UrlRule {
            list: UrlList::Allowed,
            pattern: UrlPattern::Expression {
                text: expression.clone().into_bytes(),
                expression: hir(&expression),
                ending: None,
            },
            never_matches: false,
        });
    }
    builder.finish().unwrap()
}

fn letters(seed: usize, count: usize) -> String {
    let mut state = u32::try_from(seed).unwrap().wrapping_add(1);
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            char::from(b'a' + u8::try_from(state >> 16 & 7).unwrap())
        })
        .collect()
}

#[test]
fn what_is_kept_of_the_address_expressions_between_links_does_not_grow_with_their_number() {
    let of_many_byte_classes: Vec<String> = (0x80..=0xffu8)
        .step_by(2)
        .map(|byte| format!("\\x{byte:02x}"))
        .collect();
    let that_fills_its_cache = format!("(?:[a-d][a-y]{{200}}|[{}])", of_many_byte_classes.concat());
    for (expressions, links, (of_the_host, of_the_shown), too_large_for_a_table) in [
        (60, 40, (0, 50), "b[a-y]{200}"),
        (60, 10, (0, 50), "b[a-y]{3000}"),
        (4, 3, (0, 50), "b(?:[a-y]{0,255}){120}"),
        (20, 1, (800, 1010), &that_fills_its_cache),
        (20, 2, (900, 1010), &that_fills_its_cache),
    ] {
        let image = image_allowing(expressions, too_large_for_a_table);
        let image = Image::open(&image).unwrap();
        let work = WorkMeter::unlimited();
        let rules = LinkRules::of(&image, &work).unwrap();
        let before = ALLOCATOR.allocated();
        let mut most = 0;
        for index in 0..links {
            let link = Link {
                goes_to: format!("http://evil{index}{}.test/", letters(index, of_the_host))
                    .as_bytes()
                    .into(),
                shows: format!("www.{}.org", letters(index + links, of_the_shown))
                    .as_bytes()
                    .into(),
                found_in: LinkFoundIn::AnAnchor,
            };
            assert_eq!(
                rules.finding_in(&link, &work).unwrap(),
                Some(LinkFinding::ShownAsAMonitoredDomain)
            );
            drop(link);
            most = most.max(ALLOCATOR.allocated().saturating_sub(before));
        }
        assert!(
            most <= MOST_KEPT_BETWEEN_LINKS,
            "{most} bytes kept of {expressions} expressions {too_large_for_a_table}"
        );
    }
}
