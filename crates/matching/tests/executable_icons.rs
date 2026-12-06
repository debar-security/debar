#![forbid(unsafe_code)]

use std::error::Error;

use debar_image::{IconGroup, IconGroupNames, IconGroups, IconMetrics, IconPoint, IconSignature};
use debar_matching::{IconLikeness, IconSpread, MeasuredIcon, MeasuredPoint, WorkMeter};
use debar_platform::input::InputError;

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

const MODEL_CASES: [(&str, &str, bool); 27] = [
    (
        "10ce90101ce90105ce901090f707000f709092330704ff0101ff0105ff0109a7070aaa0700b10704b609068d05068c040b06090009090b1d02082c083029",
        "10ce90101ce90105ce901090f707000f709092330704ff0101ff0105ff0109a7070aaa0700b10704b609068d05068c040b06090009090b1d02082c083029",
        true,
    ),
    (
        "18026060f01a0c0b0080007000060f0020c0b0050007fd000cfc0f0efc0000dd080cf30506f80e0c7606095e000d291011000000000600000c0000000000",
        "18026060f01a0c0b0080007000060f0020c0b0050007fd000cfc0f0efc0000dd080cf30506f80e0c7606095e000d291011000000000600000c0000000000",
        true,
    ),
    (
        "20d8d0000d8d0800d8d10005160a16530040e8940216e4040ed90116d10000a20a16a41510c50c0e771512590c174b0b0f00000000080000100001125063",
        "20d8d0000d8d0800d8d10005160a16530040e8940216e4040ed90116d10000a20a16a41510c50c0e771512590c174b0b0f00000000080000100001125063",
        true,
    ),
    (
        "12ec20000ec20400ec208008fc06049280004b8c0b09fc0000fc0400fc0800d70b08df0004df04047b0b09670804410708000c0000000d00040d282e0e64",
        "10ec20000ec20400ec208008fc06049280004b8c0b09fc0000fc0400fc0800d70b08df0004df04047b0b09670804410708000c0000000d00040d282e0e64",
        true,
    ),
    (
        "12ec20000ec20400ec208008fc06049280004b8c0b09fc0000fc0400fc0800d70b08df0004df04047b0b09670804410708000c0000000d00040d282e0e64",
        "18ec20000ec20400ec208008fc06049280004b8c0b09fc0000fc0400fc0800d70b08df0004df04047b0b09670804410708000c0000000d00040d282e0e64",
        false,
    ),
    (
        "1082f04077e5040b79c000079c000079c040079c0800ae0407a4040b9a00009a00009a04009a08006e05082f05040f0908000000000400000800011d4664",
        "1082f0807896040b685000079c000679c00005cf0800ae000652040b9a00015b0000a201009a0a035705082f05040f0a08000000000400000802011d4663",
        false,
    ),
    (
        "1082f04077e5040b79c000079c000079c040079c0800ae0407a4040b9a00009a00009a04009a08006e05082f05040f0908000000000400000800011d4664",
        "1082f0807896040b685000079c000679c00005cf0800ae000752040b9a00015b0000a201009a0a025705082f05040f0a08000000000400000802011d4663",
        true,
    ),
    (
        "189f700009f706009f70c0056000097ab000f9330609db0009d9000fd70609d70000d70600d70c0064020d61020708080a000000000600000c00073e1e64",
        "189f70400de80100bbe0c015600b0991b000f8c50609db0009d9000fd70609d70004d70600a00c009d020db6020708080a090000000600000c04073e1c64",
        false,
    ),
    (
        "189f700009f706009f70c0056000097ab000f9330609db0009d9000fd70609d70000d70600d70c0064020d61020708080a000000000600000c00073e1e64",
        "189f70300de80000a010c01560070791b000f8c50609db0009d9000ff60609d70004d70600a00c0050020db6020700080a090000000600000c040c3e1664",
        true,
    ),
    (
        "20bef0b09ae70202ae7020a59b140759b140f6210000cd0000c50017bd1200a70202a70a02a7020a6a0d0c24050c17130400040400041401000c4c180043",
        "209e00b0cae70205ae7000a59b190542c140f6210002cd0000c50612bd0d00a70202d30d027d00026a0b0c2405081d12021001040003144c000c45190646",
        false,
    ),
    (
        "20bef0b09ae70202ae7020a59b140759b140f6210000cd0000c50017bd1200a70202a70a02a7020a6a0d0c24050c17130400040400041401000c4c180043",
        "209e00b0cae70205ae7000a59b190542c140f6210002cd0000c50012bd0d00a70202d30d027d00026a0b0c2405081d12021001040003144c000c45190646",
        true,
    ),
    (
        "2001202090120b09006060100a020900e0b090100601f1030bdb0000db08006e16036e1617760a087c13113905112c1409001300010000030b0000000000",
        "2001206090120b0900602011e7070300e0b090100601f1030bdb0100ef08006e1603511616760a084913115b05112c1409471300010800390b0004050000",
        false,
    ),
    (
        "2001202090120b09006060100a020900e0b090100601f1030bdb0000db08006e16036e1617760a087c13113905112c1409001300010000030b0000000000",
        "2001206090120b0900602011e7060300e0b090100601f1030bdb0100ef08006e1603511617760a084913115b05112c1409471300010800030b0004050000",
        true,
    ),
    (
        "1000406070000000000000000006070000000000000091090b1f00001f04001f00001f04001f08008a090b28050b0d0a0700000000040000080000000000",
        "1000406070000000000000000006070000000000000091090b1f00001f04051f00001f04001f08008a090b28050b0d0a01000000000a0000080000000000",
        false,
    ),
    (
        "1000406070000000000000000006070000000000000091090b1f00001f04001f00001f04001f08008a090b28050b0d0a0700000000040000080000000000",
        "1000009071f40a0000000000000607000000000000005f090b1f00001f05065200000004000008005e090b28050b0d0b015d0000670a010008000c090e00",
        true,
    ),
    (
        "10e660000e660400e660800c270207c270607dd6020bf40000f40400f40800c80207c80607e9020b5c01095c0709520205000000000400000800084d0e64",
        "10e660000d0b0400e660400c27080c9ea0607dd6020bfc0000f40400f408009e0207c80607e902097801095c0b09520200000000000400000500074e0e5f",
        false,
    ),
    (
        "10e660000e660400e660800c270207c270607dd6020bf40000f40400f40800c80207c80607e9020b5c01095c0709520205000000000400000800084d0e64",
        "10e660000d0b0400e660400c27020cc270607dd6020bf40000f40400f40800c80207c80607e902095c01095c0b09520200000000000400000500084d0e5f",
        true,
    ),
    (
        "186e3070b6b410006ad030339d07113d80e0a42f0c01e60a01e60111e51003c5070ccd0203ce0f096b1004660907560a0d270000310a0034000e20232131",
        "186e3010b7a510006ad030028d05153d80d0a42f0c01e60e01e60111e51003bb0507bf0207ce0f146b1004660907560b0d000000310a0034000e20232127",
        false,
    ),
    (
        "186e3070b6b410006ad030339d07113d80e0a42f0c01e60a01e60111e51003c5070ccd0203ce0f096b1004660907560a0d270000310a0034000e20232131",
        "186e3010b71b10006ad030028d05132730d0a42f0c01e60e01e60111e61003bb0507b30207f30f14731004660907560b0d000000310a0034000e20232127",
        true,
    ),
    (
        "206c9060c6bc120768e101740d041343c160f47c0c00e6160ee5010ae31003cc0401cd0013cf0b1067040c660d046516073b00003f09003f0b1722202230",
        "206c9061085d17017da11173f50713247161147c1000e6160e71050ae31403f10400bf0513cf0b1067050c960d01241b076200040004033f0b171e1f212f",
        false,
    ),
    (
        "206c9060c6bc120768e101740d041343c160f47c0c00e6160ee5010ae31003cc0401cd0013cf0b1067040c660d046516073b00003f09003f0b1722202230",
        "206c9061085d12015d711173f50713247160b47c1000e6160e71050ae31403f10600bf0513cf0b10670509960b01241b066200040004033f0b17231f212f",
        true,
    ),
    (
        "1007c010b077060b0700107051010b055060b0680107f00000e10400e10800210608210a08c402028b0a0b8801017d0a011204031708034c030a00000000",
        "1007c000a077060b0700107051010b055010b0680107f00000fe0400e10800000608780908c402028b080b880101790a011203001707005f040a00000600",
        false,
    ),
    (
        "1007c010b077060b0700107051010b055060b0680107f00000e10400e10800210608210a08c402028b0a0b8801017d0a011204031708034c030a00000000",
        "1007c000b077060b0700107051010b055060b0680107f00000fe0400e10800000608780908c402028b080b880101790a011203001707001f040a00000300",
        true,
    ),
    (
        "2082b12077660a0b73d0a0008103140890c140a01514f40306f30b03f31609c61414cb0114cd0c1460020d58160257150d1c00171d111724081700095a25",
        "2082b12057660a0b73d0500081050f089010e0a01514f40306f30b03f31a09c61a16cb011ab90c1960060d581a005715071c00180017172408170209572e",
        false,
    ),
    (
        "2082b12077660a0b73d0a0008103140890c140a01514f40306f30b03f31609c61414cb0114cd0c1460020d58160257150d1c00171d111724081700095a25",
        "2082b12057660a0b73d0500081050f089010e0a01514f40306f30b03f31609c61a14cb011ab90c1960060d581a005715071c00180017172408170209572e",
        true,
    ),
    (
        "10fe80404fe80804fe80408000000000004000000800ff0000ff0400ff0800ff0000ff0400ff08008c03098c09098c030303060608000013000b64000019",
        "10fe80404fe80804fe80408000000000004000000800ff0000ff0400ff0800ff0000ff0400ff08008c03098c09098c030303060608000013000b64000019",
        true,
    ),
    (
        "20066150d0610315061151503a150d03a031503a1515ff0a0abf0000af00170f04040f14040f0414670b03670b1566030d010c0c3700003a080000000000",
        "20066150d0610315061151503a150d03a031503a1515ff0a0abf0000af00170f04040f14040f0414670b03670b1566030d010c0c3700003a080000000000",
        true,
    ),
];

struct Fields<'t> {
    text: &'t str,
}

impl Fields<'_> {
    fn next(&mut self, digits: usize) -> Outcome<u32> {
        let field = self.text.get(..digits).ok_or("the metrics end early")?;
        self.text = self.text.get(digits..).ok_or("the metrics end early")?;
        Ok(u32::from_str_radix(field, 16)?)
    }

    fn points(&mut self, average_digits: usize) -> Outcome<[MeasuredPoint; 3]> {
        let mut points = [MeasuredPoint::default(); 3];
        for point in &mut points {
            *point = MeasuredPoint {
                average: self.next(average_digits)?,
                x: self.next(2)?,
                y: self.next(2)?,
            };
        }
        Ok(points)
    }
}

fn measured_icon(text: &str) -> Outcome<MeasuredIcon> {
    let mut fields = Fields { text };
    Ok(MeasuredIcon {
        side: fields.next(2)?,
        colour: fields.points(3)?,
        gray: fields.points(3)?,
        bright: fields.points(2)?,
        dark: fields.points(2)?,
        edge: fields.points(2)?,
        no_edge: fields.points(2)?,
        spread: IconSpread {
            red: fields.next(2)?,
            green: fields.next(2)?,
            blue: fields.next(2)?,
            coloured_share: fields.next(2)?,
        },
    })
}

fn listed(points: [MeasuredPoint; 3]) -> Outcome<[IconPoint; 3]> {
    let mut listed = [IconPoint::default(); 3];
    for (slot, point) in listed.iter_mut().zip(points) {
        *slot = IconPoint {
            average: u16::try_from(point.average)?,
            x: u8::try_from(point.x)?,
            y: u8::try_from(point.y)?,
        };
    }
    Ok(listed)
}

fn icon_signature(
    name: &str,
    first_group: u16,
    second_group: u16,
    text: &str,
) -> Outcome<IconSignature> {
    let icon = measured_icon(text)?;
    Ok(IconSignature {
        name: name.to_owned(),
        first_group,
        second_group,
        metrics: IconMetrics {
            edge_length: u8::try_from(icon.side)?,
            colour: listed(icon.colour)?,
            gray: listed(icon.gray)?,
            bright: listed(icon.bright)?,
            dark: listed(icon.dark)?,
            edge: listed(icon.edge)?,
            no_edge: listed(icon.no_edge)?,
            red_sum: u8::try_from(icon.spread.red)?,
            green_sum: u8::try_from(icon.spread.green)?,
            blue_sum: u8::try_from(icon.spread.blue)?,
            colour_count: u8::try_from(icon.spread.coloured_share)?,
        },
    })
}

fn groups_of(signatures: Vec<IconSignature>) -> IconGroups {
    IconGroups {
        first: vec![b"G1".to_vec(), b"H1".to_vec()],
        second: vec![b"G2".to_vec(), b"H2".to_vec()],
        signatures,
    }
}

const UNLIKE_ITS_SIGNATURE: usize = 5;

const EVERY_GROUP: IconGroupNames<&[u8]> = IconGroupNames {
    first: None,
    second: None,
};

fn any_icon_matches(
    signatures: &IconGroups,
    named: IconGroupNames<&[u8]>,
    icons: &[MeasuredIcon],
) -> bool {
    likeness(signatures, icons)
        .any_alike(named, &WorkMeter::unlimited())
        .is_ok_and(|alike| alike)
}

fn likeness(signatures: &IconGroups, icons: &[MeasuredIcon]) -> IconLikeness {
    let mut likeness = IconLikeness::of(signatures.clone());
    likeness.set_icons(icons.to_vec());
    likeness
}

#[test]
fn an_icon_matches_a_signature_exactly_when_its_confidence_reaches_the_size_threshold() -> Outcome {
    for (icon, signature, matches) in MODEL_CASES {
        let groups = groups_of(vec![icon_signature("Case", 0, 0, signature)?]);
        assert_eq!(
            any_icon_matches(&groups, EVERY_GROUP, &[measured_icon(icon)?]),
            matches,
            "{signature}"
        );
    }
    Ok(())
}

#[test]
fn only_signatures_in_both_named_groups_are_compared() -> Outcome {
    let (icon, signature, _) = MODEL_CASES[0];
    let icons = [measured_icon(icon)?];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let named = |first: Option<&'static str>, second: Option<&'static str>| IconGroupNames {
        first: first.map(|name| IconGroup::Named(name.as_bytes())),
        second: second.map(|name| IconGroup::Named(name.as_bytes())),
    };
    assert!(any_icon_matches(&groups, named(Some("G1"), None), &icons));
    assert!(any_icon_matches(&groups, named(None, Some("G2")), &icons));
    assert!(any_icon_matches(
        &groups,
        named(Some("G1"), Some("G2")),
        &icons
    ));
    assert!(!any_icon_matches(&groups, named(Some("H1"), None), &icons));
    assert!(!any_icon_matches(
        &groups,
        named(Some("G1"), Some("H2")),
        &icons
    ));
    assert!(!any_icon_matches(
        &groups,
        named(Some("NOSUCH"), None),
        &icons
    ));
    assert!(!any_icon_matches(&groups, named(None, Some("G1")), &icons));
    Ok(())
}

#[test]
fn any_icon_of_the_program_may_match() -> Outcome {
    let (icon, signature, _) = MODEL_CASES[0];
    let (other, _, _) = MODEL_CASES[2];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let icons = [measured_icon(other)?, measured_icon(icon)?];
    assert!(any_icon_matches(&groups, EVERY_GROUP, &icons));
    assert!(!any_icon_matches(&groups, EVERY_GROUP, &icons[..1]));
    Ok(())
}

#[test]
fn no_icon_matches_when_no_icon_signature_is_loaded() -> Outcome {
    let (icon, _, _) = MODEL_CASES[0];
    assert!(!any_icon_matches(
        &IconGroups::default(),
        EVERY_GROUP,
        &[measured_icon(icon)?]
    ));
    Ok(())
}

#[test]
fn a_field_naming_any_group_admits_every_group() -> Outcome {
    let (icon, signature, _) = MODEL_CASES[0];
    let icons = [measured_icon(icon)?];
    let groups = groups_of(vec![icon_signature("Self", 1, 1, signature)?]);
    let any_first = IconGroupNames {
        first: Some(IconGroup::Any),
        second: None,
    };
    let any_both = IconGroupNames {
        first: Some(IconGroup::Any),
        second: Some(IconGroup::Any),
    };
    let any_and_wrong = IconGroupNames {
        first: Some(IconGroup::Any),
        second: Some(IconGroup::Named(b"G2".as_slice())),
    };
    assert!(any_icon_matches(&groups, any_first, &icons));
    assert!(any_icon_matches(&groups, any_both, &icons));
    assert!(!any_icon_matches(&groups, any_and_wrong, &icons));
    Ok(())
}

#[test]
fn each_signature_is_compared_with_the_icons_once_and_charged_before_it_is() -> Outcome {
    let (other, signature, _) = MODEL_CASES[UNLIKE_ITS_SIGNATURE];
    let icons = vec![measured_icon(other)?; 8];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let work = WorkMeter::unlimited();
    let mut compared = likeness(&groups, &icons);
    assert!(!compared.any_alike(EVERY_GROUP, &work)?);
    let one_comparison_set = work.spent();
    assert!(one_comparison_set > 0);
    assert!(!compared.any_alike(EVERY_GROUP, &work)?);
    assert_eq!(work.spent(), one_comparison_set);

    let tight = WorkMeter::allowing(1);
    assert!(matches!(
        likeness(&groups, &icons).any_alike(EVERY_GROUP, &tight),
        Err(InputError::WorkSpent)
    ));
    Ok(())
}

#[test]
fn comparing_stops_at_the_first_icon_found_alike() -> Outcome {
    let (other, signature, _) = MODEL_CASES[UNLIKE_ITS_SIGNATURE];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let mut alike_first = vec![measured_icon(other)?; 8];
    alike_first.insert(0, measured_icon(signature)?);
    let mut alike_last = vec![measured_icon(other)?; 8];
    alike_last.push(measured_icon(signature)?);
    let spent = |icons: &[MeasuredIcon]| -> Result<u64, InputError> {
        let work = WorkMeter::unlimited();
        assert!(likeness(&groups, icons).any_alike(EVERY_GROUP, &work)?);
        Ok(work.spent())
    };
    assert!(spent(&alike_first)? < spent(&alike_last)?);
    Ok(())
}

#[test]
fn a_signature_the_budget_stopped_partway_is_compared_again_in_full() -> Outcome {
    let (other, signature, _) = MODEL_CASES[UNLIKE_ITS_SIGNATURE];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let icons = vec![measured_icon(other)?; 8];
    let in_full = WorkMeter::unlimited();
    assert!(!likeness(&groups, &icons).any_alike(EVERY_GROUP, &in_full)?);
    let mut stopped = likeness(&groups, &icons);
    let partway = WorkMeter::allowing(in_full.spent() / 2);
    assert!(matches!(
        stopped.any_alike(EVERY_GROUP, &partway),
        Err(InputError::WorkSpent)
    ));
    let again = WorkMeter::unlimited();
    assert!(!stopped.any_alike(EVERY_GROUP, &again)?);
    assert_eq!(again.spent(), in_full.spent());
    Ok(())
}

#[test]
fn only_named_groups_holding_an_icon_signature_call_for_icons() -> Outcome {
    let (_, signature, _) = MODEL_CASES[0];
    let groups = IconLikeness::of(groups_of(vec![icon_signature("Self", 0, 0, signature)?]));
    let first = |name: &'static [u8]| IconGroupNames {
        first: Some(IconGroup::Named(name)),
        second: None,
    };
    assert!(groups.names_a_signature(EVERY_GROUP));
    assert!(groups.names_a_signature(first(b"G1")));
    assert!(!groups.names_a_signature(first(b"H1")));
    assert!(!groups.names_a_signature(first(b"NOSUCH")));
    assert!(!IconLikeness::of(IconGroups::default()).names_a_signature(EVERY_GROUP));
    Ok(())
}

#[test]
fn group_names_are_compared_byte_for_byte() -> Outcome {
    let (icon, signature, _) = MODEL_CASES[0];
    let mut groups = groups_of(vec![icon_signature("Self", 2, 0, signature)?]);
    groups.first.push(vec![0xC3]);
    groups.first.push(vec![0xFF]);
    let icons = [measured_icon(icon)?];
    let named = |name: &'static [u8]| IconGroupNames {
        first: Some(IconGroup::Named(name)),
        second: None,
    };
    let signature_in_the_third_group = likeness(&groups, &icons).names_a_signature(named(&[0xC3]));
    assert!(signature_in_the_third_group);
    assert!(!likeness(&groups, &icons).names_a_signature(named(&[0xFF])));
    assert!(!likeness(&groups, &icons).names_a_signature(named("\u{FFFD}".as_bytes())));
    Ok(())
}

#[test]
fn icons_set_again_are_compared_afresh() -> Outcome {
    let (other, signature, _) = MODEL_CASES[UNLIKE_ITS_SIGNATURE];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let work = WorkMeter::unlimited();
    let mut compared = IconLikeness::of(groups);
    assert!(!compared.any_alike(EVERY_GROUP, &work)?);
    compared.set_icons(vec![measured_icon(signature)?]);
    assert!(compared.any_alike(EVERY_GROUP, &work)?);
    compared.set_icons(vec![measured_icon(other)?]);
    assert!(!compared.any_alike(EVERY_GROUP, &work)?);
    Ok(())
}

const ONE_COMPARISON_UNITS: u64 = 16;

#[test]
fn an_allowance_of_one_comparison_finds_a_first_icon_alike() -> Outcome {
    let (other, signature, _) = MODEL_CASES[UNLIKE_ITS_SIGNATURE];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let icons = [measured_icon(signature)?, measured_icon(other)?];
    let one_comparison = WorkMeter::allowing(ONE_COMPARISON_UNITS);
    assert!(likeness(&groups, &icons).any_alike(EVERY_GROUP, &one_comparison)?);
    Ok(())
}

#[test]
fn an_allowance_of_one_comparison_stops_after_a_first_icon_unlike_and_caches_nothing() -> Outcome {
    let (other, signature, _) = MODEL_CASES[UNLIKE_ITS_SIGNATURE];
    let groups = groups_of(vec![icon_signature("Self", 0, 0, signature)?]);
    let icons = [measured_icon(other)?, measured_icon(signature)?];
    let mut compared = likeness(&groups, &icons);
    let one_comparison = WorkMeter::allowing(ONE_COMPARISON_UNITS);
    assert!(matches!(
        compared.any_alike(EVERY_GROUP, &one_comparison),
        Err(InputError::WorkSpent)
    ));
    assert!(compared.any_alike(EVERY_GROUP, &WorkMeter::unlimited())?);
    Ok(())
}

#[test]
fn a_signature_already_found_alike_is_used_whatever_the_budget_left() -> Outcome {
    let (other, signature, _) = MODEL_CASES[UNLIKE_ITS_SIGNATURE];
    let groups = groups_of(vec![
        icon_signature("Unsettled", 1, 0, other)?,
        icon_signature("Alike", 0, 0, signature)?,
    ]);
    let mut compared = likeness(&groups, &[measured_icon(signature)?]);
    let only_the_first_group = IconGroupNames {
        first: Some(IconGroup::Named(b"G1".as_slice())),
        second: None,
    };
    assert!(compared.any_alike(only_the_first_group, &WorkMeter::unlimited())?);
    let spent = WorkMeter::allowing(0);
    assert!(compared.any_alike(EVERY_GROUP, &spent)?);
    assert_eq!(spent.spent(), 0);
    Ok(())
}
