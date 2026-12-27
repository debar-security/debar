use debar_image::{Indicator, NameClasses, PrefixClass};

const CLASSES_BY_PREFIX: [(&str, Indicator); 4] = [
    ("PUA.", Indicator::PotentiallyUnwanted),
    ("Heuristics.", Indicator::PotentiallyUnwanted),
    ("BC.Heuristics.", Indicator::PotentiallyUnwanted),
    ("Weak.", Indicator::Weak),
];
const HEURISTICS_OF_A_HOOK_PROGRAM: &str = "BC.Heuristics";
const CLASS_WITHOUT_PREFIX: Indicator = Indicator::Strong;

#[must_use]
pub fn indicator_named(name: &str) -> Indicator {
    CLASSES_BY_PREFIX
        .iter()
        .find(|(prefix, _)| name.starts_with(prefix))
        .map_or(CLASS_WITHOUT_PREFIX, |(_, indicator)| *indicator)
}

#[must_use]
pub fn reported_name_classes() -> NameClasses {
    NameClasses {
        by_prefix: CLASSES_BY_PREFIX
            .iter()
            .map(|(prefix, indicator)| PrefixClass {
                prefix: prefix.as_bytes().to_vec(),
                indicator: *indicator,
            })
            .collect(),
        otherwise: CLASS_WITHOUT_PREFIX,
    }
}

#[must_use]
pub fn name_classes_at_a_hook_point() -> NameClasses {
    let mut classes = reported_name_classes();
    classes.by_prefix.push(PrefixClass {
        prefix: HEURISTICS_OF_A_HOOK_PROGRAM.as_bytes().to_vec(),
        indicator: Indicator::PotentiallyUnwanted,
    });
    classes
}
