use debar_image::{Indicator, NameClasses, PrefixClass};

const CLASSES_BY_PREFIX: [(&str, Indicator); 4] = [
    ("PUA.", Indicator::PotentiallyUnwanted),
    ("Heuristics.", Indicator::PotentiallyUnwanted),
    ("BC.Heuristics.", Indicator::PotentiallyUnwanted),
    ("Weak.", Indicator::Weak),
];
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
