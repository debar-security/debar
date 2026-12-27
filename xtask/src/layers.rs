use std::fmt;

use toml::{Table, Value};

use crate::fuzz_roots::{
    DEPENDENCY_TABLES_THE_SCHEMA_DOES_NOT_HOLD, WorkspaceMember, dependency_refusal,
    is_an_exact_version,
};
use crate::workspace::{Member, Workspace};

pub const LAYERS_TOP_DOWN: [&str; 6] = [
    "debar",
    "debar-scan",
    "debar-formats",
    "debar-matching",
    "debar-image",
    "debar-platform",
];

pub const INTERFACES_LAYER: &str = "debar";

pub const TOOLS_THE_INTERFACES_RUN: [&str; 1] = ["debar-updater"];

pub struct ToolBesideTheLayers {
    pub name: &'static str,
    pub may_use: &'static [&'static str],
}

pub const TOOLS_BESIDE_THE_LAYERS: [ToolBesideTheLayers; 4] = [
    ToolBesideTheLayers {
        name: "debar-updater",
        may_use: &["debar-clamav-update-rules", "debar-image", "debar-platform"],
    },
    ToolBesideTheLayers {
        name: "debar-compiler",
        may_use: &["debar-image", "debar-platform", "debar-clamav-signatures"],
    },
    ToolBesideTheLayers {
        name: "cost-search",
        may_use: &[
            "acceptance",
            "debar-clamav-signatures",
            "debar-image",
            "debar-platform",
            "debar-scan",
        ],
    },
    ToolBesideTheLayers {
        name: "debar-fuzz",
        may_use: &[
            "debar-clamav-signatures",
            "debar-clamav-update-rules",
            "debar-formats",
            "debar-image",
            "debar-matching",
            "debar-platform",
            "debar-scan",
        ],
    },
];

pub const FUZZ_MAY_ALSO_USE_FROM_CRATES_IO: [&str; 6] = [
    "cap",
    "flate2",
    "image",
    "libfuzzer-sys",
    "lzma-rust2",
    "md-5",
];

pub struct SignatureFormatPart {
    pub name: &'static str,
    pub may_use: &'static [&'static str],
}

pub const SIGNATURE_FORMAT_PARTS: [SignatureFormatPart; 2] = [
    SignatureFormatPart {
        name: "debar-clamav-signatures",
        may_use: &[
            "debar-certificates",
            "debar-clamav-update-rules",
            "debar-image",
        ],
    },
    SignatureFormatPart {
        name: "debar-clamav-update-rules",
        may_use: &[],
    },
];

pub struct CrateInsideALayer {
    pub name: &'static str,
    pub used_only_by: &'static [&'static str],
    pub may_use: &'static [&'static str],
}

pub const CRATES_INSIDE_A_LAYER: [CrateInsideALayer; 2] = [
    CrateInsideALayer {
        name: "debar-certificates",
        used_only_by: &["debar-clamav-signatures", "debar-formats", "debar-fuzz"],
        may_use: &["debar-image", "debar-matching", "debar-platform"],
    },
    CrateInsideALayer {
        name: "debar-image-decoding",
        used_only_by: &["debar-formats"],
        may_use: &[],
    },
];

pub const OUTSIDE_THE_PRODUCT: [&str; 2] = ["xtask", "acceptance"];

pub const THE_LIBRARY_ANY_PROGRAM_LINKS: &str = "debar";

pub const PROGRAMS_ON_THE_LIBRARY: [&str; 1] = ["debar-command-line"];

#[derive(Debug, PartialEq, Eq)]
pub enum LayerFinding {
    Unplaced {
        member: String,
    },
    ForbiddenDependency {
        user: String,
        used: String,
    },
    FuzzDependencyNotAllowed {
        used: String,
    },
    FuzzDependencyInTheWrongForm {
        used: String,
        expected: &'static str,
    },
    FuzzDependencyRefused {
        used: String,
        reason: String,
    },
    FuzzDependencyTableRefused {
        table: String,
    },
    DenyWrappersDisagree {
        crate_name: String,
        expected: Vec<String>,
        found: Option<Vec<String>>,
    },
}

impl fmt::Display for LayerFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unplaced { member } => write!(
                formatter,
                "{member} is not in the layer table in xtask/src/layers.rs; place it in its layer before it is used"
            ),
            Self::ForbiddenDependency { user, used } => write!(
                formatter,
                "{user} depends on {used}; a layer uses only the layers below it (Constitution §10, architecture-overview/ARCHITECTURE.md)"
            ),
            Self::FuzzDependencyNotAllowed { used } => write!(
                formatter,
                "fuzz/Cargo.toml depends on {used}, which the entry for debar-fuzz in xtask/src/layers.rs does not allow; fuzz code reaches the gated calls only through the crates listed there (Constitution §9, §10)"
            ),
            Self::FuzzDependencyInTheWrongForm { used, expected } => write!(
                formatter,
                "fuzz/Cargo.toml takes {used} in a form the entry for debar-fuzz in xtask/src/layers.rs does not allow; it must be {expected}, so that no crates.io crate stands in for it"
            ),
            Self::FuzzDependencyTableRefused { table } => write!(
                formatter,
                "fuzz/Cargo.toml declares `{table}`, which the manifest schema does not hold; the only dependencies the fuzz crate takes are in `[dependencies]`"
            ),
            Self::FuzzDependencyRefused { used, reason } => write!(
                formatter,
                "fuzz/Cargo.toml declares the dependency {used}, {reason}"
            ),
            Self::DenyWrappersDisagree {
                crate_name,
                expected,
                found,
            } => write!(
                formatter,
                "deny.toml must ban {crate_name} with wrappers = {expected:?}, the crates the layer table in xtask/src/layers.rs lets use it, or not ban it at all when that list is empty, since cargo-deny would then ban the crate itself; it has {}",
                found
                    .as_ref()
                    .map_or_else(|| "no ban".to_owned(), |wrappers| format!("{wrappers:?}"))
            ),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct FuzzManifestNotToml(pub String);

impl fmt::Display for FuzzManifestNotToml {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "fuzz/Cargo.toml is not TOML: {}", self.0)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DenyConfigurationNotToml(pub String);

impl fmt::Display for DenyConfigurationNotToml {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "deny.toml is not TOML: {}", self.0)
    }
}

enum Placement {
    Layer {
        depth_from_top: usize,
    },
    Tool {
        may_use: &'static [&'static str],
    },
    Part {
        may_use: &'static [&'static str],
    },
    InsideALayer {
        used_only_by: &'static [&'static str],
        may_use: &'static [&'static str],
    },
    ProgramOnTheLibrary,
    OutsideTheProduct,
}

#[must_use]
pub fn layer_findings(workspace: &Workspace) -> Vec<LayerFinding> {
    let unplaced = workspace
        .members
        .iter()
        .filter(|member| placement(&member.name).is_none())
        .map(|member| LayerFinding::Unplaced {
            member: member.name.clone(),
        });
    let forbidden = workspace
        .members
        .iter()
        .flat_map(|user| forbidden_dependencies(user, workspace));
    unplaced.chain(forbidden).collect()
}

pub fn fuzz_dependency_findings(
    fuzz_manifest: &str,
    members: &[WorkspaceMember],
) -> Result<Vec<LayerFinding>, FuzzManifestNotToml> {
    let manifest: Table = fuzz_manifest
        .parse()
        .map_err(|error: toml::de::Error| FuzzManifestNotToml(error.to_string()))?;
    let dependencies = manifest
        .get("dependencies")
        .and_then(Value::as_table)
        .into_iter()
        .flatten();
    let other_tables = DEPENDENCY_TABLES_THE_SCHEMA_DOES_NOT_HOLD
        .iter()
        .filter(|table| manifest.contains_key(**table))
        .map(|table| LayerFinding::FuzzDependencyTableRefused {
            table: (*table).to_owned(),
        });
    Ok(other_tables
        .chain(dependencies.filter_map(|(name, dependency)| {
            fuzz_dependency_finding(name, dependency).or_else(|| {
                dependency_refusal(name, dependency, members).map(|reason| {
                    LayerFinding::FuzzDependencyRefused {
                        used: name.to_owned(),
                        reason,
                    }
                })
            })
        }))
        .collect())
}

fn fuzz_dependency_finding(name: &str, dependency: &Value) -> Option<LayerFinding> {
    let takes_a_path = dependency
        .as_table()
        .is_some_and(|table| table.contains_key("path"));
    let takes_an_exact_version = |dependency: &Value| match dependency {
        Value::String(requirement) => is_an_exact_version(requirement),
        Value::Table(table) => {
            !table.contains_key("path")
                && table
                    .get("version")
                    .and_then(Value::as_str)
                    .is_some_and(is_an_exact_version)
        }
        _ => false,
    };
    let is_a_product_crate = may_use("debar-fuzz", name);
    let is_from_crates_io = FUZZ_MAY_ALSO_USE_FROM_CRATES_IO.contains(&name);
    if is_a_product_crate && !takes_a_path {
        Some(LayerFinding::FuzzDependencyInTheWrongForm {
            used: name.to_owned(),
            expected: "a path dependency on the root workspace member of that name",
        })
    } else if is_from_crates_io && !takes_an_exact_version(dependency) {
        Some(LayerFinding::FuzzDependencyInTheWrongForm {
            used: name.to_owned(),
            expected: "an exact crates.io version",
        })
    } else if !(is_a_product_crate || is_from_crates_io) {
        Some(LayerFinding::FuzzDependencyNotAllowed {
            used: name.to_owned(),
        })
    } else {
        None
    }
}

pub fn deny_wrapper_findings(
    deny_configuration: &str,
) -> Result<Vec<LayerFinding>, DenyConfigurationNotToml> {
    let configuration: Table = deny_configuration
        .parse()
        .map_err(|error: toml::de::Error| DenyConfigurationNotToml(error.to_string()))?;
    let bans = configuration
        .get("bans")
        .and_then(|bans| bans.get("deny"))
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    Ok(product_crates()
        .filter_map(|crate_name| {
            let expected = permitted_dependents(crate_name);
            let found = bans
                .iter()
                .find(|ban| ban.get("crate").and_then(Value::as_str) == Some(crate_name))
                .map(wrappers_of);
            let agrees = if expected.is_empty() {
                found.is_none()
            } else {
                found.as_ref() == Some(&expected)
            };
            (!agrees).then(|| LayerFinding::DenyWrappersDisagree {
                crate_name: crate_name.to_owned(),
                expected,
                found,
            })
        })
        .collect())
}

fn product_crates() -> impl Iterator<Item = &'static str> {
    LAYERS_TOP_DOWN
        .into_iter()
        .chain(TOOLS_BESIDE_THE_LAYERS.iter().map(|tool| tool.name))
        .chain(SIGNATURE_FORMAT_PARTS.iter().map(|part| part.name))
        .chain(CRATES_INSIDE_A_LAYER.iter().map(|inside| inside.name))
}

fn permitted_dependents(crate_name: &str) -> Vec<String> {
    let mut dependents: Vec<String> = product_crates()
        .filter(|dependent| may_use(dependent, crate_name))
        .map(str::to_owned)
        .collect();
    dependents.sort();
    dependents
}

fn wrappers_of(ban: &Value) -> Vec<String> {
    let mut wrappers: Vec<String> = ban
        .get("wrappers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    wrappers.sort();
    wrappers
}

fn forbidden_dependencies<'a>(
    user: &'a Member,
    workspace: &'a Workspace,
) -> impl Iterator<Item = LayerFinding> + 'a {
    user.dependencies
        .iter()
        .filter(|dependency| {
            workspace
                .members
                .iter()
                .any(|member| member.name == dependency.name)
        })
        .filter(|dependency| !may_use(&user.name, &dependency.name))
        .map(|dependency| LayerFinding::ForbiddenDependency {
            user: user.name.clone(),
            used: dependency.name.clone(),
        })
}

fn may_use(dependent: &str, dependency: &str) -> bool {
    let (Some(from), Some(to)) = (placement(dependent), placement(dependency)) else {
        return false;
    };
    if let Placement::InsideALayer { used_only_by, .. } = to {
        return used_only_by.contains(&dependent);
    }
    match from {
        Placement::Layer { depth_from_top } => {
            let below = matches!(
                to,
                Placement::Layer { depth_from_top: used_depth } if used_depth > depth_from_top
            );
            let a_tool_the_interfaces_run =
                dependent == INTERFACES_LAYER && TOOLS_THE_INTERFACES_RUN.contains(&dependency);
            below || a_tool_the_interfaces_run
        }
        Placement::Tool { may_use }
        | Placement::Part { may_use }
        | Placement::InsideALayer { may_use, .. } => may_use.contains(&dependency),
        Placement::ProgramOnTheLibrary | Placement::OutsideTheProduct => {
            dependency == THE_LIBRARY_ANY_PROGRAM_LINKS
        }
    }
}

fn placement(crate_name: &str) -> Option<Placement> {
    if let Some(depth_from_top) = LAYERS_TOP_DOWN
        .iter()
        .position(|layer| *layer == crate_name)
    {
        return Some(Placement::Layer { depth_from_top });
    }
    if let Some(tool) = TOOLS_BESIDE_THE_LAYERS
        .iter()
        .find(|tool| tool.name == crate_name)
    {
        return Some(Placement::Tool {
            may_use: tool.may_use,
        });
    }
    if let Some(part) = SIGNATURE_FORMAT_PARTS
        .iter()
        .find(|part| part.name == crate_name)
    {
        return Some(Placement::Part {
            may_use: part.may_use,
        });
    }
    if let Some(inside) = CRATES_INSIDE_A_LAYER
        .iter()
        .find(|inside| inside.name == crate_name)
    {
        return Some(Placement::InsideALayer {
            used_only_by: inside.used_only_by,
            may_use: inside.may_use,
        });
    }
    if PROGRAMS_ON_THE_LIBRARY.contains(&crate_name) {
        return Some(Placement::ProgramOnTheLibrary);
    }
    OUTSIDE_THE_PRODUCT
        .contains(&crate_name)
        .then_some(Placement::OutsideTheProduct)
}
