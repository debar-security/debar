use std::fmt;

use debar_image::{Image as OpenedImage, ImageError as UnreadableImage};

pub(crate) struct DatabaseVersions(Vec<(String, u32)>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DatabaseDowngrade {
    Older { name: String, found: u32, held: u32 },
    Missing { name: String, held: u32 },
}

impl fmt::Display for DatabaseDowngrade {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Older { name, found, held } => write!(
                formatter,
                "it records the database {name} at version {found}, older than version {held} in the image in use"
            ),
            Self::Missing { name, held } => write!(
                formatter,
                "it records no version of the database {name}, which the image in use records at version {held}"
            ),
        }
    }
}

impl DatabaseVersions {
    pub(crate) fn recorded_in(image: &OpenedImage<'_>) -> Result<Self, UnreadableImage> {
        Ok(Self(
            image
                .databases()?
                .into_iter()
                .map(|database| (database.name, database.version))
                .collect(),
        ))
    }

    pub(crate) fn first_downgrade_from(&self, held: &Self) -> Option<DatabaseDowngrade> {
        held.0.iter().find_map(|(name, held_version)| {
            let found = self
                .0
                .iter()
                .filter(|(found_name, _)| found_name == name)
                .map(|(_, found_version)| *found_version)
                .min();
            match found {
                None => Some(DatabaseDowngrade::Missing {
                    name: name.clone(),
                    held: *held_version,
                }),
                Some(found) if found < *held_version => Some(DatabaseDowngrade::Older {
                    name: name.clone(),
                    found,
                    held: *held_version,
                }),
                Some(_) => None,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn versions(recorded: &[(&str, u32)]) -> DatabaseVersions {
        DatabaseVersions(
            recorded
                .iter()
                .map(|(name, version)| ((*name).to_owned(), *version))
                .collect(),
        )
    }

    #[test]
    fn a_database_at_a_lower_version_or_left_out_is_a_downgrade_and_one_added_is_not() {
        let held = versions(&[("daily", 5), ("main", 3)]);

        assert_eq!(
            versions(&[("daily", 6), ("main", 2)]).first_downgrade_from(&held),
            Some(DatabaseDowngrade::Older {
                name: "main".to_owned(),
                found: 2,
                held: 3
            })
        );
        assert_eq!(
            versions(&[("daily", 6), ("extra", 1)]).first_downgrade_from(&held),
            Some(DatabaseDowngrade::Missing {
                name: "main".to_owned(),
                held: 3
            })
        );
        assert_eq!(
            versions(&[("daily", 5), ("main", 3), ("extra", 1)]).first_downgrade_from(&held),
            None
        );
        assert_eq!(versions(&[]).first_downgrade_from(&versions(&[])), None);
    }
}
