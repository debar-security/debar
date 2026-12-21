use debar_image::{Image as OpenedImage, ImageError as UnreadableImage};

pub(crate) struct DatabaseVersions(Vec<(String, u32)>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OlderDatabase {
    pub(crate) name: String,
    pub(crate) found: u32,
    pub(crate) held: u32,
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

    pub(crate) fn first_older_than(&self, held: &Self) -> Option<OlderDatabase> {
        self.0.iter().find_map(|(name, found)| {
            held.0
                .iter()
                .find(|(held_name, held_version)| held_name == name && held_version > found)
                .map(|(_, held_version)| OlderDatabase {
                    name: name.clone(),
                    found: *found,
                    held: *held_version,
                })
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
    fn a_database_at_a_lower_version_than_the_held_one_is_older() {
        let held = versions(&[("daily", 5), ("main", 3)]);

        assert_eq!(
            versions(&[("daily", 6), ("main", 2)]).first_older_than(&held),
            Some(OlderDatabase {
                name: "main".to_owned(),
                found: 2,
                held: 3
            })
        );
        assert_eq!(
            versions(&[("daily", 5), ("main", 3)]).first_older_than(&held),
            None
        );
        assert_eq!(
            versions(&[("daily", 6), ("extra", 1)]).first_older_than(&held),
            None
        );
    }
}
