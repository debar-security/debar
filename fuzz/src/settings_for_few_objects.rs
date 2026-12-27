use std::ops::Deref;

use debar_scan::{ExtraContentLimits, Limits, ScanSettings};

const MOST_EXTRA_OBJECTS: u64 = 64;

#[derive(Clone, Copy)]
pub struct SettingsForFewObjects<'s>(ScanSettings<'s>);

impl<'s> SettingsForFewObjects<'s> {
    #[must_use]
    pub fn of(settings: ScanSettings<'s>) -> Self {
        let limits = settings.limits;
        let chosen = limits.extra_content.most_files;
        let most_files = if chosen > MOST_EXTRA_OBJECTS {
            limits
                .most_files
                .map_or(MOST_EXTRA_OBJECTS, |most| most.min(MOST_EXTRA_OBJECTS))
        } else {
            chosen
        };
        Self(ScanSettings {
            limits: Limits {
                extra_content: ExtraContentLimits {
                    most_files,
                    ..limits.extra_content
                },
                ..limits
            },
            ..settings
        })
    }
}

impl<'s> Deref for SettingsForFewObjects<'s> {
    type Target = ScanSettings<'s>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use debar_scan::{ExtraContentLimits, Limits, ScanSettings};

    use super::{MOST_EXTRA_OBJECTS, SettingsForFewObjects};

    fn most_extra_objects(limits: &Limits) -> u64 {
        SettingsForFewObjects::of(ScanSettings {
            limits: *limits,
            ..ScanSettings::default()
        })
        .limits
        .extra_content
        .most_files
    }

    #[test]
    fn a_target_that_leaves_the_extra_objects_out_scans_few_of_them() {
        assert_eq!(most_extra_objects(&Limits::default()), MOST_EXTRA_OBJECTS);
        assert_eq!(
            most_extra_objects(&Limits {
                most_files: Some(5),
                ..Limits::default()
            }),
            5
        );
    }

    #[test]
    fn a_target_that_chooses_few_extra_objects_keeps_its_choice() {
        assert_eq!(
            most_extra_objects(&Limits {
                most_files: Some(5),
                extra_content: ExtraContentLimits {
                    most_files: 9,
                    ..ExtraContentLimits::default()
                },
                ..Limits::default()
            }),
            9
        );
    }
}
