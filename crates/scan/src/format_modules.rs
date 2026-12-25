use debar_formats::{
    AfterTheEntry, BUILT_IN_MODULES, ContainerEntry, ExtentFound, FormatModule, HeaderCheck,
    ListedMember, MembersReadInside, ModuleError, Object, Settled, Stage, ToldInSeveralWays,
};
use debar_image::ObjectKind;

#[derive(Clone, Copy)]
pub struct FormatModules<'r> {
    modules: &'r [&'r dyn FormatModule],
}

impl FormatModules<'static> {
    #[must_use]
    pub const fn built_in() -> Self {
        Self {
            modules: BUILT_IN_MODULES,
        }
    }
}

impl<'r> FormatModules<'r> {
    #[must_use]
    pub const fn new(modules: &'r [&'r dyn FormatModule]) -> Self {
        Self { modules }
    }

    pub(crate) fn for_kind(
        self,
        kind: ObjectKind,
        stage: Stage,
    ) -> impl Iterator<Item = &'r dyn FormatModule> {
        self.claiming(kind)
            .filter(move |module| module.stage() == stage)
    }

    pub(crate) fn header_check(
        self,
        kind: ObjectKind,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        for module in self.claiming(kind) {
            let check = module.header_check(from, entries)?;
            if check != HeaderCheck::NotNeeded {
                return Ok(check);
            }
        }
        Ok(HeaderCheck::NotNeeded)
    }

    pub(crate) fn header_check_where_only_debar_finds(
        self,
        found: ObjectKind,
        kind: ObjectKind,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        for module in self.claiming(kind) {
            let check = module.header_check_where_only_debar_finds_it(found, from, entries)?;
            if check != HeaderCheck::NotNeeded {
                return Ok(check);
            }
        }
        Ok(HeaderCheck::NotNeeded)
    }

    pub(crate) fn mark_ending_archives(self) -> Option<[u8; 4]> {
        self.modules
            .iter()
            .find_map(|module| module.mark_ending_its_archives())
    }

    pub(crate) fn archives_inside_settled(
        self,
        object: &Object<'_>,
        read: &MembersReadInside<'_>,
        told_in_several_ways: ToldInSeveralWays,
        not_read: &mut dyn FnMut(ListedMember),
    ) -> Result<Settled, ModuleError> {
        for module in self.modules {
            let settled =
                module.archives_inside_settled(object, read, told_in_several_ways, not_read)?;
            if settled != Settled::EveryListedMemberIsAccountedFor {
                return Ok(settled);
            }
        }
        Ok(Settled::EveryListedMemberIsAccountedFor)
    }

    pub(crate) fn extent_found_beyond_the_reference(
        self,
        kind: ObjectKind,
        from: &Object<'_>,
    ) -> Result<ExtentFound, ModuleError> {
        for module in self.claiming(kind) {
            let extent = module.extent_found_beyond_the_reference(from)?;
            if extent != ExtentFound::ToTheEnd {
                return Ok(extent);
            }
        }
        Ok(ExtentFound::ToTheEnd)
    }

    pub(crate) fn end_with_an_archive_found_beyond_the_reference(
        self,
        object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        for module in self.modules {
            if module.ends_with_an_archive_found_beyond_the_reference(object)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn open_the_whole_object_beyond_the_reference(
        self,
        kind: ObjectKind,
        object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        for module in self.claiming(kind) {
            if module.ends_with_an_archive_found_beyond_the_reference(object)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn refined_kind(
        self,
        typed_as: ObjectKind,
        object: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        for module in self.claiming(typed_as) {
            if let Some(refined) = module.refined_kind(object, typed_as, entries)? {
                return Ok(Some(refined));
            }
        }
        Ok(None)
    }

    pub(crate) fn kind_in_binary_data(self, first_bytes: &[u8]) -> Option<ObjectKind> {
        self.modules
            .iter()
            .find_map(|module| module.kind_in_binary_data(first_bytes))
    }

    pub(crate) fn claim(self, kind: ObjectKind) -> bool {
        self.claiming(kind).next().is_some()
    }

    pub(crate) fn claiming(self, kind: ObjectKind) -> impl Iterator<Item = &'r dyn FormatModule> {
        self.modules
            .iter()
            .copied()
            .filter(move |module| module.kinds().contains(&kind))
    }
}
