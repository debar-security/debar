use debar_formats::{
    AfterTheEntry, AroundAMark, BUILT_IN_MODULES, BUILT_IN_MODULES_FOR_ANY_KIND, ContainerEntry,
    EndTold, ExtentFound, FormatModule, HeaderCheck, ListedMember, MembersReadInside, ModuleError,
    Object, OpenedByAMarkAlone, ReadByAProgram, Settled, Stage, StoreError,
};
use debar_image::ObjectKind;

use crate::report::ScanFailure;

#[derive(Clone, Copy)]
pub struct FormatModules<'r> {
    modules: &'r [&'r dyn FormatModule],
    for_any_kind: &'r [&'r dyn OpenedByAMarkAlone],
}

impl FormatModules<'static> {
    #[must_use]
    pub const fn built_in() -> Self {
        Self {
            modules: BUILT_IN_MODULES,
            for_any_kind: BUILT_IN_MODULES_FOR_ANY_KIND,
        }
    }
}

impl<'r> FormatModules<'r> {
    #[must_use]
    pub const fn new(modules: &'r [&'r dyn FormatModule]) -> Self {
        Self {
            modules,
            for_any_kind: &[],
        }
    }

    #[must_use]
    pub const fn with_those_for_any_kind(
        self,
        for_any_kind: &'r [&'r dyn OpenedByAMarkAlone],
    ) -> Self {
        Self {
            for_any_kind,
            ..self
        }
    }

    pub(crate) fn opened_by_a_mark_alone(self) -> impl Iterator<Item = &'r dyn OpenedByAMarkAlone> {
        self.for_any_kind.iter().copied()
    }

    pub(crate) fn starting_with_the_first_for(self, kind: ObjectKind) -> Self {
        let first = self.modules.iter().position(|module| module.claims(kind));
        Self {
            modules: first
                .and_then(|first| self.modules.get(first..))
                .unwrap_or_default(),
            ..self
        }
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

    pub(crate) fn read_by_a_program(
        self,
        kind: ObjectKind,
        from: &Object<'_>,
        around: &mut dyn AroundAMark,
    ) -> Result<ReadByAProgram, ModuleError> {
        for module in self.claiming(kind) {
            let read = module.read_by_a_program(from, around)?;
            if read != ReadByAProgram::NotToldInOneWay {
                return Ok(read);
            }
        }
        Ok(ReadByAProgram::NotToldInOneWay)
    }

    pub(crate) fn end_told_by_a_header(
        self,
        kind: ObjectKind,
        object: &Object<'_>,
        header_at: u64,
    ) -> Result<EndTold, ModuleError> {
        for module in self.claiming(kind) {
            let told = module.end_told_by_a_header(object, header_at)?;
            if told != EndTold::Nowhere {
                return Ok(told);
            }
        }
        Ok(EndTold::Nowhere)
    }

    pub(crate) fn what_follows_a_member_ends_at(
        self,
        kind: ObjectKind,
        object: &Object<'_>,
        at: u64,
    ) -> Result<bool, ModuleError> {
        for module in self.claiming(kind) {
            if module.what_follows_a_member_ends_at(object, at)? {
                return Ok(true);
            }
        }
        Ok(false)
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
        not_read: &mut dyn FnMut(ListedMember),
    ) -> Result<Settled, ModuleError> {
        for module in self.modules {
            let settled = module.archives_inside_settled(object, read, not_read)?;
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

    pub(crate) fn starts_as(
        self,
        kind: ObjectKind,
        object: &Object<'_>,
    ) -> Result<bool, ScanFailure> {
        for module in self.claiming(kind) {
            match module.ends_with_an_archive_found_beyond_the_reference(object) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(
                    ModuleError::Damaged { .. }
                    | ModuleError::Input(_)
                    | ModuleError::Store(StoreError::Refused(_)),
                ) => return Ok(false),
                Err(ModuleError::Store(StoreError::Fault(fault))) => {
                    return Err(ScanFailure::Store(fault));
                }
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
            .filter(move |module| module.claims(kind))
    }
}
