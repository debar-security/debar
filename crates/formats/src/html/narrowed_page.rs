use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::{Object, Regenerable};

const HIGH_BYTE_SHIFT: u32 = 4;
const WIDE_PAGE_KINDS: [ObjectKind; 1] = [ObjectKind::HtmlUtf16];

#[must_use]
pub const fn narrowed_unit(unit: u16) -> u8 {
    let [high, low] = unit.to_be_bytes();
    high.wrapping_shl(HIGH_BYTE_SHIFT).wrapping_add(low)
}

pub struct WidePages;

pub static WIDE_HTML_PAGES: WidePages = WidePages;

impl FormatModule for WidePages {
    fn kinds(&self) -> &[ObjectKind] {
        &WIDE_PAGE_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "web page",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(TheNarrowedPage(Some(NarrowedPage {
            wide: object,
        }))))
    }
}

struct TheNarrowedPage<'o>(Option<NarrowedPage<'o>>);

impl<'o> PartSource<'o> for TheNarrowedPage<'o> {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.take().map(|page| {
            ModuleOutput::Part(Part {
                bytes: PartBytes::Regenerable(Box::new(page)),
                role: PartRole::AnotherForm {
                    read_as: ObjectKind::Html,
                },
            })
        }))
    }
}

struct NarrowedPage<'o> {
    wide: Object<'o>,
}

impl<'o> NarrowedPage<'o> {
    fn read_narrowed(
        &self,
        offset: u64,
        into: &mut [u8],
        read: impl Fn(&Object<'o>, u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        let beyond_the_end = InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: self.length(),
        };
        let (Some(wide_offset), Some(wide_length)) =
            (offset.checked_mul(2), into.len().checked_mul(2))
        else {
            return Err(beyond_the_end);
        };
        if offset
            .checked_add(into.length())
            .is_none_or(|end| end > self.length())
        {
            return Err(beyond_the_end);
        }
        let mut wide = vec![0u8; wide_length];
        read(&self.wide, wide_offset, &mut wide)?;
        for (narrow, unit) in into.iter_mut().zip(wide.as_chunks::<2>().0) {
            *narrow = narrowed_unit(u16::from_le_bytes(*unit));
        }
        Ok(())
    }
}

impl ObjectBytes for NarrowedPage<'_> {
    fn length(&self) -> u64 {
        self.wide.length() / 2
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_narrowed(offset, into, ObjectBytes::read_at)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_narrowed(offset, into, ObjectBytes::read_again_at)
    }

    fn start_over(&self) {
        self.wide.start_over();
    }
}

impl Regenerable for NarrowedPage<'_> {
    fn release_reading_state(&self) {
        self.wide.release_reading_state();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        self.wide.most_reading_state_bytes()
    }
}
