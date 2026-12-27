use crate::context::{ModuleContext, TextsInMail};
use crate::facts::{Fact, Unsupported};
use crate::html::links::{LinksInAText, TextRead, text_read_as_a_page};
use crate::html::style_images::{StyleImages, StyleOfAText, StyleSearch};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, PartSource};

pub struct TextInMail(State);

enum State {
    Unread(Vec<u8>),
    StyleImagesNext(Box<StyleImages<'static>>, LinksInAText),
    CutShortAtAStyleEnd(LinksInAText),
    LinksNext(LinksInAText),
    Finished,
}

impl TextInMail {
    #[must_use]
    pub const fn unread(text: Vec<u8>) -> Self {
        Self(State::Unread(text))
    }
}

impl State {
    fn read(text: Vec<u8>, context: &mut ModuleContext) -> Result<Self, ModuleError> {
        let TextsInMail::ReadAsPagesFor(sought) = context.texts_in_mail() else {
            return Ok(Self::Finished);
        };
        let TextRead { style, links } = text_read_as_a_page(
            text,
            sought,
            context.content_switches().character_references,
            context.content_being_scanned(),
            &context.work(),
            context.regenerated_reading(),
        )
        .map_err(ModuleError::Input)?;
        Ok(match style {
            StyleOfAText::Images(images) => Self::StyleImagesNext(images, links),
            StyleOfAText::HoldsNoData => Self::LinksNext(links),
            StyleOfAText::CutShortAtAStyleEnd => Self::CutShortAtAStyleEnd(links),
            StyleOfAText::HadNoRoom => {
                context.reached_silently(Limit::RegeneratedReadingMemory);
                Self::LinksNext(links)
            }
        })
    }
}

impl<'o> PartSource<'o> for TextInMail {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(&mut self.0, State::Finished) {
                State::Unread(text) => self.0 = State::read(text, context)?,
                State::StyleImagesNext(mut images, links) => match images.next_image(context)? {
                    StyleSearch::Image(image) => {
                        self.0 = State::StyleImagesNext(images, links);
                        return Ok(Some(ModuleOutput::Part(image)));
                    }
                    StyleSearch::StoppedWithDataLeft => {
                        self.0 = State::LinksNext(links);
                        return Ok(Some(left_unread(
                            Unsupported::WebPageStyleAfterUndecodableData,
                        )));
                    }
                    StyleSearch::NoDataLeft => self.0 = State::LinksNext(links),
                },
                State::CutShortAtAStyleEnd(links) => {
                    self.0 = State::LinksNext(links);
                    return Ok(Some(left_unread(Unsupported::WebPageCutShortAtAStyleEnd)));
                }
                State::LinksNext(links) => return Ok(Some(ModuleOutput::Links(links))),
                State::Finished => return Ok(None),
            }
        }
    }
}

const fn left_unread<'o>(what: Unsupported) -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Unsupported(what))
}
