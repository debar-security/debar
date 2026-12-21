use crate::context::ModuleContext;
use crate::facts::{EncryptedContent, Fact};
use crate::limits::Limit;
use crate::zip::headers::Rejection;

pub const ENCRYPTED_MEMBER: Fact = Fact::Encrypted {
    content: EncryptedContent::Archive,
    decryptable: false,
};

pub fn named_as_left_out(because: Rejection, context: &mut ModuleContext) -> Option<Fact> {
    match because {
        Rejection::Masked => {
            (context.records_wanted() || context.facts_wanted()).then_some(ENCRYPTED_MEMBER)
        }
        Rejection::SizesNowhereGiven | Rejection::CutShort => {
            context.reached_silently(Limit::DamagedStructure);
            None
        }
    }
}
