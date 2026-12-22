use crate::context::ModuleContext;
use crate::facts::{EncryptedContent, Fact, Unsupported};
use crate::limits::Limit;
use crate::zip::headers::Rejection;

pub const ENCRYPTED_MEMBER: Fact = Fact::Encrypted {
    content: EncryptedContent::Archive,
    decryptable: false,
};

pub fn named_as_left_out(because: Rejection, context: &mut ModuleContext) -> Option<Fact> {
    let wanted = context.records_wanted() || context.facts_wanted();
    match because {
        Rejection::Masked => wanted.then_some(ENCRYPTED_MEMBER),
        Rejection::SizesInZip64Fields => {
            wanted.then_some(Fact::Unsupported(Unsupported::Zip64MemberSizes))
        }
        Rejection::SizesNowhereGiven | Rejection::CutShort => {
            context.reached_silently(Limit::DamagedStructure);
            None
        }
    }
}
