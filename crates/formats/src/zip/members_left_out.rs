use crate::context::ModuleContext;
use crate::facts::{EncryptedContent, Fact, Unsupported};
use crate::limits::Limit;
use crate::module::LeftOutOfAFind;
use crate::zip::headers::Rejection;

pub const ENCRYPTED_MEMBER: Fact = Fact::Encrypted {
    content: EncryptedContent::Archive,
    decryptable: false,
};

pub const fn left_out_of_a_find(because: Rejection) -> LeftOutOfAFind {
    match because {
        Rejection::Masked => LeftOutOfAFind::NamedBy(ENCRYPTED_MEMBER),
        Rejection::SizesInZip64Fields => {
            LeftOutOfAFind::NamedBy(Fact::Unsupported(Unsupported::Zip64MemberSizes))
        }
        Rejection::SizesNowhereGiven | Rejection::CutShort | Rejection::HeadersDisagree => {
            LeftOutOfAFind::ForItsDamage
        }
    }
}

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
        Rejection::HeadersDisagree => {
            if context.records_wanted() {
                context.reached_silently(Limit::DamagedStructure);
            }
            None
        }
    }
}
