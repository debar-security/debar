use debar_image::{ExpressionTree, PropertyFamily, WrittenForm, WrittenProperty};

use crate::regular_expression_classes::ByteClass;
use crate::regular_expression_zero_width::byte_set;

const A_CLASS_THAT_HOLDS_A_PROPERTY: WrittenForm = WrittenForm::Property(WrittenProperty {
    family: PropertyFamily::ClassOfSeveral,
    value: 0,
    negated: false,
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenBytes {
    pub bytes: ByteClass,
    pub form: Option<WrittenForm>,
}

impl From<ByteClass> for WrittenBytes {
    fn from(bytes: ByteClass) -> Self {
        Self { bytes, form: None }
    }
}

impl WrittenBytes {
    #[must_use]
    pub const fn holds_a_property(&self) -> bool {
        matches!(self.form, Some(WrittenForm::Property(_)))
    }

    #[must_use]
    pub const fn class(bytes: ByteClass, holds_a_property: bool) -> Self {
        Self {
            bytes,
            form: if holds_a_property {
                Some(A_CLASS_THAT_HOLDS_A_PROPERTY)
            } else {
                None
            },
        }
    }

    #[must_use]
    pub fn tree(&self) -> ExpressionTree {
        let tree = ExpressionTree::Byte(byte_set(&self.bytes));
        match self.form {
            Some(form) => tree.written_as(form),
            None => tree,
        }
    }
}
