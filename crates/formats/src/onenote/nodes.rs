pub mod kinds {
    pub const EMBEDDED_FILE: u32 = 0x0006_0035;
    pub const EMBEDDED_FILE_CONTAINER: u32 = 0x0008_0036;
    pub const IMAGE: u32 = 0x0006_0011;
    pub const PICTURE_CONTAINER: u32 = 0x0008_0039;
    pub const XPS_CONTAINER: u32 = 0x0008_003a;
    pub const FRAME: u32 = 0x0006_0058;
    pub const NOTE_TAG_DEFINITION: u32 = 0x0012_0043;
    pub const NUMBER_LIST: u32 = 0x0006_0012;
    pub const OUTLINE_ELEMENT: u32 = 0x0006_000d;
    pub const OUTLINE_GROUP: u32 = 0x0006_0019;
    pub const OUTLINE: u32 = 0x0006_000c;
    pub const PAGE_MANIFEST: u32 = 0x0006_0037;
    pub const PAGE_METADATA: u32 = 0x0002_0030;
    pub const PAGE: u32 = 0x0006_000b;
    pub const PAGE_SERIES: u32 = 0x0006_0008;
    pub const PARAGRAPH_STYLE: u32 = 0x0012_004d;
    pub const RICH_TEXT: u32 = 0x0006_000e;
    pub const SECTION: u32 = 0x0006_0007;
    pub const SECTION_METADATA: u32 = 0x0002_0031;
    pub const TABLE: u32 = 0x0006_0022;
    pub const TABLE_ROW: u32 = 0x0006_0023;
    pub const TABLE_CELL: u32 = 0x0006_0024;
    pub const TITLE: u32 = 0x0006_002c;
    pub const INK_CONTAINER: u32 = 0x0006_0014;
    pub const INK_DATA: u32 = 0x0002_003b;
    pub const INK_STROKE: u32 = 0x0002_0047;
    pub const STROKE_PROPERTIES: u32 = 0x0012_0048;
    pub const OTHERS_KNOWN_TO_THE_REFERENCE: [u32; 3] = [0x0012_0001, 0x0002_0044, 0x0002_0001];
}

pub mod properties {
    pub const NOTE_TAGS: u32 = 0x3489;
    pub const NOTE_TAG_DEFINITION: u32 = 0x3488;
    pub const TEXT_RUN_FORMATTING: u32 = 0x1e13;
    pub const TEXT_RUN_DATA: u32 = 0x3499;
    pub const TEXT_RUN_DATA_OBJECT: u32 = 0x3458;
    pub const TEXT_RUN_IS_EMBEDDED: u32 = 0x1e22;
    pub const EMBEDDED_OBJECT_TYPE: u32 = 0x3457;
    pub const INK_SPACE_WIDTH: u32 = 0x1c27;
    pub const INK_SPACE_HEIGHT: u32 = 0x1c28;
    pub const CONTENT_CHILDREN: u32 = 0x1c1f;
    pub const ELEMENT_CHILDREN: u32 = 0x1c20;
    pub const EMBEDDED_FILE_CONTAINER: u32 = 0x1d9b;
    pub const PAGE_SPACES: u32 = 0x1d63;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Is {
    Flag,
    U8,
    U8AtMost(u8),
    Charset,
    U16,
    TagShape,
    U32,
    RecordMedia,
    U64,
    Text,
    Identity,
    Bytes,
    Alignment,
    Colour,
    Indents,
    ListFormat,
    Object,
    Objects,
    Spaces,
    SetsOf(&'static [Field]),
    InkPath,
    InkDimensions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub number: u32,
    pub is: Is,
    pub needed: bool,
}

const fn may(number: u32, is: Is) -> Field {
    Field {
        number,
        is,
        needed: false,
    }
}

const fn must(number: u32, is: Is) -> Field {
    Field {
        number,
        is,
        needed: true,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    Exactly(u32),
    APicture,
    OutlineItem,
    PageContent,
    ElementContent,
}

impl Expected {
    pub fn is_read_as(self, kind: u32) -> Option<bool> {
        let read = match self {
            Self::Exactly(only) => return (only == kind).then_some(true),
            Self::APicture => {
                return matches!(kind, kinds::PICTURE_CONTAINER | kinds::XPS_CONTAINER)
                    .then_some(true);
            }
            Self::OutlineItem => {
                return matches!(kind, kinds::OUTLINE_GROUP | kinds::OUTLINE_ELEMENT)
                    .then_some(true);
            }
            Self::PageContent => matches!(
                kind,
                kinds::IMAGE | kinds::EMBEDDED_FILE | kinds::OUTLINE | kinds::INK_CONTAINER
            ),
            Self::ElementContent => matches!(
                kind,
                kinds::IMAGE
                    | kinds::EMBEDDED_FILE
                    | kinds::RICH_TEXT
                    | kinds::TABLE
                    | kinds::INK_CONTAINER
            ),
        };
        (node(kind).is_some() || kinds::OTHERS_KNOWN_TO_THE_REFERENCE.contains(&kind))
            .then_some(read)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    All,
    TheFirst,
    TheFirstWhichMustBeThere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Children {
    pub number: u32,
    pub taken: Taken,
    pub expected: Expected,
}

const fn all(number: u32, expected: Expected) -> Children {
    Children {
        number,
        taken: Taken::All,
        expected,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    pub fields: &'static [Field],
    pub children: &'static [Children],
}

const LAST_MODIFIED: Field = must(0x1d7a, Is::U32);
const ALIGNED_IN_PARENT: Field = may(0x1c3e, Is::Alignment);
const ALIGNED_ITSELF: Field = may(0x1c84, Is::Alignment);
const CHILD_LEVEL: Field = must(0x1c03, Is::U8);
const WIDTH_AT_MOST: Field = may(0x1c1b, Is::U32);
const HEIGHT_AT_MOST: Field = may(0x1c1c, Is::U32);
const SIZE_SET_BY_USER: Field = may(0x1cbd, Is::Flag);
const FROM_PARENT_ACROSS: Field = may(0x1c14, Is::U32);
const FROM_PARENT_DOWN: Field = may(0x1c15, Is::U32);
const PICTURE: Field = may(0x1c3f, Is::Object);
const PICTURE_WIDTH: Field = may(0x34cd, Is::U32);
const PICTURE_HEIGHT: Field = may(0x34ce, Is::U32);
const TEXT: Field = may(0x1c22, Is::Text);
const TEXT_LANGUAGE: Field = may(0x1cfe, Is::U16);
const LANGUAGE: Field = may(0x1c3b, Is::U32);
const ELEMENT_CHILDREN: Field = may(properties::ELEMENT_CHILDREN, Is::Objects);
const ELEMENT_CHILDREN_NEEDED: Field = must(properties::ELEMENT_CHILDREN, Is::Objects);
const CONTENT_CHILDREN: Field = may(properties::CONTENT_CHILDREN, Is::Objects);
const LIST_SPACING: Field = may(0x1ccb, Is::U32);
const DELETABLE: Field = may(0x1d0c, Is::Flag);
const CANNOT_BE_SELECTED: Field = may(0x1cb2, Is::Flag);
const IS_TITLE_TEXT: Field = may(0x1cb4, Is::Flag);
const IS_TITLE_DATE: Field = may(0x1cb5, Is::Flag);
const IDENTITY: Field = must(0x1c30, Is::Identity);
const TAGS: Field = may(
    properties::NOTE_TAGS,
    Is::SetsOf(&[
        may(0x346f, Is::U32),
        must(0x346e, Is::U32),
        must(0x3470, Is::U16),
    ]),
);

pub fn node(kind: u32) -> Option<&'static Node> {
    Some(match kind {
        kinds::EMBEDDED_FILE => &EMBEDDED_FILE,
        kinds::EMBEDDED_FILE_CONTAINER => &EMBEDDED_FILE_CONTAINER,
        kinds::IMAGE => &IMAGE,
        kinds::PICTURE_CONTAINER | kinds::XPS_CONTAINER => &PICTURE_CONTAINER,
        kinds::FRAME => &FRAME,
        kinds::NOTE_TAG_DEFINITION => &NOTE_TAG_DEFINITION,
        kinds::NUMBER_LIST => &NUMBER_LIST,
        kinds::OUTLINE_ELEMENT => &OUTLINE_ELEMENT,
        kinds::OUTLINE_GROUP => &OUTLINE_GROUP,
        kinds::OUTLINE => &OUTLINE,
        kinds::PAGE_MANIFEST => &PAGE_MANIFEST,
        kinds::PAGE_METADATA => &PAGE_METADATA,
        kinds::PAGE => &PAGE,
        kinds::PAGE_SERIES => &PAGE_SERIES,
        kinds::PARAGRAPH_STYLE => &PARAGRAPH_STYLE,
        kinds::RICH_TEXT => &RICH_TEXT,
        kinds::SECTION => &SECTION,
        kinds::SECTION_METADATA => &SECTION_METADATA,
        kinds::TABLE => &TABLE,
        kinds::TABLE_ROW => &TABLE_ROW,
        kinds::TABLE_CELL => &TABLE_CELL,
        kinds::TITLE => &TITLE,
        kinds::INK_CONTAINER => &INK_CONTAINER,
        kinds::INK_DATA => &INK_DATA,
        kinds::INK_STROKE => &INK_STROKE,
        kinds::STROKE_PROPERTIES => &STROKE_PROPERTIES,
        _ => return None,
    })
}

static EMBEDDED_FILE: Node = Node {
    fields: &[
        LAST_MODIFIED,
        PICTURE,
        WIDTH_AT_MOST,
        HEIGHT_AT_MOST,
        SIZE_SET_BY_USER,
        TEXT,
        TEXT_LANGUAGE,
        ALIGNED_IN_PARENT,
        ALIGNED_ITSELF,
        must(properties::EMBEDDED_FILE_CONTAINER, Is::Object),
        must(0x1d9c, Is::Text),
        may(0x1d9d, Is::Text),
        may(0x1d24, Is::RecordMedia),
        PICTURE_WIDTH,
        PICTURE_HEIGHT,
        FROM_PARENT_ACROSS,
        FROM_PARENT_DOWN,
        TAGS,
    ],
    children: &[all(
        properties::EMBEDDED_FILE_CONTAINER,
        Expected::Exactly(kinds::EMBEDDED_FILE_CONTAINER),
    )],
};

static EMBEDDED_FILE_CONTAINER: Node = Node {
    fields: &[],
    children: &[],
};

static IMAGE: Node = Node {
    fields: &[
        LAST_MODIFIED,
        PICTURE,
        WIDTH_AT_MOST,
        HEIGHT_AT_MOST,
        SIZE_SET_BY_USER,
        LANGUAGE,
        may(0x1e58, Is::Text),
        ALIGNED_IN_PARENT,
        ALIGNED_ITSELF,
        may(0x1dd7, Is::Text),
        may(0x3480, Is::U32),
        TEXT,
        TEXT_LANGUAGE,
        PICTURE_WIDTH,
        PICTURE_HEIGHT,
        may(0x1e20, Is::Text),
        FROM_PARENT_ACROSS,
        FROM_PARENT_DOWN,
        may(0x1d13, Is::Flag),
        TAGS,
        CONTENT_CHILDREN,
    ],
    children: &[
        all(0x1c3f, Expected::APicture),
        all(
            properties::CONTENT_CHILDREN,
            Expected::Exactly(kinds::FRAME),
        ),
    ],
};

static PICTURE_CONTAINER: Node = Node {
    fields: &[may(0x3424, Is::Text)],
    children: &[],
};

static FRAME: Node = Node {
    fields: &[may(0x35f2, Is::U32), must(0x35f3, Is::Text)],
    children: &[],
};

static NOTE_TAG_DEFINITION: Node = Node {
    fields: &[
        must(0x3468, Is::Text),
        must(0x3467, Is::U32),
        must(0x3464, Is::TagShape),
        may(0x3465, Is::Colour),
        may(0x3466, Is::Colour),
        must(0x3463, Is::U16),
    ],
    children: &[],
};

static NUMBER_LIST: Node = Node {
    fields: &[
        LAST_MODIFIED,
        may(0x1c52, Is::Text),
        may(0x1cb7, Is::U32),
        must(0x1c1a, Is::ListFormat),
        may(0x1c04, Is::Flag),
        may(0x1c05, Is::Flag),
        LANGUAGE,
        may(0x1c0a, Is::Text),
        may(0x1c0b, Is::U16),
        may(0x1c0c, Is::Colour),
    ],
    children: &[],
};

static OUTLINE_ELEMENT: Node = Node {
    fields: &[
        must(0x1d09, Is::U32),
        LAST_MODIFIED,
        ELEMENT_CHILDREN,
        CHILD_LEVEL,
        CONTENT_CHILDREN,
        may(0x1c26, Is::Objects),
        LIST_SPACING,
        must(0x1d78, Is::Object),
        must(0x1d79, Is::Object),
        may(0x1c34, Is::Flag),
        DELETABLE,
        CANNOT_BE_SELECTED,
        IS_TITLE_TEXT,
    ],
    children: &[
        all(properties::ELEMENT_CHILDREN, Expected::OutlineItem),
        all(properties::CONTENT_CHILDREN, Expected::ElementContent),
        all(0x1c26, Expected::Exactly(kinds::NUMBER_LIST)),
    ],
};

static OUTLINE_GROUP: Node = Node {
    fields: &[LAST_MODIFIED, ELEMENT_CHILDREN, CHILD_LEVEL],
    children: &[all(properties::ELEMENT_CHILDREN, Expected::OutlineItem)],
};

static OUTLINE: Node = Node {
    fields: &[
        LAST_MODIFIED,
        ELEMENT_CHILDREN,
        CHILD_LEVEL,
        HEIGHT_AT_MOST,
        may(0x1cdb, Is::U32),
        may(0x1cec, Is::U32),
        WIDTH_AT_MOST,
        may(0x1cff, Is::Flag),
        SIZE_SET_BY_USER,
        LIST_SPACING,
        must(0x1c12, Is::Indents),
        FROM_PARENT_ACROSS,
        FROM_PARENT_DOWN,
        ALIGNED_IN_PARENT,
        ALIGNED_ITSELF,
        DELETABLE,
        IS_TITLE_DATE,
        CANNOT_BE_SELECTED,
        IS_TITLE_TEXT,
        may(0x1cde, Is::Flag),
        may(0x1cf9, Is::Flag),
        may(0x1c00, Is::Flag),
    ],
    children: &[all(properties::ELEMENT_CHILDREN, Expected::OutlineItem)],
};

static PAGE_MANIFEST: Node = Node {
    fields: &[must(properties::CONTENT_CHILDREN, Is::Objects)],
    children: &[Children {
        number: properties::CONTENT_CHILDREN,
        taken: Taken::TheFirstWhichMustBeThere,
        expected: Expected::Exactly(kinds::PAGE),
    }],
};

static PAGE_METADATA: Node = Node {
    fields: &[
        IDENTITY,
        must(0x1cf3, Is::Text),
        may(0x1d82, Is::U32),
        may(0x348b, Is::U32),
        may(0x1dff, Is::U32),
        must(0x1c65, Is::U64),
        may(0x1de9, Is::Flag),
    ],
    children: &[],
};

static PAGE: Node = Node {
    fields: &[
        may(0x1d7a, Is::U32),
        may(0x1d3c, Is::Text),
        may(0x1d75, Is::Text),
        ELEMENT_CHILDREN,
        may(0x1d5f, Is::Objects),
        may(0x1c8e, Is::Flag),
        may(0x1c01, Is::U32),
        may(0x1c02, Is::U32),
        may(0x1d0f, Is::U32),
        may(0x1d10, Is::U32),
        may(0x1c4e, Is::U32),
        may(0x1c4f, Is::U32),
        may(0x1c4c, Is::U32),
        may(0x1c4d, Is::U32),
        may(0x1c8b, Is::U8AtMost(15)),
        may(0x1c92, Is::Flag),
    ],
    children: &[
        Children {
            number: 0x1d5f,
            taken: Taken::TheFirst,
            expected: Expected::Exactly(kinds::TITLE),
        },
        all(properties::ELEMENT_CHILDREN, Expected::PageContent),
    ],
};

static PAGE_SERIES: Node = Node {
    fields: &[
        IDENTITY,
        may(properties::PAGE_SPACES, Is::Spaces),
        may(0x3442, Is::Objects),
        may(0x1c65, Is::U64),
    ],
    children: &[],
};

static PARAGRAPH_STYLE: Node = Node {
    fields: &[
        may(0x1d01, Is::Charset),
        may(0x1c04, Is::Flag),
        may(0x1c05, Is::Flag),
        may(0x1c06, Is::Flag),
        may(0x1c07, Is::Flag),
        may(0x1c08, Is::Flag),
        may(0x1c09, Is::Flag),
        may(0x1c0a, Is::Text),
        may(0x1c0b, Is::U16),
        may(0x1c0c, Is::Colour),
        may(0x1c0d, Is::Colour),
        may(0x348a, Is::Text),
        may(0x345a, Is::Text),
        may(0x3477, Is::U8),
        may(0x342e, Is::U32),
        may(0x342f, Is::U32),
        may(0x3430, Is::U32),
        LANGUAGE,
        may(0x3401, Is::Flag),
        may(0x1e14, Is::Flag),
        may(0x1e19, Is::Flag),
        may(0x1e16, Is::Flag),
        may(properties::TEXT_RUN_IS_EMBEDDED, Is::Flag),
        may(properties::EMBEDDED_OBJECT_TYPE, Is::U32),
    ],
    children: &[],
};

static RICH_TEXT: Node = Node {
    fields: &[
        LAST_MODIFIED,
        may(0x1c00, Is::Flag),
        may(properties::TEXT_RUN_FORMATTING, Is::Objects),
        may(0x1e12, Is::Bytes),
        may(properties::TEXT_RUN_DATA_OBJECT, Is::Objects),
        must(0x342c, Is::Object),
        may(0x342e, Is::U32),
        may(0x342f, Is::U32),
        may(0x3430, Is::U32),
        may(0x3477, Is::U8),
        TEXT,
        may(0x3498, Is::Bytes),
        ALIGNED_IN_PARENT,
        ALIGNED_ITSELF,
        may(0x1c87, Is::Flag),
        may(0x1c88, Is::Flag),
        IS_TITLE_DATE,
        IS_TITLE_TEXT,
        TEXT_LANGUAGE,
        may(0x3476, Is::Flag),
        TAGS,
        may(
            properties::TEXT_RUN_DATA,
            Is::SetsOf(&[
                may(properties::INK_SPACE_WIDTH, Is::U32),
                may(properties::INK_SPACE_HEIGHT, Is::U32),
                may(0x349e, Is::U32),
                may(0x349f, Is::U32),
                may(0x34a1, Is::U32),
                may(0x34a0, Is::U32),
                may(0x34a2, Is::U32),
                may(0x34a3, Is::U32),
            ]),
        ),
    ],
    children: &[
        all(0x342c, Expected::Exactly(kinds::PARAGRAPH_STYLE)),
        all(
            properties::TEXT_RUN_FORMATTING,
            Expected::Exactly(kinds::PARAGRAPH_STYLE),
        ),
    ],
};

static SECTION: Node = Node {
    fields: &[IDENTITY, ELEMENT_CHILDREN, must(0x1c65, Is::U64)],
    children: &[],
};

static SECTION_METADATA: Node = Node {
    fields: &[
        must(0x1d82, Is::U32),
        must(0x348b, Is::U32),
        may(0x349b, Is::Text),
        may(0x1cbe, Is::U32),
    ],
    children: &[],
};

static TABLE: Node = Node {
    fields: &[
        LAST_MODIFIED,
        ELEMENT_CHILDREN_NEEDED,
        must(0x1d57, Is::U32),
        must(0x1d58, Is::U32),
        may(0x1d7d, Is::Bytes),
        may(0x1d66, Is::Bytes),
        may(0x1d5e, Is::Flag),
        ALIGNED_IN_PARENT,
        ALIGNED_ITSELF,
        TAGS,
    ],
    children: &[all(
        properties::ELEMENT_CHILDREN,
        Expected::Exactly(kinds::TABLE_ROW),
    )],
};

static TABLE_ROW: Node = Node {
    fields: &[may(0x1d7a, Is::U32), ELEMENT_CHILDREN_NEEDED],
    children: &[all(
        properties::ELEMENT_CHILDREN,
        Expected::Exactly(kinds::TABLE_CELL),
    )],
};

static TABLE_CELL: Node = Node {
    fields: &[
        may(0x1d7a, Is::U32),
        ELEMENT_CHILDREN_NEEDED,
        WIDTH_AT_MOST,
        must(0x1c12, Is::Indents),
        may(0x1e26, Is::U32),
    ],
    children: &[all(
        properties::ELEMENT_CHILDREN,
        Expected::Exactly(kinds::OUTLINE_ELEMENT),
    )],
};

static TITLE: Node = Node {
    fields: &[
        LAST_MODIFIED,
        ELEMENT_CHILDREN_NEEDED,
        must(0x1c14, Is::U32),
        must(0x1c15, Is::U32),
        ALIGNED_IN_PARENT,
        ALIGNED_ITSELF,
    ],
    children: &[all(
        properties::ELEMENT_CHILDREN,
        Expected::Exactly(kinds::OUTLINE),
    )],
};

static INK_CONTAINER: Node = Node {
    fields: &[
        may(0x1d7a, Is::U32),
        FROM_PARENT_ACROSS,
        FROM_PARENT_DOWN,
        may(0x3415, Is::Object),
        may(0x1c46, Is::U32),
    ],
    children: &[all(0x3415, Expected::Exactly(kinds::INK_DATA))],
};

static INK_DATA: Node = Node {
    fields: &[must(0x3416, Is::Objects), may(0x3418, Is::Bytes)],
    children: &[all(0x3416, Expected::Exactly(kinds::INK_STROKE))],
};

static INK_STROKE: Node = Node {
    fields: &[
        must(0x340b, Is::InkPath),
        must(0x341c, Is::U8AtMost(2)),
        LANGUAGE,
        must(0x3409, Is::Object),
    ],
    children: &[all(0x3409, Expected::Exactly(kinds::STROKE_PROPERTIES))],
};

static STROKE_PROPERTIES: Node = Node {
    fields: &[
        may(0x340e, Is::Flag),
        may(0x3410, Is::Flag),
        may(0x3411, Is::Flag),
        may(0x3412, Is::U8),
        may(0x3413, Is::U8),
        may(0x3414, Is::U8),
        must(0x340c, Is::U32),
        must(0x340d, Is::U32),
        may(0x340f, Is::U32),
        must(0x340a, Is::InkDimensions),
    ],
    children: &[],
};
