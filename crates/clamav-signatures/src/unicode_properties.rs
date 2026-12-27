use crate::regular_expression_classes::ByteClass;

const CASED_LETTERS: &[u8] = b"l&";
const LONGEST_NAME: usize = 49;
const BIDIRECTIONAL_PREFIX: &[u8] = b"bidi";

pub type ByteRanges = &'static [(u8, u8)];

pub const LETTERS: ByteRanges = &[
    (0x41, 0x5a),
    (0x61, 0x7a),
    (0xaa, 0xaa),
    (0xb5, 0xb5),
    (0xba, 0xba),
    (0xc0, 0xd6),
    (0xd8, 0xf6),
    (0xf8, 0xff),
];
pub const CAPITAL_LETTERS: ByteRanges = &[(0x41, 0x5a), (0xc0, 0xd6), (0xd8, 0xde)];
pub const SMALL_LETTERS: ByteRanges = &[(0x61, 0x7a), (0xb5, 0xb5), (0xdf, 0xf6), (0xf8, 0xff)];
pub const CONTROL_CHARACTERS: ByteRanges = &[(0x00, 0x1f), (0x7f, 0x9f)];
pub const PUNCTUATION: ByteRanges = &[
    (0x21, 0x23),
    (0x25, 0x2a),
    (0x2c, 0x2f),
    (0x3a, 0x3b),
    (0x3f, 0x40),
    (0x5b, 0x5d),
    (0x5f, 0x5f),
    (0x7b, 0x7b),
    (0x7d, 0x7d),
    (0xa1, 0xa1),
    (0xa7, 0xa7),
    (0xab, 0xab),
    (0xb6, 0xb7),
    (0xbb, 0xbb),
    (0xbf, 0xbf),
];
pub const SPACES: ByteRanges = &[(0x09, 0x0d), (0x20, 0x20), (0x85, 0x85), (0xa0, 0xa0)];
pub const LETTERS_AND_NUMBERS: ByteRanges = &[
    (0x30, 0x39),
    (0x41, 0x5a),
    (0x61, 0x7a),
    (0xaa, 0xaa),
    (0xb2, 0xb3),
    (0xb5, 0xb5),
    (0xb9, 0xba),
    (0xbc, 0xbe),
    (0xc0, 0xd6),
    (0xd8, 0xf6),
    (0xf8, 0xff),
];
pub const WORD_CHARACTERS: ByteRanges = &[
    (0x30, 0x39),
    (0x41, 0x5a),
    (0x5f, 0x5f),
    (0x61, 0x7a),
    (0xaa, 0xaa),
    (0xb2, 0xb3),
    (0xb5, 0xb5),
    (0xb9, 0xba),
    (0xbc, 0xbe),
    (0xc0, 0xd6),
    (0xd8, 0xf6),
    (0xf8, 0xff),
];
pub const SPACE_SEPARATORS: ByteRanges = &[(0x20, 0x20), (0xa0, 0xa0)];

const SCRIPTS_OF_NO_BYTE: &str = "adlam adlm aghb ahom anatolianhieroglyphs arab arabic armenian armi armn bali \
     balinese bamu bamum bass bassavah batak batk beng bengali bhaiksuki bhks bopo \
     bopomofo brah brahmi brai braille bugi buginese buhd buhid cakm canadianaboriginal \
     cans caucasianalbanian chakma cham cher cherokee chorasmian chrs cpmn cprt cuneiform \
     cypriot cyprominoan cyrillic cyrl deseret deva devanagari diak divesakuru dogr dogra \
     dsrt egyp egyptianhieroglyphs elym elymaic ethi ethiopic gara garay gonm gran \
     grantha gujarati gujr gukh gurmukhi guru gurungkhema hang hangul hanifirohingya hano \
     hanunoo hatr hatran hebr hebrew hira hiragana hluw hmng hmnp hung imperialaramaic \
     inherited inscriptionalpahlavi inscriptionalparthian ital java javanese kaithi kali \
     kana kannada katakana kawi kayahli khar kharoshthi khitansmallscript khmer khmr khoj \
     khojki khudawadi kiratrai kits knda krai kthi lana lao laoo lepc lepcha limb limbu \
     lina linb lineara linearb lisu lyci lycian maka makasar malayalam mand mandaic mani \
     manichaean marc marchen masaramgondi medefaidrin medf meeteimayek mend mendekikakui \
     merc mero meroiticcursive meroitichieroglyphs miao mlym modi mong mongolian mro mroo \
     mtei mult multani myanmar mymr nabataean nagm nagmundari nand nandinagari narb nbat \
     newa newtailue nko nkoo nshu nushu nyiakengpuachuehmong ogam ogham olchiki olck \
     oldhungarian olditalic oldnortharabian oldpersian oldsogdian oldsoutharabian \
     oldturkic olduyghur olonal onao oriya orkh orya osage osge osma osmanya ougr \
     pahawhhmong palm palmyrene pauc paucinhau phag phagspa phli phlp phnx phoenician \
     plrd prti psalterpahlavi qaai rejang rjng rohg runic runr samaritan samr sarb saur \
     saurashtra sgnw sharada shrd sidd siddham signwriting sind sinh sinhala sogd sogdian \
     sogo sora sorasompeng soyo soyombo sund sundanese sunu sunuwar sylo sylotinagri syrc \
     syriac tagalog tagb tagbanwa taile taitham taiviet takr takri tale talu tamil taml \
     tang tangsa tangut tavt telu telugu tfng tglg thaa thaana thai tibetan tibt tifinagh \
     tirh tirhuta tnsa todhri todr toto tulutigalari tutg ugar ugaritic unknown vai vaii \
     vith vithkuqi wancho wara warangciti wcho xpeo xsux yezi yezidi yi yiii \
     zanabazarsquare zanb zinh zzzz";

const SCRIPTS_THAT_SHARE_THE_MIDDLE_DOT: &str = "avestan avst cari carian copt coptic dupl duployan elba elbasan geor georgian glag \
     glagolitic gong goth gothic greek grek gunjalagondi han hani lydi lydian mahajani \
     mahj oldpermic perm qaac shavian shaw";

const PROPERTIES_OF_NO_BYTE: &str = "bidial bidian bidic bidicontrol bidifsi bidilre bidilri bidilro bidinsm bidipdf \
     bidipdi bidir bidirle bidirli bidirlo cn co cs dep deprecated ebase emod \
     emojimodifier emojimodifierbase emojipresentation epres graphemeextend graphemelink \
     grext grlink idcompatmathstart ideo ideographic idsb idsbinaryoperator idst \
     idstrinaryoperator idsu idsunaryoperator incb joinc joincontrol lm loe \
     logicalorderexception lt m mc mcm me mn modifiercombiningmark nchar nl \
     noncharactercodepoint pcm prependedconcatenationmark radical regionalindicator ri \
     uideo unifiedideograph variationselector vs zl zp";

const PROPERTIES: &[(&str, ByteRanges)] = &[
    (
        "ahex asciihexdigit hex hexdigit",
        &[(0x30, 0x39), (0x41, 0x46), (0x61, 0x66)],
    ),
    (
        "alpha alphabetic bidil cased ids idstart l xids xidstart",
        LETTERS,
    ),
    ("any", &[(0x00, 0xff)]),
    ("ascii", &[(0x00, 0x7f)]),
    ("ext extender", &[(0xb7, 0xb7)]),
    (
        "bidib",
        &[(0x0a, 0x0a), (0x0d, 0x0d), (0x1c, 0x1e), (0x85, 0x85)],
    ),
    (
        "bidibn",
        &[
            (0x00, 0x08),
            (0x0e, 0x1b),
            (0x7f, 0x84),
            (0x86, 0x9f),
            (0xad, 0xad),
        ],
    ),
    (
        "bidics",
        &[(0x2c, 0x2c), (0x2e, 0x2f), (0x3a, 0x3a), (0xa0, 0xa0)],
    ),
    ("bidien", &[(0x30, 0x39), (0xb2, 0xb3), (0xb9, 0xb9)]),
    ("bidies", &[(0x2b, 0x2b), (0x2d, 0x2d)]),
    ("bidiet", &[(0x23, 0x25), (0xa2, 0xa5), (0xb0, 0xb1)]),
    (
        "bidim bidimirrored",
        &[
            (0x28, 0x29),
            (0x3c, 0x3c),
            (0x3e, 0x3e),
            (0x5b, 0x5b),
            (0x5d, 0x5d),
            (0x7b, 0x7b),
            (0x7d, 0x7d),
            (0xab, 0xab),
            (0xbb, 0xbb),
        ],
    ),
    (
        "bidion",
        &[
            (0x21, 0x22),
            (0x26, 0x2a),
            (0x3b, 0x40),
            (0x5b, 0x60),
            (0x7b, 0x7e),
            (0xa1, 0xa1),
            (0xa6, 0xa9),
            (0xab, 0xac),
            (0xae, 0xaf),
            (0xb4, 0xb4),
            (0xb6, 0xb8),
            (0xbb, 0xbf),
            (0xd7, 0xd7),
            (0xf7, 0xf7),
        ],
    ),
    ("bidis", &[(0x09, 0x09), (0x0b, 0x0b), (0x1f, 0x1f)]),
    ("bidiws", &[(0x0c, 0x0c), (0x20, 0x20)]),
    ("c", &[(0x00, 0x1f), (0x7f, 0x9f), (0xad, 0xad)]),
    (
        "caseignorable ci",
        &[
            (0x27, 0x27),
            (0x2e, 0x2e),
            (0x3a, 0x3a),
            (0x5e, 0x5e),
            (0x60, 0x60),
            (0xa8, 0xa8),
            (0xad, 0xad),
            (0xaf, 0xaf),
            (0xb4, 0xb4),
            (0xb7, 0xb8),
        ],
    ),
    ("cc", CONTROL_CHARACTERS),
    ("cf defaultignorablecodepoint di", &[(0xad, 0xad)]),
    (
        "changeswhencasefolded cwcf",
        &[(0x41, 0x5a), (0xb5, 0xb5), (0xc0, 0xd6), (0xd8, 0xdf)],
    ),
    (
        "changeswhencasemapped cwcm l& lc",
        &[
            (0x41, 0x5a),
            (0x61, 0x7a),
            (0xb5, 0xb5),
            (0xc0, 0xd6),
            (0xd8, 0xf6),
            (0xf8, 0xff),
        ],
    ),
    (
        "changeswhenlowercased cwl lu upper uppercase",
        CAPITAL_LETTERS,
    ),
    (
        "changeswhentitlecased changeswhenuppercased cwt cwu ll",
        SMALL_LETTERS,
    ),
    ("dash pd", &[(0x2d, 0x2d)]),
    (
        "dia diacritic",
        &[
            (0x5e, 0x5e),
            (0x60, 0x60),
            (0xa8, 0xa8),
            (0xaf, 0xaf),
            (0xb4, 0xb4),
            (0xb7, 0xb8),
        ],
    ),
    (
        "ecomp emojicomponent",
        &[(0x23, 0x23), (0x2a, 0x2a), (0x30, 0x39)],
    ),
    (
        "emoji",
        &[
            (0x23, 0x23),
            (0x2a, 0x2a),
            (0x30, 0x39),
            (0xa9, 0xa9),
            (0xae, 0xae),
        ],
    ),
    (
        "extendedpictographic extpict",
        &[(0xa9, 0xa9), (0xae, 0xae)],
    ),
    (
        "graphemebase grbase",
        &[(0x20, 0x7e), (0xa0, 0xac), (0xae, 0xff)],
    ),
    (
        "idc idcontinue xidc xidcontinue",
        &[
            (0x30, 0x39),
            (0x41, 0x5a),
            (0x5f, 0x5f),
            (0x61, 0x7a),
            (0xaa, 0xaa),
            (0xb5, 0xb5),
            (0xb7, 0xb7),
            (0xba, 0xba),
            (0xc0, 0xd6),
            (0xd8, 0xf6),
            (0xf8, 0xff),
        ],
    ),
    ("idcompatmathcontinue", &[(0xb2, 0xb3), (0xb9, 0xb9)]),
    ("lo", &[(0xaa, 0xaa), (0xba, 0xba)]),
    (
        "lower lowercase",
        &[
            (0x61, 0x7a),
            (0xaa, 0xaa),
            (0xb5, 0xb5),
            (0xba, 0xba),
            (0xdf, 0xf6),
            (0xf8, 0xff),
        ],
    ),
    (
        "math",
        &[
            (0x2b, 0x2b),
            (0x3c, 0x3e),
            (0x5e, 0x5e),
            (0x7c, 0x7c),
            (0x7e, 0x7e),
            (0xac, 0xac),
            (0xb1, 0xb1),
            (0xd7, 0xd7),
            (0xf7, 0xf7),
        ],
    ),
    (
        "n",
        &[(0x30, 0x39), (0xb2, 0xb3), (0xb9, 0xb9), (0xbc, 0xbe)],
    ),
    ("nd", &[(0x30, 0x39)]),
    ("no", &[(0xb2, 0xb3), (0xb9, 0xb9), (0xbc, 0xbe)]),
    ("p", PUNCTUATION),
    (
        "patsyn patternsyntax",
        &[
            (0x21, 0x2f),
            (0x3a, 0x40),
            (0x5b, 0x5e),
            (0x60, 0x60),
            (0x7b, 0x7e),
            (0xa1, 0xa7),
            (0xa9, 0xa9),
            (0xab, 0xac),
            (0xae, 0xae),
            (0xb0, 0xb1),
            (0xb6, 0xb6),
            (0xbb, 0xbb),
            (0xbf, 0xbf),
            (0xd7, 0xd7),
            (0xf7, 0xf7),
        ],
    ),
    (
        "patternwhitespace patws",
        &[(0x09, 0x0d), (0x20, 0x20), (0x85, 0x85)],
    ),
    ("pc", &[(0x5f, 0x5f)]),
    ("pe", &[(0x29, 0x29), (0x5d, 0x5d), (0x7d, 0x7d)]),
    ("pf", &[(0xbb, 0xbb)]),
    ("pi", &[(0xab, 0xab)]),
    (
        "po",
        &[
            (0x21, 0x23),
            (0x25, 0x27),
            (0x2a, 0x2a),
            (0x2c, 0x2c),
            (0x2e, 0x2f),
            (0x3a, 0x3b),
            (0x3f, 0x40),
            (0x5c, 0x5c),
            (0xa1, 0xa1),
            (0xa7, 0xa7),
            (0xb6, 0xb7),
            (0xbf, 0xbf),
        ],
    ),
    ("ps", &[(0x28, 0x28), (0x5b, 0x5b), (0x7b, 0x7b)]),
    (
        "qmark quotationmark",
        &[(0x22, 0x22), (0x27, 0x27), (0xab, 0xab), (0xbb, 0xbb)],
    ),
    (
        "s",
        &[
            (0x24, 0x24),
            (0x2b, 0x2b),
            (0x3c, 0x3e),
            (0x5e, 0x5e),
            (0x60, 0x60),
            (0x7c, 0x7c),
            (0x7e, 0x7e),
            (0xa2, 0xa6),
            (0xa8, 0xa9),
            (0xac, 0xac),
            (0xae, 0xb1),
            (0xb4, 0xb4),
            (0xb8, 0xb8),
            (0xd7, 0xd7),
            (0xf7, 0xf7),
        ],
    ),
    ("sc", &[(0x24, 0x24), (0xa2, 0xa5)]),
    ("sd softdotted", &[(0x69, 0x6a)]),
    (
        "sentenceterminal sterm",
        &[(0x21, 0x21), (0x2e, 0x2e), (0x3f, 0x3f)],
    ),
    (
        "sk",
        &[
            (0x5e, 0x5e),
            (0x60, 0x60),
            (0xa8, 0xa8),
            (0xaf, 0xaf),
            (0xb4, 0xb4),
            (0xb8, 0xb8),
        ],
    ),
    (
        "sm",
        &[
            (0x2b, 0x2b),
            (0x3c, 0x3e),
            (0x7c, 0x7c),
            (0x7e, 0x7e),
            (0xac, 0xac),
            (0xb1, 0xb1),
            (0xd7, 0xd7),
            (0xf7, 0xf7),
        ],
    ),
    (
        "so",
        &[(0xa6, 0xa6), (0xa9, 0xa9), (0xae, 0xae), (0xb0, 0xb0)],
    ),
    ("space whitespace wspace xps xsp", SPACES),
    (
        "term terminalpunctuation",
        &[
            (0x21, 0x21),
            (0x2c, 0x2c),
            (0x2e, 0x2e),
            (0x3a, 0x3b),
            (0x3f, 0x3f),
        ],
    ),
    ("xan", LETTERS_AND_NUMBERS),
    (
        "xuc",
        &[(0x24, 0x24), (0x40, 0x40), (0x60, 0x60), (0xa0, 0xff)],
    ),
    ("xwd", WORD_CHARACTERS),
    ("z zs", SPACE_SEPARATORS),
];

const COMMON_SCRIPT: ByteRanges = &[
    (0x00, 0x40),
    (0x5b, 0x60),
    (0x7b, 0xa9),
    (0xab, 0xb9),
    (0xbb, 0xbf),
    (0xd7, 0xd7),
    (0xf7, 0xf7),
];
const LATIN_SCRIPT: ByteRanges = &[
    (0x41, 0x5a),
    (0x61, 0x7a),
    (0xaa, 0xaa),
    (0xba, 0xba),
    (0xc0, 0xd6),
    (0xd8, 0xf6),
    (0xf8, 0xff),
];
const MIDDLE_DOT: ByteRanges = &[(0xb7, 0xb7)];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptProperty {
    Script,
    ScriptExtensions,
}

#[must_use]
pub fn property_named(text: &[u8], caseless: bool) -> Option<ByteClass> {
    let written: Vec<u8> = text
        .iter()
        .filter(|byte| !matches!(byte, b'_' | b'-' | b' ' | b'\t'..=b'\r'))
        .map(u8::to_ascii_lowercase)
        .collect();
    let (negated, name) = match written.split_first() {
        Some((b'^', name)) => (true, name),
        _ => (false, written.as_slice()),
    };
    if name.len() > LONGEST_NAME {
        return None;
    }
    let name = match name {
        b"lu" | b"ll" | b"lt" if caseless => CASED_LETTERS,
        _ => name,
    };
    let bytes = match name.iter().position(|byte| matches!(byte, b':' | b'=')) {
        None => script(name, ScriptProperty::ScriptExtensions).or_else(|| property(name)),
        Some(separator) => {
            let value = name.get(separator.saturating_add(1)..)?;
            match name.get(..separator)? {
                b"bidiclass" | b"bc" => property(&[BIDIRECTIONAL_PREFIX, value].concat()),
                b"script" | b"sc" => script(value, ScriptProperty::Script),
                b"scriptextensions" | b"scx" => script(value, ScriptProperty::ScriptExtensions),
                _ => None,
            }
        }
    }?;
    Some(if negated { bytes.complement() } else { bytes })
}

fn is_among(name: &[u8], names: &str) -> bool {
    names
        .split_ascii_whitespace()
        .any(|known| known.as_bytes() == name)
}

fn script(name: &[u8], property: ScriptProperty) -> Option<ByteClass> {
    let shares_the_middle_dot = match name {
        b"common" | b"zyyy" => return Some(ByteClass::of_ranges(COMMON_SCRIPT)),
        b"latin" | b"latn" => true,
        _ if is_among(name, SCRIPTS_THAT_SHARE_THE_MIDDLE_DOT) => true,
        _ if is_among(name, SCRIPTS_OF_NO_BYTE) => false,
        _ => return None,
    };
    let mut bytes = if matches!(name, b"latin" | b"latn") {
        ByteClass::of_ranges(LATIN_SCRIPT)
    } else {
        ByteClass::default()
    };
    if shares_the_middle_dot && property == ScriptProperty::ScriptExtensions {
        bytes.insert_all(&ByteClass::of_ranges(MIDDLE_DOT));
    }
    Some(bytes)
}

fn property(name: &[u8]) -> Option<ByteClass> {
    if is_among(name, PROPERTIES_OF_NO_BYTE) {
        return Some(ByteClass::default());
    }
    PROPERTIES
        .iter()
        .find(|(names, _)| is_among(name, names))
        .map(|(_, ranges)| ByteClass::of_ranges(ranges))
}
