use crate::regular_expression_classes::ByteClass;
use crate::regular_expression_escapes::DataEscape;
use crate::regular_expression_items::Item;
use crate::regular_expression_options::Options;
use crate::regular_expression_reader::{Atom, Reader};
use crate::regular_expression_syntax::MalformedRegularExpression;
use crate::regular_expression_written_bytes::WrittenBytes;
use crate::regular_expression_zero_width::ZeroWidth;

const BACKSPACE: u8 = 0x08;
const DEEPEST_CLASS_NESTING: usize = 15;

enum LastRead {
    NothingThatStartsARange,
    Byte(u8),
    StartOfARange(u8),
    Bytes,
    BytesThenAHyphen,
}

enum SetOperator {
    Join,
    Subtract,
    KeepWhatIsInOneOnly,
}

impl<'p> Reader<'p> {
    pub(crate) fn class_or_word_edge(
        &mut self,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let starts_a_word = self.take(b"[:<:]]");
        if starts_a_word || self.take(b"[:>:]]") {
            let boundary = self.zero_width(options).word_boundary(true);
            let options_of_the_edge = Options {
                ascii_words: false,
                ..options
            };
            let words = self.settings.words(options_of_the_edge, false).bytes;
            let edge = ZeroWidth {
                words,
                ..self.zero_width(options)
            };
            return Ok(Atom::FixedThenRepeatable(
                Item::ZeroWidth(boundary),
                Item::ZeroWidth(if starts_a_word {
                    edge.word_ahead()
                } else {
                    edge.word_behind()
                }),
            ));
        }
        if length_of_a_posix_class(self.rest()).is_some() {
            return Err(MalformedRegularExpression::PosixClassOutsideAClass);
        }
        Ok(Atom::Repeatable(Item::Byte(self.class(options)?)))
    }

    fn next_in_class(&mut self) -> Result<u8, MalformedRegularExpression> {
        self.next()
            .ok_or(MalformedRegularExpression::UnterminatedClass)
    }

    fn class_is_negated(&mut self, options: Options) -> bool {
        let mut negated = false;
        loop {
            let skipped = self.take(b"\\E")
                || self.take(b"\\Q\\E")
                || (options.extended_in_classes && (self.take(b" ") || self.take(b"\t")));
            if !skipped {
                if negated || !self.take(b"^") {
                    return negated;
                }
                negated = true;
            }
        }
    }

    pub(crate) fn class(
        &mut self,
        options: Options,
    ) -> Result<WrittenBytes, MalformedRegularExpression> {
        let negated = self.class_is_negated(options);
        let mut class = ByteClass::default();
        let mut holds_a_property = false;
        let mut last = LastRead::NothingThatStartsARange;
        if self.take(b"]") {
            class.insert(b']');
            last = LastRead::Byte(b']');
        }
        let mut quoting = false;
        loop {
            let byte = self.next_in_class()?;
            let literal = if quoting {
                if byte == b'\\' && self.take(b"E") {
                    quoting = false;
                    continue;
                }
                byte
            } else {
                match byte {
                    b' ' | b'\t' if options.extended_in_classes => continue,
                    b']' => {
                        if matches!(last, LastRead::StartOfARange(_)) {
                            class.insert(b'-');
                        }
                        let class = if negated { class.complement() } else { class };
                        return Ok(WrittenBytes::class(class, holds_a_property));
                    }
                    b'[' if length_of_a_posix_class(self.rest()).is_some() => {
                        let posix = self.posix_class(options)?;
                        holds_a_property |= posix.holds_a_property();
                        class.insert_all(&posix.bytes);
                        last = last.followed_by_bytes()?;
                        continue;
                    }
                    b'-' => match last {
                        LastRead::Byte(low) => {
                            last = LastRead::StartOfARange(low);
                            continue;
                        }
                        LastRead::Bytes => {
                            class.insert(b'-');
                            last = LastRead::BytesThenAHyphen;
                            continue;
                        }
                        _ => b'-',
                    },
                    b'\\' if self.take(b"Q") => {
                        quoting = true;
                        continue;
                    }
                    b'\\' if self.take(b"E") => continue,
                    b'\\' => match self.escape_in_class(options)? {
                        DataEscape::Byte(byte) => byte,
                        DataEscape::Bytes(bytes) => {
                            holds_a_property |= bytes.holds_a_property();
                            class.insert_all(&bytes.bytes);
                            last = last.followed_by_bytes()?;
                            continue;
                        }
                    },
                    literal => literal,
                }
            };
            last = match last {
                LastRead::StartOfARange(low) if literal < low => {
                    return Err(MalformedRegularExpression::RangeOutOfOrder);
                }
                LastRead::StartOfARange(low) => {
                    for byte in low..=literal {
                        class.insert_all(&self.settings.folded(byte, options));
                    }
                    LastRead::NothingThatStartsARange
                }
                LastRead::BytesThenAHyphen => return Err(MalformedRegularExpression::InvalidRange),
                LastRead::NothingThatStartsARange | LastRead::Byte(_) | LastRead::Bytes => {
                    class.insert_all(&self.settings.folded(literal, options));
                    LastRead::Byte(literal)
                }
            };
        }
    }

    fn posix_class(
        &mut self,
        options: Options,
    ) -> Result<WrittenBytes, MalformedRegularExpression> {
        let unknown = MalformedRegularExpression::UnknownPosixClass;
        let length = length_of_a_posix_class(self.rest()).ok_or(unknown)?;
        let text = self.rest().get(..length).unwrap_or_default();
        self.advance(length);
        let name = text
            .strip_prefix(b":")
            .and_then(|text| text.strip_suffix(b":]"))
            .ok_or(unknown)?;
        let (negated, name) = match name.split_first() {
            Some((b'^', name)) => (true, name),
            _ => (false, name),
        };
        let class = self.settings.posix_class(name, options).ok_or(unknown)?;
        Ok(if negated {
            WrittenBytes {
                bytes: class.bytes.complement(),
                ..class
            }
        } else {
            class
        })
    }

    fn escape_in_class(
        &mut self,
        options: Options,
    ) -> Result<DataEscape, MalformedRegularExpression> {
        match self.peek() {
            Some(b'b') => {
                self.advance(1);
                Ok(DataEscape::Byte(BACKSPACE))
            }
            Some(literal @ (b'k' | b'g' | b'8' | b'9')) => {
                self.advance(1);
                Ok(DataEscape::Byte(literal))
            }
            _ => self.data_escape(options),
        }
    }

    pub(crate) fn extended_class(
        &mut self,
        options: Options,
    ) -> Result<WrittenBytes, MalformedRegularExpression> {
        let bytes = self.set_expression(options, b']', 1)?;
        if self.next() != Some(b')') {
            return Err(MalformedRegularExpression::MalformedExtendedClass);
        }
        Ok(bytes)
    }

    fn skip_in_an_extended_class(&mut self) {
        while self.take(b" ") || self.take(b"\t") || self.take(b"\\E") || self.take(b"\\Q\\E") {}
    }

    fn set_expression(
        &mut self,
        options: Options,
        closing: u8,
        depth: usize,
    ) -> Result<WrittenBytes, MalformedRegularExpression> {
        let malformed = MalformedRegularExpression::MalformedExtendedClass;
        if depth > DEEPEST_CLASS_NESTING {
            return Err(malformed);
        }
        let mut settled = ByteClass::default();
        let mut holds_a_property = false;
        let mut operator = SetOperator::Join;
        let mut shared = self.set_operand(options, depth)?;
        loop {
            self.skip_in_an_extended_class();
            let byte = self.next_in_class()?;
            if byte == b'&' {
                let operand = self.set_operand(options, depth)?;
                shared = WrittenBytes::class(
                    shared.bytes.shared_with(&operand.bytes),
                    shared.holds_a_property() || operand.holds_a_property(),
                );
                continue;
            }
            holds_a_property |= shared.holds_a_property();
            settled = match operator {
                SetOperator::Join => settled.joined_with(&shared.bytes),
                SetOperator::Subtract => settled.shared_with(&shared.bytes.complement()),
                SetOperator::KeepWhatIsInOneOnly => settled.in_one_only(&shared.bytes),
            };
            operator = match byte {
                b'+' | b'|' => SetOperator::Join,
                b'-' => SetOperator::Subtract,
                b'^' => SetOperator::KeepWhatIsInOneOnly,
                byte if byte == closing => {
                    return Ok(WrittenBytes::class(settled, holds_a_property));
                }
                _ => return Err(malformed),
            };
            shared = self.set_operand(options, depth)?;
        }
    }

    fn set_operand(
        &mut self,
        options: Options,
        depth: usize,
    ) -> Result<WrittenBytes, MalformedRegularExpression> {
        let malformed = MalformedRegularExpression::MalformedExtendedClass;
        let inner = depth.saturating_add(1);
        let mut negated = false;
        loop {
            self.skip_in_an_extended_class();
            if !self.take(b"!") {
                break;
            }
            negated = !negated;
        }
        let bytes = match self.next_in_class()? {
            b'[' if length_of_a_posix_class(self.rest()).is_some() => self.posix_class(options)?,
            b'[' if inner > DEEPEST_CLASS_NESTING => return Err(malformed),
            b'[' => self.class(Options {
                extended_in_classes: true,
                ..options
            })?,
            b'(' => self.set_expression(options, b')', inner)?,
            b'\\' => match self.escape_in_class(options)? {
                DataEscape::Byte(byte) => self.settings.folded(byte, options).into(),
                DataEscape::Bytes(bytes) => bytes,
            },
            _ => return Err(malformed),
        };
        let set = if negated {
            bytes.bytes.complement()
        } else {
            bytes.bytes
        };
        Ok(WrittenBytes::class(set, bytes.holds_a_property()))
    }
}

impl LastRead {
    const fn followed_by_bytes(&self) -> Result<Self, MalformedRegularExpression> {
        match self {
            Self::StartOfARange(_) | Self::BytesThenAHyphen => {
                Err(MalformedRegularExpression::InvalidRange)
            }
            Self::NothingThatStartsARange | Self::Byte(_) | Self::Bytes => Ok(Self::Bytes),
        }
    }
}

fn length_of_a_posix_class(text: &[u8]) -> Option<usize> {
    let (terminator, inner) = text
        .split_first()
        .filter(|(first, _)| matches!(first, b':' | b'.' | b'='))?;
    let mut at = 0usize;
    loop {
        let next = at.saturating_add(1);
        let pair = (inner.get(at)?, inner.get(next)?);
        match pair {
            (b'\\', b']' | b'\\') => at = next,
            (b'[', after) if after == terminator => return None,
            (b']', _) => return None,
            (byte, b']') if byte == terminator => return Some(next.saturating_add(2)),
            _ => {}
        }
        at = at.saturating_add(1);
    }
}
