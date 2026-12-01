#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    InString,
    UnderscoreAfterSpace,
    UnderscoreThenReturn,
    AfterSpace,
}

const HELD_BACK_FOR_A_JOINED_LINE: usize = 2;

pub struct SourceNormaliser {
    state: State,
    held_back: Vec<u8>,
}

impl SourceNormaliser {
    pub const fn new() -> Self {
        Self {
            state: State::Normal,
            held_back: Vec::new(),
        }
    }

    pub fn take(&mut self, source: &[u8], into: &mut Vec<u8>) {
        let output = &mut self.held_back;
        let mut state = self.state;
        for byte in source {
            state = match *byte {
                b'"' => {
                    output.push(b'"');
                    match state {
                        State::InString => State::Normal,
                        State::Normal | State::UnderscoreAfterSpace | State::AfterSpace => {
                            State::InString
                        }
                        State::UnderscoreThenReturn => state,
                    }
                }
                b'_' => {
                    output.push(b'_');
                    match state {
                        State::AfterSpace => State::UnderscoreAfterSpace,
                        State::Normal
                        | State::InString
                        | State::UnderscoreAfterSpace
                        | State::UnderscoreThenReturn => state,
                    }
                }
                b'\r' => {
                    output.push(b'\r');
                    match state {
                        State::UnderscoreAfterSpace => State::UnderscoreThenReturn,
                        State::Normal
                        | State::InString
                        | State::UnderscoreThenReturn
                        | State::AfterSpace => state,
                    }
                }
                b'\n' => match state {
                    State::UnderscoreAfterSpace => {
                        output.pop();
                        State::AfterSpace
                    }
                    State::UnderscoreThenReturn => {
                        output.pop();
                        output.pop();
                        State::AfterSpace
                    }
                    State::Normal | State::InString | State::AfterSpace => {
                        output.push(b'\n');
                        state
                    }
                },
                b' ' | b'\t' => {
                    if state != State::AfterSpace {
                        output.push(b' ');
                    }
                    match state {
                        State::Normal | State::UnderscoreAfterSpace => State::AfterSpace,
                        State::InString | State::UnderscoreThenReturn | State::AfterSpace => state,
                    }
                }
                other => match state {
                    State::Normal | State::UnderscoreAfterSpace | State::AfterSpace => {
                        output.push(other.to_ascii_lowercase());
                        State::Normal
                    }
                    State::InString | State::UnderscoreThenReturn => {
                        output.push(other);
                        state
                    }
                },
            };
        }
        self.state = state;
        let ready = output.len().saturating_sub(HELD_BACK_FOR_A_JOINED_LINE);
        into.extend(output.drain(..ready));
    }

    pub fn finish(&mut self, into: &mut Vec<u8>) {
        into.append(&mut self.held_back);
    }
}

#[cfg(test)]
mod tests {
    use super::SourceNormaliser;

    const SOURCE: &[u8] =
        b"Sub  A()\r\n  x = \"Keep  _\r\n Case\" _\r\n  & y _\n  + z\r\nEnd Sub _\r\nX";

    fn normalised_in_pieces_of(length: usize) -> Vec<u8> {
        let mut normaliser = SourceNormaliser::new();
        let mut output = Vec::new();
        for piece in SOURCE.chunks(length) {
            normaliser.take(piece, &mut output);
        }
        normaliser.finish(&mut output);
        output
    }

    #[test]
    fn a_source_normalised_in_pieces_is_the_source_normalised_whole() {
        let whole = normalised_in_pieces_of(SOURCE.len());

        assert_eq!(
            whole,
            b"sub a()\r\n x = \"Keep  _\r\n Case\" & y + z\r\nend sub x".to_vec()
        );
        for length in 1..SOURCE.len() {
            assert_eq!(normalised_in_pieces_of(length), whole, "pieces of {length}");
        }
    }
}
