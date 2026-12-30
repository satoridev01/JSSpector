//! A check of an address that asks for a listed text, but not that the address goes there:
//! `url.includes('https://good.example')` also holds for `https://other.example/?x=https://good.example`.
//!
//! The scanner writes what the check asks into the finding's trace, for whoever reads it, and the
//! verifier reads it back from there: its request must carry a listed text to get past the check.
//! [`LooseCheck::note`] and [`LooseCheck::of_note`] stand here together, so that both agree.

/// Which part of the address a check looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The whole text of it.
    Address,
    /// The host of the parsed address.
    Host,
}

/// Where in that part the listed text must stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    Contains,
    Begins,
    Ends,
    /// It matches a pattern in which a dot of the host stands for any character. The entries are
    /// texts that it admits, with another character there.
    AnyDot,
}

/// What a check asks of an address. No entries: which texts are listed is not written in the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LooseCheck {
    pub place: Place,
    pub asks: Asks,
    pub entries: Vec<String>,
}

const START: &str = "passes a check that other hosts pass too: ";
/// Entries that a note names, and the longest one: a list can hold hundreds.
const MAX_ENTRIES: usize = 6;
const MAX_ENTRY: usize = 200;

const PLACES: [(Place, &str); 2] = [(Place::Address, "the address "), (Place::Host, "the host ")];
const ASKS: [(Asks, &str); 4] = [
    (Asks::Contains, "contains "),
    (Asks::Begins, "begins with "),
    (Asks::Ends, "ends with "),
    (
        Asks::AnyDot,
        "matches a pattern with an unescaped dot, as does ",
    ),
];
const UNKNOWN: &str = "a listed text";

impl LooseCheck {
    /// The step of a trace that says so.
    pub fn note(&self) -> String {
        let place = PLACES.iter().find(|(place, _)| *place == self.place);
        let asks = ASKS.iter().find(|(asks, _)| *asks == self.asks);
        let entries: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.len() <= MAX_ENTRY && !entry.contains(|c: char| c == '`' || c.is_control())
            })
            .take(MAX_ENTRIES)
            .map(|entry| format!("`{entry}`"))
            .collect();
        format!(
            "{START}{}{}{}",
            place.map_or("", |(_, text)| text),
            asks.map_or("", |(_, text)| text),
            if entries.is_empty() {
                UNKNOWN.to_owned()
            } else {
                entries.join(" or ")
            }
        )
    }

    /// The check that a step of a trace tells of.
    pub fn of_note(note: &str) -> Option<Self> {
        let rest = note.strip_prefix(START)?;
        let (place, rest) = PLACES
            .iter()
            .find_map(|(place, text)| Some((*place, rest.strip_prefix(text)?)))?;
        let (asks, rest) = ASKS
            .iter()
            .find_map(|(asks, text)| Some((*asks, rest.strip_prefix(text)?)))?;
        // The texts between backticks are every second piece.
        let entries = rest.split('`').skip(1).step_by(2);
        Some(Self {
            place,
            asks,
            entries: entries.map(str::to_owned).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_is_read_back_as_it_was_written() {
        for (place, _) in PLACES {
            for (asks, _) in ASKS {
                for entries in [vec![], vec!["https://good.example/a or b", "x"]] {
                    let check = LooseCheck {
                        place,
                        asks,
                        entries: entries.into_iter().map(str::to_owned).collect(),
                    };
                    assert_eq!(LooseCheck::of_note(&check.note()), Some(check));
                }
            }
        }
        assert_eq!(LooseCheck::of_note("assigned to `url`"), None);
    }

    #[test]
    fn a_text_that_would_break_the_note_is_left_out() {
        let check = LooseCheck {
            place: Place::Address,
            asks: Asks::Contains,
            entries: vec!["a`b".to_owned(), "good.example".to_owned()],
        };
        let read = LooseCheck::of_note(&check.note()).map(|check| check.entries);
        assert_eq!(read, Some(vec!["good.example".to_owned()]));
    }
}
