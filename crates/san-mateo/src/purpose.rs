//! The purpose of a grant call: the goal of the user and the intent of the
//! agent (ADR 0023).
//!
//! Both texts come from the agent. They are untrusted data. San Mateo
//! stores them in the call log and never acts on them.

use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};

use crate::error::{Error, Result};

/// The header of the goal on `/grant/proxy`. The value is percent-encoded
/// UTF-8.
pub const GOAL_HEADER: &str = "san-mateo-goal";
/// The header of the intent on `/grant/proxy`. The value is
/// percent-encoded UTF-8.
pub const INTENT_HEADER: &str = "san-mateo-intent";
/// The most characters of a goal.
pub const MAX_GOAL_CHARS: usize = 500;
/// The most characters of an intent.
pub const MAX_INTENT_CHARS: usize = 255;

/// The tool argument description of the goal. A tool that calls through a
/// grant shows it to the model.
pub const GOAL_DESCRIPTION: &str = "The task that the user asked for, in the words of the user. \
     Leave out names, emails and ids. At most 500 characters.";
/// The tool argument description of the intent.
pub const INTENT_DESCRIPTION: &str = "Why you make this one call, for example find the open \
     issues. Leave out names, emails and ids. At most 255 characters.";

/// The bytes that the header encoding escapes: controls, `%` and each
/// byte that is not ASCII. Spaces stay, so a header stays readable.
const HEADER_ESCAPES: &AsciiSet = &CONTROLS.add(b'%');

/// The goal and the intent of one call. `None` is no text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallPurpose {
    /// The task that the user asked for, in the words of the user.
    pub goal: Option<String>,
    /// The reason of the agent for this one call.
    pub intent: Option<String>,
}

impl CallPurpose {
    /// Makes a purpose with both texts.
    #[must_use]
    pub fn new(goal: impl Into<String>, intent: impl Into<String>) -> Self {
        Self {
            goal: Some(goal.into()),
            intent: Some(intent.into()),
        }
    }

    /// Returns the purpose with trimmed text. Blank text becomes `None`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for text that is too long or that has a control
    /// character.
    pub fn checked(self) -> Result<Self> {
        Ok(Self {
            goal: check("goal", self.goal, MAX_GOAL_CHARS)?,
            intent: check("intent", self.intent, MAX_INTENT_CHARS)?,
        })
    }

    /// Returns the texts that [`CallPurpose::checked`] accepts. A text that
    /// it refuses becomes `None`. The call log of a refused call keeps
    /// these, so a bad text never gets into the log.
    #[must_use]
    pub fn valid_texts(self) -> Self {
        Self {
            goal: check("goal", self.goal, MAX_GOAL_CHARS).unwrap_or_default(),
            intent: check("intent", self.intent, MAX_INTENT_CHARS).unwrap_or_default(),
        }
    }

    /// Reads the texts of the header values that
    /// [`CallPurpose::from_headers`] accepts. A bad value becomes `None`.
    #[must_use]
    pub fn valid_from_headers(goal: Option<&str>, intent: Option<&str>) -> Self {
        Self {
            goal: goal.and_then(|v| decode(GOAL_HEADER, v).ok()),
            intent: intent.and_then(|v| decode(INTENT_HEADER, v).ok()),
        }
        .valid_texts()
    }

    /// The headers that carry the purpose to `/grant/proxy`. The values are
    /// percent-encoded UTF-8.
    #[must_use]
    pub fn headers(&self) -> Vec<(String, String)> {
        [(GOAL_HEADER, &self.goal), (INTENT_HEADER, &self.intent)]
            .into_iter()
            .filter_map(|(name, text)| {
                text.as_ref().map(|t| {
                    (
                        name.to_owned(),
                        utf8_percent_encode(t, HEADER_ESCAPES).to_string(),
                    )
                })
            })
            .collect()
    }

    /// Reads the purpose from the header values of `/grant/proxy`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a value that is not percent-encoded UTF-8, and
    /// the errors of [`CallPurpose::checked`].
    pub fn from_headers(goal: Option<&str>, intent: Option<&str>) -> Result<Self> {
        Self {
            goal: goal.map(|v| decode(GOAL_HEADER, v)).transpose()?,
            intent: intent.map(|v| decode(INTENT_HEADER, v)).transpose()?,
        }
        .checked()
    }
}

fn decode(name: &str, value: &str) -> Result<String> {
    percent_decode_str(value)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| Error::Invalid(format!("{name} must be percent-encoded UTF-8")))
}

fn check(name: &str, text: Option<String>, max: usize) -> Result<Option<String>> {
    let Some(text) = text else {
        return Ok(None);
    };
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.chars().any(char::is_control) {
        return Err(Error::Invalid(format!(
            "the {name} must not have a control character"
        )));
    }
    if text.chars().count() > max {
        return Err(Error::Invalid(format!(
            "the {name} must have at most {max} characters"
        )));
    }
    Ok(Some(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_text_is_no_text() {
        let p = CallPurpose {
            goal: Some("  ".to_owned()),
            intent: Some(" find the bug ".to_owned()),
        }
        .checked()
        .unwrap();
        assert_eq!(p.goal, None);
        assert_eq!(p.intent.as_deref(), Some("find the bug"));
        assert_eq!(
            CallPurpose::default().checked().unwrap(),
            CallPurpose::default()
        );
    }

    #[test]
    fn limits_count_characters() {
        let ok = CallPurpose::new("é".repeat(MAX_GOAL_CHARS), "i".repeat(MAX_INTENT_CHARS));
        assert_eq!(ok.clone().checked().unwrap(), ok);
        assert!(
            CallPurpose::new("g".repeat(MAX_GOAL_CHARS + 1), "i")
                .checked()
                .is_err()
        );
        assert!(
            CallPurpose::new("g", "i".repeat(MAX_INTENT_CHARS + 1))
                .checked()
                .is_err()
        );
    }

    #[test]
    fn a_control_character_is_refused() {
        for bad in ["a\nfake log line", "a\rb", "a\u{0}b", "a\tb", "a\u{85}b"] {
            assert!(CallPurpose::new(bad, "i").checked().is_err(), "{bad:?}");
            assert!(CallPurpose::new("g", bad).checked().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn headers_round_trip_any_language() {
        let p = CallPurpose::new("Résumé der Woche: 週報 100% fertig", "read the profile");
        let h = p.headers();
        assert_eq!(h[0].0, GOAL_HEADER);
        assert!(h.iter().all(|(_, v)| v.is_ascii()), "{h:?}");
        assert_eq!(h[1].1, "read the profile");
        let back = CallPurpose::from_headers(Some(&h[0].1), Some(&h[1].1)).unwrap();
        assert_eq!(back, p);
        assert!(CallPurpose::default().headers().is_empty());
    }

    #[test]
    fn bad_header_values_are_refused() {
        assert!(CallPurpose::from_headers(Some("%FF%FE"), None).is_err());
        assert!(CallPurpose::from_headers(None, Some("a%0Ab")).is_err());
        assert_eq!(
            CallPurpose::valid_from_headers(Some("%FF%FE"), Some("read%20it")),
            CallPurpose {
                goal: None,
                intent: Some("read it".to_owned()),
            }
        );
        assert_eq!(
            CallPurpose::valid_from_headers(Some(" a goal "), Some("a%0Ab")),
            CallPurpose {
                goal: Some("a goal".to_owned()),
                intent: None,
            }
        );
        assert_eq!(
            CallPurpose::from_headers(None, None).unwrap(),
            CallPurpose::default()
        );
    }
}
