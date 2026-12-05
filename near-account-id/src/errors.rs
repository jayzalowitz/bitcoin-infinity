use std::fmt;
use std::fmt::Write;

/// An error which can be returned when parsing a NEAR Account ID.
#[derive(Eq, Clone, Debug, PartialEq)]
pub struct ParseAccountError {
    pub(crate) kind: ParseErrorKind,
    pub(crate) char: Option<(usize, char)>,
}

impl ParseAccountError {
    /// Returns the specific cause why parsing the Account ID failed.
    pub fn kind(&self) -> &ParseErrorKind {
        &self.kind
    }
}

impl std::error::Error for ParseAccountError {}
impl fmt::Display for ParseAccountError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut buf = self.kind.to_string();
        if let Some((idx, char)) = self.char {
            write!(buf, " {:?} at index {}", char, idx)
                .expect("writing to a String buffer cannot fail")
        }
        buf.fmt(f)
    }
}

/// A list of errors that occur when parsing an invalid Account ID.
///
/// Also see [Error kind precedence](crate::AccountId#error-kind-precedence).
#[non_exhaustive]
#[derive(Eq, Clone, Debug, PartialEq)]
pub enum ParseErrorKind {
    /// The Account ID is too long.
    ///
    /// Returned if the `AccountId` is longer than [`AccountId::MAX_LEN`](crate::AccountId::MAX_LEN).
    TooLong,
    /// The Account ID is too short.
    ///
    /// Returned if the `AccountId` is shorter than [`AccountId::MIN_LEN`](crate::AccountId::MIN_LEN).
    TooShort,
    /// The Account ID has a redundant separator.
    ///
    /// This variant would be returned if the Account ID either begins with,
    /// ends with or has separators immediately following each other.
    ///
    /// Cases: `jane.`, `angela__moss`, `tyrell..wellick`
    RedundantSeparator,
    /// The Account ID contains an invalid character.
    ///
    /// This variant would be returned if the Account ID contains an upper-case character, non-separating symbol or space.
    ///
    /// Cases: `ƒelicia.near`, `user@app.com`, `Emily.near`.
    InvalidChar,
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ParseErrorKind::TooLong => "the Account ID is too long".fmt(f),
            ParseErrorKind::TooShort => "the Account ID is too short".fmt(f),
            ParseErrorKind::RedundantSeparator => "the Account ID has a redundant separator".fmt(f),
            ParseErrorKind::InvalidChar => "the Account ID contains an invalid character".fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kind_accessor_returns_each_kind() {
        let short = ParseAccountError {
            kind: ParseErrorKind::TooShort,
            char: None,
        };
        assert_eq!(short.kind(), &ParseErrorKind::TooShort);

        let long = ParseAccountError {
            kind: ParseErrorKind::TooLong,
            char: None,
        };
        assert_eq!(long.kind(), &ParseErrorKind::TooLong);

        let separator = ParseAccountError {
            kind: ParseErrorKind::RedundantSeparator,
            char: Some((4, '_')),
        };
        assert_eq!(separator.kind(), &ParseErrorKind::RedundantSeparator);

        let invalid = ParseAccountError {
            kind: ParseErrorKind::InvalidChar,
            char: Some((0, 'A')),
        };
        assert_eq!(invalid.kind(), &ParseErrorKind::InvalidChar);
    }

    #[test]
    fn test_parse_error_kind_display() {
        assert_eq!(
            ParseErrorKind::TooShort.to_string(),
            "the Account ID is too short"
        );
        assert_eq!(
            ParseErrorKind::TooLong.to_string(),
            "the Account ID is too long"
        );
        assert_eq!(
            ParseErrorKind::RedundantSeparator.to_string(),
            "the Account ID has a redundant separator"
        );
        assert_eq!(
            ParseErrorKind::InvalidChar.to_string(),
            "the Account ID contains an invalid character"
        );
    }

    #[test]
    fn test_parse_error_display_without_char() {
        let err = ParseAccountError {
            kind: ParseErrorKind::TooShort,
            char: None,
        };
        assert_eq!(err.to_string(), "the Account ID is too short");
    }

    #[test]
    fn test_parse_error_display_with_char() {
        let err = ParseAccountError {
            kind: ParseErrorKind::InvalidChar,
            char: Some((5, '@')),
        };
        assert_eq!(
            err.to_string(),
            "the Account ID contains an invalid character '@' at index 5"
        );
    }

    #[test]
    fn test_parse_account_error_is_std_error() {
        fn assert_error<T: std::error::Error>(_: &T) {}
        let err = ParseAccountError {
            kind: ParseErrorKind::TooLong,
            char: None,
        };
        assert_error(&err);
    }
}
