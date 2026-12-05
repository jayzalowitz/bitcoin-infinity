use std::{borrow::Cow, fmt, ops::Deref, str::FromStr};

use crate::{AccountIdRef, ParseAccountError};

/// NEAR Account Identifier.
///
/// This is a unique, syntactically valid, human-readable account identifier on the NEAR network.
///
/// [See the crate-level docs for information about validation.](crate#account-id-rules)
///
/// Also see [Error kind precedence](AccountId#error-kind-precedence).
///
/// ## Examples
///
/// ```
/// use near_account_id::AccountId;
///
/// let alice: AccountId = "alice.near".parse().unwrap();
///
/// assert!("ƒelicia.near".parse::<AccountId>().is_err()); // (ƒ is not f)
/// ```
#[derive(Eq, Ord, Hash, Clone, Debug, PartialEq, PartialOrd)]
#[cfg_attr(feature = "abi", derive(borsh::BorshSchema))]
pub struct AccountId(pub(crate) Box<str>);

impl AccountId {
    /// Shortest valid length for a NEAR Account ID.
    pub const MIN_LEN: usize = crate::validation::MIN_LEN;
    /// Longest valid length for a NEAR Account ID.
    pub const MAX_LEN: usize = crate::validation::MAX_LEN;

    /// Creates an `AccountId` without any validation checks.
    ///
    /// Please note that this is restrictively for internal use only. Plus, being behind a feature flag,
    /// this could be removed later in the future.
    ///
    /// ## Safety
    ///
    /// Since this skips validation and constructs an `AccountId` regardless,
    /// the caller bears the responsibility of ensuring that the Account ID is valid.
    /// You can use the [`AccountId::validate`] function sometime after its creation but before it's use.
    ///
    /// ## Examples
    ///
    /// ```
    /// use near_account_id::AccountId;
    ///
    /// let alice = AccountId::new_unvalidated("alice.near".to_string());
    /// assert!(AccountId::validate(alice.as_str()).is_ok());
    /// ```
    #[doc(hidden)]
    #[cfg(feature = "internal_unstable")]
    #[deprecated = "AccountId construction without validation is illegal since nearcore#4440"]
    pub fn new_unvalidated(account_id: String) -> Self {
        Self(account_id.into_boxed_str())
    }

    /// Validates a string as a well-structured NEAR Account ID.
    ///
    /// Checks Account ID validity without constructing an `AccountId` instance.
    ///
    /// ## Examples
    ///
    /// ```
    /// use near_account_id::{AccountId, ParseErrorKind};
    ///
    /// assert!(AccountId::validate("alice.near").is_ok());
    ///
    /// assert!(
    ///   matches!(
    ///     AccountId::validate("ƒelicia.near"), // fancy ƒ!
    ///     Err(err) if err.kind() == &ParseErrorKind::InvalidChar
    ///   )
    /// );
    /// ```
    ///
    /// ## Error kind precedence
    ///
    /// If an Account ID has multiple format violations, the first one would be reported.
    ///
    /// ### Examples
    ///
    /// ```
    /// use near_account_id::{AccountId, ParseErrorKind};
    ///
    /// assert!(
    ///   matches!(
    ///     AccountId::validate("A__ƒƒluent."),
    ///     Err(err) if err.kind() == &ParseErrorKind::InvalidChar
    ///   )
    /// );
    ///
    /// assert!(
    ///   matches!(
    ///     AccountId::validate("a__ƒƒluent."),
    ///     Err(err) if err.kind() == &ParseErrorKind::RedundantSeparator
    ///   )
    /// );
    ///
    /// assert!(
    ///   matches!(
    ///     AccountId::validate("aƒƒluent."),
    ///     Err(err) if err.kind() == &ParseErrorKind::InvalidChar
    ///   )
    /// );
    ///
    /// assert!(
    ///   matches!(
    ///     AccountId::validate("affluent."),
    ///     Err(err) if err.kind() == &ParseErrorKind::RedundantSeparator
    ///   )
    /// );
    /// ```
    pub fn validate(account_id: &str) -> Result<(), ParseAccountError> {
        crate::validation::validate(account_id)
    }
}

impl AsRef<str> for AccountId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<AccountIdRef> for AccountId {
    fn as_ref(&self) -> &AccountIdRef {
        self
    }
}

impl Deref for AccountId {
    type Target = AccountIdRef;

    fn deref(&self) -> &Self::Target {
        AccountIdRef::new_unvalidated(&self.0)
    }
}

impl std::borrow::Borrow<AccountIdRef> for AccountId {
    fn borrow(&self) -> &AccountIdRef {
        AccountIdRef::new_unvalidated(self)
    }
}

impl FromStr for AccountId {
    type Err = ParseAccountError;

    fn from_str(account_id: &str) -> Result<Self, Self::Err> {
        crate::validation::validate(account_id)?;
        Ok(Self(account_id.into()))
    }
}

impl TryFrom<Box<str>> for AccountId {
    type Error = ParseAccountError;

    fn try_from(account_id: Box<str>) -> Result<Self, Self::Error> {
        crate::validation::validate(&account_id)?;
        Ok(Self(account_id))
    }
}

impl TryFrom<String> for AccountId {
    type Error = ParseAccountError;

    fn try_from(account_id: String) -> Result<Self, Self::Error> {
        crate::validation::validate(&account_id)?;
        Ok(Self(account_id.into_boxed_str()))
    }
}

impl TryFrom<&str> for AccountId {
    type Error = ParseAccountError;

    fn try_from(account_id: &str) -> Result<Self, Self::Error> {
        crate::validation::validate(account_id)?;
        Ok(Self(account_id.into()))
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl From<&AccountId> for AccountId {
    fn from(value: &AccountId) -> Self {
        value.to_owned()
    }
}

impl From<AccountId> for String {
    fn from(account_id: AccountId) -> Self {
        account_id.0.into_string()
    }
}

impl From<AccountId> for Box<str> {
    fn from(value: AccountId) -> Box<str> {
        value.0
    }
}

impl PartialEq<AccountId> for AccountIdRef {
    fn eq(&self, other: &AccountId) -> bool {
        &self.0 == other.as_str()
    }
}

impl PartialEq<AccountIdRef> for AccountId {
    fn eq(&self, other: &AccountIdRef) -> bool {
        self.as_str() == &other.0
    }
}

impl<'a> PartialEq<AccountId> for &'a AccountIdRef {
    fn eq(&self, other: &AccountId) -> bool {
        &self.0 == other.as_str()
    }
}

impl<'a> PartialEq<&'a AccountIdRef> for AccountId {
    fn eq(&self, other: &&'a AccountIdRef) -> bool {
        self.as_str() == &other.0
    }
}

impl PartialEq<AccountId> for String {
    fn eq(&self, other: &AccountId) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<String> for AccountId {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<AccountId> for str {
    fn eq(&self, other: &AccountId) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<str> for AccountId {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl<'a> PartialEq<AccountId> for &'a str {
    fn eq(&self, other: &AccountId) -> bool {
        *self == other.as_str()
    }
}

impl<'a> PartialEq<&'a str> for AccountId {
    fn eq(&self, other: &&'a str) -> bool {
        self.as_str() == *other
    }
}

impl PartialOrd<AccountId> for AccountIdRef {
    fn partial_cmp(&self, other: &AccountId) -> Option<std::cmp::Ordering> {
        self.0.partial_cmp(other.as_str())
    }
}

impl PartialOrd<AccountIdRef> for AccountId {
    fn partial_cmp(&self, other: &AccountIdRef) -> Option<std::cmp::Ordering> {
        self.as_str().partial_cmp(&other.0)
    }
}

impl<'a> PartialOrd<AccountId> for &'a AccountIdRef {
    fn partial_cmp(&self, other: &AccountId) -> Option<std::cmp::Ordering> {
        self.0.partial_cmp(other.as_str())
    }
}

impl<'a> PartialOrd<&'a AccountIdRef> for AccountId {
    fn partial_cmp(&self, other: &&'a AccountIdRef) -> Option<std::cmp::Ordering> {
        self.as_str().partial_cmp(&other.0)
    }
}

impl PartialOrd<AccountId> for String {
    fn partial_cmp(&self, other: &AccountId) -> Option<std::cmp::Ordering> {
        self.as_str().partial_cmp(other.as_str())
    }
}

impl PartialOrd<String> for AccountId {
    fn partial_cmp(&self, other: &String) -> Option<std::cmp::Ordering> {
        self.as_str().partial_cmp(other.as_str())
    }
}

impl PartialOrd<AccountId> for str {
    fn partial_cmp(&self, other: &AccountId) -> Option<std::cmp::Ordering> {
        self.partial_cmp(other.as_str())
    }
}

impl PartialOrd<str> for AccountId {
    fn partial_cmp(&self, other: &str) -> Option<std::cmp::Ordering> {
        self.as_str().partial_cmp(other)
    }
}

impl<'a> PartialOrd<AccountId> for &'a str {
    fn partial_cmp(&self, other: &AccountId) -> Option<std::cmp::Ordering> {
        self.partial_cmp(&other.as_str())
    }
}

impl<'a> PartialOrd<&'a str> for AccountId {
    fn partial_cmp(&self, other: &&'a str) -> Option<std::cmp::Ordering> {
        self.as_str().partial_cmp(*other)
    }
}

impl<'a> From<AccountId> for Cow<'a, AccountIdRef> {
    fn from(value: AccountId) -> Self {
        Cow::Owned(value)
    }
}

impl<'a> From<&'a AccountId> for Cow<'a, AccountIdRef> {
    fn from(value: &'a AccountId) -> Self {
        Cow::Borrowed(value)
    }
}

impl<'a> From<Cow<'a, AccountIdRef>> for AccountId {
    fn from(value: Cow<'a, AccountIdRef>) -> Self {
        value.into_owned()
    }
}

#[cfg(feature = "schemars-v0_8")]
impl schemars_v0_8::JsonSchema for AccountId {
    fn is_referenceable() -> bool {
        false
    }

    fn schema_name() -> String {
        "AccountId".to_string()
    }

    fn json_schema(_: &mut schemars_v0_8::r#gen::SchemaGenerator) -> schemars_v0_8::schema::Schema {
        use schemars_v0_8::schema::{InstanceType, Metadata, Schema, SchemaObject, SingleOrVec};
        Schema::Object(SchemaObject {
            instance_type: Some(SingleOrVec::Single(Box::new(InstanceType::String))),
            metadata: Some(Box::new(Metadata {
                // Schema descriptions are rendered outside rustdoc, so use an absolute URL.
                description: Some("NEAR Account Identifier.\n\nThis is a unique, syntactically valid, human-readable account identifier on the NEAR network.\n\n[See the crate-level docs for information about validation.](https://docs.rs/near-account-id/latest/near_account_id/#account-id-rules)\n\nAlso see [Error kind precedence](AccountId#error-kind-precedence).\n\n## Examples\n\n``` use near_account_id::AccountId;\n\nlet alice: AccountId = \"alice.near\".parse().unwrap();\n\nassert!(\"ƒelicia.near\".parse::<AccountId>().is_err()); // (ƒ is not f) ```".to_string()),
                ..Default::default()
            })),
            ..Default::default()
        })
    }
}

#[cfg(feature = "schemars-v1")]
impl schemars_v1::JsonSchema for AccountId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AccountId".to_string().into()
    }

    fn json_schema(_: &mut schemars_v1::SchemaGenerator) -> schemars_v1::Schema {
        schemars_v1::json_schema!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            // Schema descriptions are rendered outside rustdoc, so use an absolute URL.
            "description": "NEAR Account Identifier.\n\nThis is a unique, syntactically valid, human-readable account identifier on the NEAR network.\n\n[See the crate-level docs for information about validation.](https://docs.rs/near-account-id/latest/near_account_id/#account-id-rules)\n\nAlso see [Error kind precedence](AccountId#error-kind-precedence).\n\n## Examples\n\n```\nuse near_account_id::AccountId;\n\nlet alice: AccountId = \"alice.near\".parse().unwrap();\n\nassert!(\"ƒelicia.near\".parse::<AccountId>().is_err()); // (ƒ is not f)\n```",
            "title": "AccountId",
            "type": "string"
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{ParseErrorKind, TryIntoAccountId};

    #[allow(unused_imports)]
    use super::*;

    #[test]
    #[cfg(feature = "arbitrary")]
    fn test_arbitrary() {
        let corpus = [
            ("a|bcd", None),
            ("ab|cde", Some("ab")),
            ("a_-b", None),
            ("ab_-c", Some("ab")),
            ("a", None),
            ("miraclx.near", Some("miraclx.near")),
            (
                "01234567890123456789012345678901234567890123456789012345678901234",
                None,
            ),
        ];

        for (input, expected_output) in corpus {
            assert!(input.len() <= u8::MAX as usize);
            let data = [input.as_bytes(), &[input.len() as _]].concat();
            let mut u = arbitrary::Unstructured::new(&data);

            assert_eq!(
                u.arbitrary::<&AccountIdRef>()
                    .map(AsRef::<str>::as_ref)
                    .ok(),
                expected_output
            );
        }
    }
    #[test]
    #[cfg(feature = "schemars-v1")]
    fn test_schemars_v1() {
        let schema = schemars_v1::schema_for!(AccountId);
        let json_schema = serde_json::to_value(&schema).unwrap();
        dbg!(&json_schema);
        assert_eq!(
            json_schema,
            serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "description": "NEAR Account Identifier.\n\nThis is a unique, syntactically valid, human-readable account identifier on the NEAR network.\n\n[See the crate-level docs for information about validation.](https://docs.rs/near-account-id/latest/near_account_id/#account-id-rules)\n\nAlso see [Error kind precedence](AccountId#error-kind-precedence).\n\n## Examples\n\n```\nuse near_account_id::AccountId;\n\nlet alice: AccountId = \"alice.near\".parse().unwrap();\n\nassert!(\"ƒelicia.near\".parse::<AccountId>().is_err()); // (ƒ is not f)\n```",
                    "title": "AccountId",
                    "type": "string"
                }
            )
        );
    }

    #[test]
    #[cfg(feature = "schemars-v0_8")]
    fn test_schemars_v0_8() {
        let schema = schemars_v0_8::schema_for!(AccountId);
        let json_schema = serde_json::to_value(&schema).unwrap();
        dbg!(&json_schema);
        assert_eq!(
            json_schema,
            serde_json::json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "description": "NEAR Account Identifier.\n\nThis is a unique, syntactically valid, human-readable account identifier on the NEAR network.\n\n[See the crate-level docs for information about validation.](https://docs.rs/near-account-id/latest/near_account_id/#account-id-rules)\n\nAlso see [Error kind precedence](AccountId#error-kind-precedence).\n\n## Examples\n\n``` use near_account_id::AccountId;\n\nlet alice: AccountId = \"alice.near\".parse().unwrap();\n\nassert!(\"ƒelicia.near\".parse::<AccountId>().is_err()); // (ƒ is not f) ```",
                    "title": "AccountId",
                    "type": "string"
                }
            )
        );
    }

    fn account_id_consumer(
        account_id: impl TryIntoAccountId,
    ) -> Result<AccountId, ParseAccountError> {
        account_id.try_into_account_id()
    }

    #[test]
    fn test_try_into() {
        let result = account_id_consumer("");
        assert!(result.is_err());
        assert_eq!(result.err().unwrap().kind, ParseErrorKind::TooShort);

        let result = account_id_consumer("q");
        assert!(result.is_err());
        assert_eq!(result.err().unwrap().kind, ParseErrorKind::TooShort);

        let result = account_id_consumer("near");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "near");

        let result = account_id_consumer("alice.near");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "alice.near");

        let result = account_id_consumer(String::from("alice.near"));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "alice.near");

        // AccountId tests
        let account_id: AccountId = "bob.near".parse().unwrap();

        let result = account_id_consumer(&account_id);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "bob.near");

        let result = account_id_consumer(Cow::from(&account_id));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "bob.near");

        let result = account_id_consumer(account_id.clone());
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "bob.near");

        // AccountIdRef tests
        let account_id_ref: &AccountIdRef = AccountIdRef::new_or_panic("tom.near");

        let result = account_id_consumer(account_id_ref);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "tom.near");

        let result = account_id_consumer(Cow::from(account_id_ref));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "tom.near");
    }

    #[test]
    fn test_validate_error_kinds() {
        assert!(AccountId::validate("alice.near").is_ok());
        assert!(AccountId::validate("near").is_ok());

        assert!(matches!(
            AccountId::validate("a"),
            Err(err) if *err.kind() == ParseErrorKind::TooShort
        ));
        assert!(matches!(
            AccountId::validate(&"a".repeat(65)),
            Err(err) if *err.kind() == ParseErrorKind::TooLong
        ));
        assert!(matches!(
            AccountId::validate("Alice"),
            Err(err) if *err.kind() == ParseErrorKind::InvalidChar
        ));
        assert!(matches!(
            AccountId::validate("a..b"),
            Err(err) if *err.kind() == ParseErrorKind::RedundantSeparator
        ));
        assert!(matches!(
            AccountId::validate("-ab"),
            Err(err) if *err.kind() == ParseErrorKind::RedundantSeparator
        ));
        assert!(matches!(
            AccountId::validate("ab-"),
            Err(err) if *err.kind() == ParseErrorKind::RedundantSeparator
        ));
    }

    #[test]
    fn test_try_from_variants() {
        let boxed: Box<str> = "alice.near".to_owned().into_boxed_str();
        let ok = AccountId::try_from(boxed).unwrap();
        assert_eq!(ok.as_str(), "alice.near");

        let bad_boxed: Box<str> = "a".to_owned().into_boxed_str();
        assert!(AccountId::try_from(bad_boxed).is_err());

        let ok = AccountId::try_from("alice.near").unwrap();
        assert_eq!(ok.as_str(), "alice.near");

        let bad: Result<AccountId, ParseAccountError> = AccountId::try_from("a");
        assert_eq!(bad.unwrap_err().kind, ParseErrorKind::TooShort);

        let bad_string: Result<AccountId, ParseAccountError> =
            AccountId::try_from(String::from("a..b"));
        assert_eq!(
            bad_string.unwrap_err().kind,
            ParseErrorKind::RedundantSeparator
        );
    }

    #[test]
    fn test_display_and_conversions() {
        use std::borrow::Borrow;

        let id: AccountId = "alice.near".parse().unwrap();
        assert_eq!(format!("{id}"), "alice.near");

        let as_string: String = id.clone().into();
        assert_eq!(as_string, "alice.near");

        let as_boxed: Box<str> = id.clone().into();
        assert_eq!(&*as_boxed, "alice.near");

        let cloned: AccountId = AccountId::from(&id);
        assert_eq!(cloned, id);

        let borrowed: &AccountIdRef = <AccountId as Borrow<AccountIdRef>>::borrow(&id);
        assert_eq!(borrowed.as_str(), "alice.near");
    }

    #[test]
    fn test_cow_conversions() {
        let id: AccountId = "alice.near".parse().unwrap();
        let owned: Cow<AccountIdRef> = Cow::from(id.clone());
        assert!(matches!(owned, Cow::Owned(_)));
        let owned_back: AccountId = AccountId::from(owned);
        assert_eq!(owned_back, id);

        let borrowed: Cow<AccountIdRef> = Cow::from(&id);
        assert!(matches!(borrowed, Cow::Borrowed(_)));
        let borrowed_back: AccountId = AccountId::from(borrowed);
        assert_eq!(borrowed_back, id);
    }

    #[test]
    fn test_partial_eq_and_ord_with_account_id_ref() {
        let id: AccountId = "alice.near".parse().unwrap();
        let other: AccountId = "bob.near".parse().unwrap();
        let r: &AccountIdRef = AccountIdRef::new("alice.near").unwrap();
        let other_r: &AccountIdRef = AccountIdRef::new("bob.near").unwrap();
        let s_owned = String::from("alice.near");
        let s_other = String::from("bob.near");
        let t: &str = "alice.near";
        let t_other: &str = "bob.near";

        assert!(<AccountIdRef as PartialEq<AccountId>>::eq(r, &id));
        assert!(!<AccountIdRef as PartialEq<AccountId>>::eq(r, &other));
        assert!(<AccountId as PartialEq<AccountIdRef>>::eq(&id, r));
        assert!(!<AccountId as PartialEq<AccountIdRef>>::eq(&other, r));
        assert!(<&AccountIdRef as PartialEq<AccountId>>::eq(&r, &id));
        assert!(!<&AccountIdRef as PartialEq<AccountId>>::eq(&r, &other));
        assert!(<AccountId as PartialEq<&AccountIdRef>>::eq(&id, &r));
        assert!(!<AccountId as PartialEq<&AccountIdRef>>::eq(&other, &r));
        assert!(<String as PartialEq<AccountId>>::eq(&s_owned, &id));
        assert!(!<String as PartialEq<AccountId>>::eq(&s_owned, &other));
        assert!(<AccountId as PartialEq<String>>::eq(&id, &s_owned));
        assert!(!<AccountId as PartialEq<String>>::eq(&id, &s_other));
        assert!(<str as PartialEq<AccountId>>::eq(t, &id));
        assert!(!<str as PartialEq<AccountId>>::eq(t, &other));
        assert!(<AccountId as PartialEq<str>>::eq(&id, t));
        assert!(!<AccountId as PartialEq<str>>::eq(&id, t_other));
        assert!(<&str as PartialEq<AccountId>>::eq(&t, &id));
        assert!(!<&str as PartialEq<AccountId>>::eq(&t, &other));
        assert!(<AccountId as PartialEq<&str>>::eq(&id, &t));
        assert!(!<AccountId as PartialEq<&str>>::eq(&id, &t_other));

        assert_eq!(
            <AccountIdRef as PartialOrd<AccountId>>::partial_cmp(r, &id),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <AccountIdRef as PartialOrd<AccountId>>::partial_cmp(r, &other),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <AccountId as PartialOrd<AccountIdRef>>::partial_cmp(&id, r),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <AccountId as PartialOrd<AccountIdRef>>::partial_cmp(&id, other_r),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <&AccountIdRef as PartialOrd<AccountId>>::partial_cmp(&r, &id),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <&AccountIdRef as PartialOrd<AccountId>>::partial_cmp(&r, &other),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <AccountId as PartialOrd<&AccountIdRef>>::partial_cmp(&id, &r),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <AccountId as PartialOrd<&AccountIdRef>>::partial_cmp(&id, &other_r),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <String as PartialOrd<AccountId>>::partial_cmp(&s_owned, &id),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <String as PartialOrd<AccountId>>::partial_cmp(&s_owned, &other),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <AccountId as PartialOrd<String>>::partial_cmp(&id, &s_owned),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <AccountId as PartialOrd<String>>::partial_cmp(&id, &s_other),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <str as PartialOrd<AccountId>>::partial_cmp(t, &id),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <str as PartialOrd<AccountId>>::partial_cmp(t, &other),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <AccountId as PartialOrd<str>>::partial_cmp(&id, t),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <AccountId as PartialOrd<str>>::partial_cmp(&id, t_other),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <&str as PartialOrd<AccountId>>::partial_cmp(&t, &id),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <&str as PartialOrd<AccountId>>::partial_cmp(&t, &other),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            <AccountId as PartialOrd<&str>>::partial_cmp(&id, &t),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            <AccountId as PartialOrd<&str>>::partial_cmp(&id, &t_other),
            Some(std::cmp::Ordering::Less)
        );
    }
}
