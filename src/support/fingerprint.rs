//! The sha256 of an assignment's identity tuple: the unique key every write upserts on (the PHP
//! `Scopes::fingerprint`), byte for byte.

use laravel::time::Timestamp;
use sha2::{Digest, Sha256};

use crate::keys::HostKey;
use crate::support::keys::ScopeRef;
use crate::support::time::wall_text;

/// Unit separator between fields; never part of a key, a morph name or a date.
const SEPARATOR: &str = "\x1F";

/// Marks an absent field, distinct from every real value.
const NONE: &str = "\x00";

/// The fingerprint of holder `morph`#`key` holding grant `grant` in `scope` between `from` and
/// `until`.
pub(crate) fn fingerprint(
    morph: &str,
    key: HostKey,
    grant: i64,
    scope: Option<&ScopeRef>,
    from: Option<Timestamp>,
    until: Option<Timestamp>,
) -> String {
    let fields = [
        morph.to_owned(),
        key.to_string(),
        grant.to_string(),
        scope.map_or_else(|| NONE.to_owned(), |scope| scope.kind.clone()),
        scope.map_or_else(|| NONE.to_owned(), |scope| scope.id.to_string()),
        from.map_or_else(|| NONE.to_owned(), wall_text),
        until.map_or_else(|| NONE.to_owned(), wall_text),
    ];
    hex::encode(Sha256::digest(fields.join(SEPARATOR).as_bytes()))
}

// The PHP vectors key holders and scopes by integer.
#[cfg(test)]
#[cfg(not(any(
    feature = "uuid-keys",
    feature = "ulid-keys",
    feature = "uuid-scope-keys",
    feature = "ulid-scope-keys"
)))]
mod tests {
    use serde_json::Value;

    use super::*;

    fn key(value: &Value) -> i64 {
        match value {
            Value::Number(number) => number.as_i64().unwrap(),
            Value::String(text) => text.parse().unwrap(),
            _ => panic!("a key"),
        }
    }

    fn at(value: &Value) -> Option<Timestamp> {
        value
            .as_str()
            .map(|text| format!("{}Z", text.replace(' ', "T")).parse().unwrap())
    }

    #[test]
    fn the_fingerprints_match_the_php_twin() {
        let golden: Value =
            serde_json::from_str(include_str!("../../tests/goldens/contract/fingerprints.json")).unwrap();
        let vectors = golden.as_array().unwrap();
        assert_eq!(vectors.len(), 7);
        for vector in vectors {
            let scope = vector["scope"].as_array().map(|pair| ScopeRef {
                kind: pair[0].as_str().unwrap().to_owned(),
                id: key(&pair[1]),
            });
            let actual = fingerprint(
                vector["holder_type"].as_str().unwrap(),
                key(&vector["holder"]),
                key(&vector["grant"]),
                scope.as_ref(),
                at(&vector["from"]),
                at(&vector["until"]),
            );
            assert_eq!(Value::String(actual), vector["fingerprint"], "{vector}");
        }
    }
}
