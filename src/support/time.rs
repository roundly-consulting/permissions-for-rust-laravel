//! The check clock and the stored UTC wall time (the PHP `Scopes::now()` and `UtcDateTime`).

use laravel::time::civil::DateTime;
use laravel::time::tz::TimeZone;
use laravel::time::{Timestamp, ZonedDateTime};

use crate::error::{PermissionsError, Result};

/// The check clock: now, in UTC (`travel` moves it).
pub(crate) fn now() -> Timestamp {
    laravel::now().timestamp()
}

/// The instant truncated to whole seconds: the precision the window columns store.
pub(crate) fn whole_seconds(value: Timestamp) -> Timestamp {
    let mut seconds = value.as_second();
    if value.subsec_nanosecond() < 0 {
        seconds -= 1;
    }
    Timestamp::from_second(seconds).unwrap_or(value)
}

/// The UTC wall time a window column stores (`Y-m-d H:i:s` on SQLite).
pub(crate) fn wall(value: Timestamp) -> DateTime {
    whole_seconds(value).to_zoned_datetime(TimeZone::UTC).datetime()
}

/// A stored UTC wall time as an instant.
pub(crate) fn from_wall(value: DateTime, column: &'static str) -> Result<Timestamp> {
    value
        .to_zoned_datetime(TimeZone::UTC)
        .map(|zoned: ZonedDateTime| zoned.timestamp())
        .map_err(|_| PermissionsError::InvalidStoredDate(column))
}

/// `Y-m-d H:i:s` in UTC: the fingerprint's date form.
pub(crate) fn wall_text(value: Timestamp) -> String {
    wall(value).strftime("%Y-%m-%d %H:%M:%S").to_string()
}

/// ISO 8601 with a `+00:00` offset (PHP's `DATE_ATOM` in UTC): the messages' date form.
pub(crate) fn atom(value: Timestamp) -> String {
    value
        .to_zoned_datetime(TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string()
}
