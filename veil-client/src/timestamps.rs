//! Shared timestamp handling for the native clients. Preserve fractional seconds
//! when comparing a device's first binding with a historical message.
use time::{format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime};

pub type Timestamp = OffsetDateTime;

pub fn parse_rfc3339(value: &str) -> Result<Timestamp, time::error::Parse> {
    Timestamp::parse(value, &Rfc3339)
}

pub fn now_millis_utc() -> String {
    format_millis_utc(Timestamp::now_utc())
}

pub(crate) fn format_millis_utc(instant: Timestamp) -> String {
    instant
        .to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .expect("UTC date-time provides every field of this fixed format")
}

pub(crate) fn unix_millis(value: Timestamp) -> i64 {
    value.unix_timestamp() * 1000 + i64::from(value.millisecond())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_milliseconds_but_compares_the_full_instant() {
        let exact = parse_rfc3339("2026-07-13T19:05:17.714129Z").unwrap();
        let offset = parse_rfc3339("2026-07-13T21:05:17.714129+02:00").unwrap();
        let next = parse_rfc3339("2026-07-13T19:05:17.714129001Z").unwrap();
        assert_eq!(exact, offset);
        assert_eq!(format_millis_utc(offset), format_millis_utc(exact));
        assert!(next > exact);
        assert_eq!(unix_millis(next), unix_millis(exact));
        assert_eq!(format_millis_utc(next), "2026-07-13T19:05:17.714Z");
        let before_epoch = parse_rfc3339("1969-12-31T23:59:59.999999999Z").unwrap();
        assert_eq!(unix_millis(before_epoch), -1);
    }
}
