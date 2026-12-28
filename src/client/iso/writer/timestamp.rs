// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use std::ops::RangeInclusive;

use crate::client::iso::filesystem::FileSystemDateTime;

/// dec-datetime, the 17-byte volume descriptor date.
/// Always valid once constructed. Day is checked against 1..=31 only, not against the month, which
/// is a bit weird but is how it works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecDateTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    hundredths: u8,
    timezone: TimezoneOffset,
}

impl DecDateTime {
    /// "Not specified": sixteen ASCII `'0'` digits and a zero timezone byte.
    pub const UNSPECIFIED: [u8; 17] = *b"0000000000000000\0";

    pub const YEARS: RangeInclusive<u16> = 1..=9999;

    /// - `year`: [`DecDateTime::YEARS`]
    /// - `month`: 1..=12
    /// - `day`: 1..=31
    /// - `hour`: 0..=23
    /// - `minute`, `second`: 0..=59
    /// - `hundredths`: 0..=99
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        hundredths: u8,
        timezone: TimezoneOffset,
    ) -> Result<Self, DateTimeErr> {
        let date = Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            hundredths,
            timezone,
        };
        date.check()?;
        Ok(date)
    }

    fn check(&self) -> Result<(), DateTimeErr> {
        check_fields(
            self.year,
            Self::YEARS,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
        )?;
        if self.hundredths > 99 {
            return Err(DateTimeErr::Hundredths);
        }
        Ok(())
    }

    pub fn to_bytes(self) -> [u8; 17] {
        let digits = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.hundredths
        );
        let mut out = [0u8; 17];
        // Ranges checked in `new` guarantee exactly 16 digits.
        out[..16].copy_from_slice(digits.as_bytes());
        out[16] = self.timezone.to_byte();
        out
    }
}

/// The 7-byte directory record date. This is the one that is for the actual filesystem entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingDate {
    /// Stored as on disk, so the year range is the type's range.
    years_since_1900: u8,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    timezone: TimezoneOffset,
}

impl RecordingDate {
    /// 1900 plus a `u8` count of years.
    pub const YEARS: RangeInclusive<u16> = 1900..=1900 + u8::MAX as u16;

    /// Fixed so that output is reproducible: 2026-01-01 00:00:00 UTC.
    pub const DEFAULT: Self = Self {
        years_since_1900: 126,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
        timezone: TimezoneOffset::UTC,
    };

    /// Ranges as [`DecDateTime::new`] without hundredths, except `year` is
    /// [`RecordingDate::YEARS`].
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        timezone: TimezoneOffset,
    ) -> Result<Self, DateTimeErr> {
        check_fields(year, Self::YEARS, month, day, hour, minute, second)?;
        let years_since_1900 =
            u8::try_from(year - *Self::YEARS.start()).expect("year range checked above");
        Ok(Self {
            years_since_1900,
            month,
            day,
            hour,
            minute,
            second,
            timezone,
        })
    }

    pub fn year(self) -> u16 {
        *Self::YEARS.start() + u16::from(self.years_since_1900)
    }

    /// For directory records.
    pub fn to_file_system_date_time(self) -> FileSystemDateTime {
        FileSystemDateTime {
            years_since_1900: self.years_since_1900,
            month_of_year: self.month,
            day_of_month: self.day,
            hour: self.hour,
            minute: self.minute,
            second: self.second,
            gmt_offset: self.timezone.quarter_hours(),
        }
    }

    /// For volume descriptors. Can't fail: every recording date year is a dec-datetime year, and
    /// hundredths are 0.
    pub fn to_dec_datetime(self) -> DecDateTime {
        let date = DecDateTime {
            year: self.year(),
            month: self.month,
            day: self.day,
            hour: self.hour,
            minute: self.minute,
            second: self.second,
            hundredths: 0,
            timezone: self.timezone,
        };
        debug_assert_eq!(
            date.check(),
            Ok(()),
            "recording date ranges must fit dec-datetime"
        );
        date
    }
}

/// Offset from GMT in 15-minute intervals, -48 (west) to +52 (east). Same in both date formats.
///
/// The osdev wiki describes it as 0..=100, but real images (genisoimage) contain negative
/// values such as `0xF0` (-16, UTC-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimezoneOffset(i8);

impl TimezoneOffset {
    pub const UTC: Self = Self(0);
    pub const MIN_QUARTER_HOURS: i8 = -48;
    pub const MAX_QUARTER_HOURS: i8 = 52;

    pub fn quarter_hours(self) -> i8 {
        self.0
    }

    /// The byte as written: two's complement.
    pub fn to_byte(self) -> u8 {
        self.0.to_be_bytes()[0]
    }
}

impl TryFrom<i8> for TimezoneOffset {
    type Error = TimezoneOffsetOutOfRange;

    fn try_from(quarter_hours: i8) -> Result<Self, Self::Error> {
        if (Self::MIN_QUARTER_HOURS..=Self::MAX_QUARTER_HOURS).contains(&quarter_hours) {
            Ok(Self(quarter_hours))
        } else {
            Err(TimezoneOffsetOutOfRange(quarter_hours))
        }
    }
}

/// The rejected value, in 15-minute intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimezoneOffsetOutOfRange(pub i8);

impl std::fmt::Display for TimezoneOffsetOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Timezone offset {} is outside {}..={} (15 minute intervals)",
            self.0,
            TimezoneOffset::MIN_QUARTER_HOURS,
            TimezoneOffset::MAX_QUARTER_HOURS
        )
    }
}

impl std::error::Error for TimezoneOffsetOutOfRange {}

/// Range checks shared by both formats. Only the year range differs between them.
fn check_fields(
    year: u16,
    years: RangeInclusive<u16>,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<(), DateTimeErr> {
    let checks = [
        (
            years.contains(&year),
            DateTimeErr::Year {
                min: *years.start(),
                max: *years.end(),
            },
        ),
        ((1..=12).contains(&month), DateTimeErr::Month),
        ((1..=31).contains(&day), DateTimeErr::Day),
        (hour <= 23, DateTimeErr::Hour),
        (minute <= 59, DateTimeErr::Minute),
        (second <= 59, DateTimeErr::Second),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        Some((_, err)) => Err(err),
        None => Ok(()),
    }
}

/// The date field that was out of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateTimeErr {
    /// The range depends on the format.
    Year {
        min: u16,
        max: u16,
    },
    Month,
    Day,
    Hour,
    Minute,
    Second,
    Hundredths,
}

impl std::fmt::Display for DateTimeErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Year { min, max } => write!(f, "Year must be {min}..={max}"),
            Self::Month => f.write_str("Month must be 1..=12"),
            Self::Day => f.write_str("Day must be 1..=31"),
            Self::Hour => f.write_str("Hour must be 0..=23"),
            Self::Minute => f.write_str("Minute must be 0..=59"),
            Self::Second => f.write_str("Second must be 0..=59"),
            Self::Hundredths => f.write_str("Hundredths must be 0..=99"),
        }
    }
}

impl std::error::Error for DateTimeErr {}

#[cfg(test)]
mod tests {
    use super::*;

    fn tz(quarter_hours: i8) -> TimezoneOffset {
        TimezoneOffset::try_from(quarter_hours).unwrap()
    }

    fn recording_at_year(year: u16) -> Result<RecordingDate, DateTimeErr> {
        RecordingDate::new(year, 1, 1, 0, 0, 0, TimezoneOffset::UTC)
    }

    #[test]
    fn timezone_bounds() {
        assert_eq!(
            TimezoneOffset::try_from(-49),
            Err(TimezoneOffsetOutOfRange(-49))
        );
        assert_eq!(tz(-48).to_byte(), 0xD0);
        assert_eq!(tz(-16).to_byte(), 0xF0);
        assert_eq!(tz(52).to_byte(), 0x34);
        assert_eq!(
            TimezoneOffset::try_from(53),
            Err(TimezoneOffsetOutOfRange(53))
        );
    }

    #[test]
    fn seed_date_in_both_formats() {
        // seed.iso: 2026-07-22 12:53:41 UTC-4.
        let date = RecordingDate::new(2026, 7, 22, 12, 53, 41, tz(-16)).unwrap();
        assert_eq!(
            date.to_file_system_date_time().to_bytes(),
            [0x7E, 0x07, 0x16, 0x0C, 0x35, 0x29, 0xF0]
        );
        assert_eq!(date.to_dec_datetime().to_bytes(), *b"2026072212534100\xF0");
    }

    #[test]
    fn default_is_what_new_would_build() {
        // DEFAULT skips `new`, so check it against it.
        assert_eq!(
            RecordingDate::DEFAULT,
            RecordingDate::new(2026, 1, 1, 0, 0, 0, TimezoneOffset::UTC).unwrap()
        );
    }

    #[test]
    fn recording_year_bounds() {
        let year_err = Err(DateTimeErr::Year {
            min: 1900,
            max: 2155,
        });
        assert_eq!(recording_at_year(1899), year_err);
        assert_eq!(recording_at_year(2156), year_err);
        for (year, byte) in [(1900, 0), (2155, 255)] {
            let date = recording_at_year(year).unwrap();
            assert_eq!(date.year(), year);
            assert_eq!(date.to_file_system_date_time().years_since_1900, byte);
            assert_eq!(
                &date.to_dec_datetime().to_bytes()[..4],
                year.to_string().as_bytes()
            );
        }
    }

    #[test]
    fn recording_field_bounds() {
        for (args, err) in [
            ((2026, 0, 1, 0, 0, 0), DateTimeErr::Month),
            ((2026, 13, 1, 0, 0, 0), DateTimeErr::Month),
            ((2026, 1, 0, 0, 0, 0), DateTimeErr::Day),
            ((2026, 1, 32, 0, 0, 0), DateTimeErr::Day),
            ((2026, 1, 1, 24, 0, 0), DateTimeErr::Hour),
            ((2026, 1, 1, 0, 60, 0), DateTimeErr::Minute),
            ((2026, 1, 1, 0, 0, 60), DateTimeErr::Second),
        ] {
            let (y, mo, d, h, mi, s) = args;
            assert_eq!(
                RecordingDate::new(y, mo, d, h, mi, s, TimezoneOffset::UTC),
                Err(err),
                "{args:?}"
            );
        }
    }

    #[test]
    fn dec_datetime_bounds() {
        assert_eq!(
            DecDateTime::new(1, 1, 1, 0, 0, 0, 0, tz(-48))
                .unwrap()
                .to_bytes(),
            *b"0001010100000000\xD0"
        );
        assert_eq!(
            DecDateTime::new(9999, 12, 31, 23, 59, 59, 99, tz(52))
                .unwrap()
                .to_bytes(),
            *b"9999123123595999\x34"
        );
        let year_err = DateTimeErr::Year { min: 1, max: 9999 };
        for (args, err) in [
            ((0, 1, 1, 0, 0, 0, 0), year_err),
            ((10000, 1, 1, 0, 0, 0, 0), year_err),
            ((2026, 0, 1, 0, 0, 0, 0), DateTimeErr::Month),
            ((2026, 13, 1, 0, 0, 0, 0), DateTimeErr::Month),
            ((2026, 1, 0, 0, 0, 0, 0), DateTimeErr::Day),
            ((2026, 1, 32, 0, 0, 0, 0), DateTimeErr::Day),
            ((2026, 1, 1, 24, 0, 0, 0), DateTimeErr::Hour),
            ((2026, 1, 1, 0, 60, 0, 0), DateTimeErr::Minute),
            ((2026, 1, 1, 0, 0, 60, 0), DateTimeErr::Second),
            ((2026, 1, 1, 0, 0, 0, 100), DateTimeErr::Hundredths),
        ] {
            let (y, mo, d, h, mi, s, hs) = args;
            assert_eq!(
                DecDateTime::new(y, mo, d, h, mi, s, hs, TimezoneOffset::UTC),
                Err(err),
                "{args:?}"
            );
        }
    }
}
