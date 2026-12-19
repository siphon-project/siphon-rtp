//! The spool's folder layout: a strftime-style template rendered in UTC.
//!
//! Only the specifiers a spool needs are accepted, so a template that would put a file somewhere
//! unintended is refused when the node starts, never at the first call: `%Y %m %d %H %M %S %j` and
//! `%%`. The rendered path is always relative to the spool directory.

/// A moment broken into calendar fields (proleptic Gregorian, UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CivilTime {
    pub(crate) year: i64,
    pub(crate) month: u32,
    pub(crate) day: u32,
    pub(crate) hour: u32,
    pub(crate) minute: u32,
    pub(crate) second: u32,
    /// Day of the year, 1 to 366.
    pub(crate) day_of_year: u32,
}

impl CivilTime {
    /// Break `unix_seconds` into UTC calendar fields. Howard Hinnant's `civil_from_days`.
    pub(crate) fn from_unix(unix_seconds: u64) -> Self {
        let days = i64::try_from(unix_seconds / 86_400).unwrap_or(i64::MAX / 86_400);
        let seconds_of_day = (unix_seconds % 86_400) as u32;
        let shifted = days + 719_468;
        let era = shifted.div_euclid(146_097);
        let day_of_era = shifted.rem_euclid(146_097);
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year_march =
            day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_march = (5 * day_of_year_march + 2) / 153;
        let day = (day_of_year_march - (153 * month_march + 2) / 5 + 1) as u32;
        let month = if month_march < 10 {
            month_march + 3
        } else {
            month_march - 9
        } as u32;
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let before_month: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        let mut day_of_year = before_month[(month - 1) as usize] + day;
        if leap && month > 2 {
            day_of_year += 1;
        }
        Self {
            year,
            month,
            day,
            hour: seconds_of_day / 3_600,
            minute: seconds_of_day % 3_600 / 60,
            second: seconds_of_day % 60,
            day_of_year,
        }
    }
}

/// Why a layout template is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LayoutError {
    #[error(
        "pcap_layout uses the unsupported specifier %{0} (supported: %Y %m %d %H %M %S %j %%)"
    )]
    Specifier(char),
    #[error("pcap_layout ends in a lone %")]
    DanglingPercent,
    #[error("pcap_layout must be a relative path of plain folders (no leading '/', no '.' or '..', no empty folder)")]
    Path,
}

/// Render `layout` for `time`, or say why the template is not acceptable.
///
/// The result has no leading or trailing separator; an empty template renders as an empty string,
/// which puts files straight in the spool directory.
pub(crate) fn render(layout: &str, time: &CivilTime) -> Result<String, LayoutError> {
    let mut rendered = String::with_capacity(layout.len() + 8);
    let mut characters = layout.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            rendered.push(character);
            continue;
        }
        let specifier = characters.next().ok_or(LayoutError::DanglingPercent)?;
        match specifier {
            'Y' => rendered.push_str(&format!("{:04}", time.year)),
            'm' => rendered.push_str(&format!("{:02}", time.month)),
            'd' => rendered.push_str(&format!("{:02}", time.day)),
            'H' => rendered.push_str(&format!("{:02}", time.hour)),
            'M' => rendered.push_str(&format!("{:02}", time.minute)),
            'S' => rendered.push_str(&format!("{:02}", time.second)),
            'j' => rendered.push_str(&format!("{:03}", time.day_of_year)),
            '%' => rendered.push('%'),
            other => return Err(LayoutError::Specifier(other)),
        }
    }
    let trimmed = rendered.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let acceptable = !trimmed.starts_with('/')
        && !trimmed.contains('\\')
        && !trimmed.contains('\0')
        && trimmed
            .split('/')
            .all(|folder| !folder.is_empty() && folder != "." && folder != "..");
    if acceptable {
        Ok(trimmed.to_string())
    } else {
        Err(LayoutError::Path)
    }
}

/// Check a template without needing a real time: it must render for a leap-day moment.
pub(crate) fn validate(layout: &str) -> Result<(), LayoutError> {
    // 2024-02-29T23:59:59Z, which fills every field with a non-trivial value.
    render(layout, &CivilTime::from_unix(1_709_251_199)).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_seconds_break_into_known_calendar_fields() {
        // Known answers: the epoch, a leap day, the 32-bit rollover and a year-end second.
        let epoch = CivilTime::from_unix(0);
        assert_eq!(
            (epoch.year, epoch.month, epoch.day, epoch.day_of_year),
            (1970, 1, 1, 1)
        );
        let leap = CivilTime::from_unix(1_709_251_199);
        assert_eq!(
            (
                leap.year,
                leap.month,
                leap.day,
                leap.hour,
                leap.minute,
                leap.second,
                leap.day_of_year
            ),
            (2024, 2, 29, 23, 59, 59, 60)
        );
        let rollover = CivilTime::from_unix(2_147_483_648);
        assert_eq!(
            (
                rollover.year,
                rollover.month,
                rollover.day,
                rollover.hour,
                rollover.minute,
                rollover.second
            ),
            (2038, 1, 19, 3, 14, 8)
        );
        let year_end = CivilTime::from_unix(1_798_761_599);
        assert_eq!(
            (
                year_end.year,
                year_end.month,
                year_end.day,
                year_end.day_of_year
            ),
            (2026, 12, 31, 365)
        );
        let after_leap = CivilTime::from_unix(1_709_251_200);
        assert_eq!(
            (after_leap.month, after_leap.day, after_leap.day_of_year),
            (3, 1, 61)
        );
    }

    #[test]
    fn the_default_layout_renders_day_and_hour_folders() {
        let time = CivilTime::from_unix(1_798_675_200 + 3_600 * 9 + 5); // 2026-12-31T09:00:05Z
        assert_eq!(render("%Y-%m-%d/%H", &time).as_deref(), Ok("2026-12-31/09"));
        assert_eq!(render("%Y/%j/%M%%", &time).as_deref(), Ok("2026/365/00%"));
        assert_eq!(render("", &time).as_deref(), Ok(""));
        assert_eq!(render("%Y/", &time).as_deref(), Ok("2026"));
    }

    #[test]
    fn a_template_that_could_leave_the_spool_or_misrender_is_refused() {
        let time = CivilTime::from_unix(0);
        assert_eq!(render("%Q", &time), Err(LayoutError::Specifier('Q')));
        assert_eq!(render("%Y%", &time), Err(LayoutError::DanglingPercent));
        for bad in ["/etc", "../x", "a/../b", "a//b", "./a", "a\\b", "..", "a/."] {
            assert_eq!(render(bad, &time), Err(LayoutError::Path), "{bad}");
        }
        assert_eq!(validate("%Y-%m-%d/%H"), Ok(()));
        assert!(validate("%Y/../%H").is_err());
    }
}
