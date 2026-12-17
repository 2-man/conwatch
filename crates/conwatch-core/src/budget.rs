//! Data budget: the billing cycle starts on a fixed day of the month (UTC).

/// (year, month, day) for a unix timestamp. Howard Hinnant's civil_from_days.
fn civil(ts: i64) -> (i64, i64, i64) {
    let z = ts.div_euclid(86400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

/// Unix timestamp of 00:00 UTC on the given date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86400
}

fn days_in_month(y: i64, m: i64) -> i64 {
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    (days_from_civil(ny, nm, 1) - days_from_civil(y, m, 1)) / 86400
}

/// Start of the billing cycle containing `now`, for a cycle that begins on `day` (1..=28).
pub fn cycle_start(now: i64, day: u32) -> i64 {
    let day = (day as i64).clamp(1, 28);
    let (y, m, d) = civil(now);
    if d >= day {
        days_from_civil(y, m, day)
    } else {
        let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
        days_from_civil(py, pm, day.min(days_in_month(py, pm)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cycles() {
        let t = |y, m, d| days_from_civil(y, m, d);
        assert_eq!(t(1970, 1, 1), 0);
        // 17 Dec 2026, cycle on the 5th -> 5 Dec; on the 20th -> 20 Nov; on the 1st -> 1 Dec.
        let now = t(2026, 12, 17) + 3600;
        assert_eq!(cycle_start(now, 5), t(2026, 12, 5));
        assert_eq!(cycle_start(now, 20), t(2026, 11, 20));
        assert_eq!(cycle_start(now, 1), t(2026, 12, 1));
        // Across the year boundary.
        assert_eq!(cycle_start(t(2027, 1, 3), 15), t(2026, 12, 15));
        assert_eq!(civil(t(2024, 2, 29)), (2024, 2, 29));
    }
}
