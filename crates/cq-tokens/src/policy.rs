//! Prices.
//!
//! * Cold Quantum is a subscription: $9 a month. Subscribers can start chats
//!   and message anyone. Without one you can still receive messages and
//!   reply to subscribers, so a subscriber's friends need not pay.
//! * It is sold only in the App Store and on Google Play, which also run the
//!   7-day free trial (an introductory offer set up in each store). Every
//!   version follows the same rules; computers, which have no store, get the
//!   subscription from the identity's phone.
//! * `Plan` and the token limits below apply only to accounts on an optional
//!   self-hosted relay, whose operator sets them.

use serde::{Deserialize, Serialize};

/// The subscription product, the same ID in App Store Connect and Play Console.
pub const SUBSCRIPTION_PRODUCT: &str = "coldquantum.monthly";

pub const FREE_SENDS_PER_MONTH: u32 = 3;
pub const PRO_SENDS_PER_DAY: u32 = 2_000;
/// Reply tokens a Pro client tops a free contact up to, inside each message.
pub const REPLY_TOKENS_TOP_UP: u32 = 5;
/// Pro price, in US cents: one payment, for life.
pub const PRO_PRICE_USD_CENTS: u64 = 1_499;
/// `pro_until` value for lifetime Pro (31 December 9999).
pub const PRO_LIFETIME_UNTIL: u64 = 253_402_300_799;

pub fn is_lifetime(pro_until: u64) -> bool {
    pro_until >= PRO_LIFETIME_UNTIL
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Plan {
    Free,
    Pro,
}

/// Token epochs are calendar months (UTC), written as `YYYYMM`.
pub fn month_epoch(unix: u64) -> u32 {
    let (y, m, _) = civil_from_days((unix / 86_400) as i64);
    (y as u32) * 100 + m
}

/// Day number since the Unix epoch, for daily Pro caps.
pub fn day_epoch(unix: u64) -> u32 {
    (unix / 86_400) as u32
}

/// How many more send tokens an account may fetch now.
pub fn remaining(plan: Plan, issued_this_month: u32, issued_today: u32) -> u32 {
    match plan {
        Plan::Free => FREE_SENDS_PER_MONTH.saturating_sub(issued_this_month),
        Plan::Pro => PRO_SENDS_PER_DAY.saturating_sub(issued_today),
    }
}

/// Howard Hinnant's days-to-civil algorithm (proleptic Gregorian, UTC).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_and_limits() {
        assert_eq!(month_epoch(0), 197001);
        assert_eq!(month_epoch(1_796_601_600), 202612); // 7 Dec 2026
        assert_eq!(month_epoch(1_798_761_600), 202701); // 1 Jan 2027
        assert_eq!(remaining(Plan::Free, 0, 0), 3);
        assert_eq!(remaining(Plan::Free, 3, 3), 0);
        assert_eq!(remaining(Plan::Pro, 500, 10), PRO_SENDS_PER_DAY - 10);
    }
}
