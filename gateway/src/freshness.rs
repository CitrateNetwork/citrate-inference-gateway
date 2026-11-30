//! X21 / ADR oracle v2 (fed#745) section 5, consumer C7: the gateway never
//! quotes or charges on a stale or unset oracle price.
//!
//! The bound is a time bound in seconds, never a block count: a block count
//! is only a time bound if block time is fixed, and it is not. The age is
//! measured on the gateway's wall clock against the timestamp of the block
//! that last finalised the price, so a stalled chain ages its price too.
//!
//! The default is 900 s (owner, 2026-11-30 06:45Z), the same value every
//! oracle v2 consumer uses. Until oracle v2 exists the bound is read from
//! `GatewayConfig::oracle_staleness_seconds` (env
//! `CITRATE_GATEWAY_ORACLE_STALENESS_SECONDS`), and 0 is refused: it is not
//! a bound, so a 0 makes every price read fail.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::GatewayError;

/// Default oracle staleness bound in seconds (owner value, 2026-11-30).
pub const DEFAULT_ORACLE_STALENESS_SECONDS: u64 = 900;

/// Serde default for [`crate::config::GatewayConfig::oracle_staleness_seconds`].
pub fn default_oracle_staleness_seconds() -> u64 {
    DEFAULT_ORACLE_STALENESS_SECONDS
}

/// Validate a configured staleness bound. 0 is refused.
pub fn validate_staleness_seconds(secs: u64) -> Result<u64, String> {
    if secs == 0 {
        return Err(
            "oracle staleness bound must be a positive number of seconds (0 refused)".into(),
        );
    }
    Ok(secs)
}

/// Seconds since the Unix epoch on the gateway's clock.
pub fn now_unix_secs() -> Result<u64, GatewayError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| GatewayError::PricingUnavailable("system clock is before 1970".into()))
}

/// Fail closed unless a price last finalised at `updated_at` (Unix seconds)
/// is at most `max_age_secs` old at `now`. Age equal to the bound is fresh.
///
/// Refuses when the bound is 0, when the update time is further in the
/// future than the bound (a clock that far off cannot measure age), and when
/// the age exceeds the bound.
pub fn check_price_fresh(updated_at: u64, now: u64, max_age_secs: u64) -> Result<(), GatewayError> {
    validate_staleness_seconds(max_age_secs).map_err(GatewayError::PricingUnavailable)?;
    if updated_at > now.saturating_add(max_age_secs) {
        return Err(GatewayError::PricingUnavailable(format!(
            "oracle price update time {updated_at} is more than {max_age_secs}s ahead of the \
             gateway clock {now}; refusing to price"
        )));
    }
    let age = now.saturating_sub(updated_at);
    if age > max_age_secs {
        return Err(GatewayError::PricingUnavailable(format!(
            "oracle price is stale: last update {age}s ago exceeds the {max_age_secs}s bound"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn refused(r: Result<(), GatewayError>) -> bool {
        matches!(r, Err(GatewayError::PricingUnavailable(_)))
    }

    #[test]
    fn default_is_the_owner_value() {
        assert_eq!(DEFAULT_ORACLE_STALENESS_SECONDS, 900);
        assert_eq!(default_oracle_staleness_seconds(), 900);
    }

    #[test]
    fn zero_bound_is_refused() {
        assert!(validate_staleness_seconds(0).is_err());
        assert_eq!(validate_staleness_seconds(900), Ok(900));
        // A zero bound refuses even a price posted this second.
        assert!(refused(check_price_fresh(NOW, NOW, 0)));
    }

    #[test]
    fn age_at_the_bound_is_fresh_one_past_is_stale() {
        assert!(check_price_fresh(NOW - 900, NOW, 900).is_ok());
        assert!(refused(check_price_fresh(NOW - 901, NOW, 900)));
        assert!(check_price_fresh(NOW, NOW, 900).is_ok());
    }

    #[test]
    fn configured_bound_is_used() {
        assert!(check_price_fresh(NOW - 120, NOW, 120).is_ok());
        assert!(refused(check_price_fresh(NOW - 121, NOW, 120)));
    }

    #[test]
    fn future_update_beyond_the_bound_is_refused() {
        // Small skew (gateway clock behind the producer) is tolerated.
        assert!(check_price_fresh(NOW + 30, NOW, 900).is_ok());
        assert!(refused(check_price_fresh(NOW + 901, NOW, 900)));
    }

    #[test]
    fn never_updated_epoch_zero_is_stale() {
        assert!(refused(check_price_fresh(0, NOW, 900)));
    }
}
