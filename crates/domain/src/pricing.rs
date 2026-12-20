//! Pure integer pricing, rounding, discount, and tax calculations.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// Maximum minutes allowed in a single start or extend operation (7 days).
pub const MAX_OPERATION_MINUTES: u32 = 7 * 24 * 60;

/// Rounding rule applied to custom session durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoundingRule {
    /// No rounding; bill exact minutes.
    #[default]
    ExactMinute,
    /// Round up to the nearest 5-minute increment.
    RoundUp5Min,
    /// Round up to the nearest 15-minute increment.
    RoundUp15Min,
    /// Round up to the nearest 60-minute increment.
    RoundUp60Min,
}

impl RoundingRule {
    /// Applies the rounding rule to `minutes`.
    #[must_use]
    pub const fn apply(self, minutes: u32) -> u32 {
        let step = match self {
            Self::ExactMinute => 1,
            Self::RoundUp5Min => 5,
            Self::RoundUp15Min => 15,
            Self::RoundUp60Min => 60,
        };
        let rem = minutes % step;
        if rem == 0 {
            minutes
        } else {
            minutes.saturating_add(step - rem)
        }
    }
}

/// Zone-wide pricing configuration (all money in minor units, e.g. cents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricingConfig {
    /// ISO 4217 currency code (e.g. `"USD"`).
    pub currency: String,
    /// Hourly rate in minor currency units (must be >= 0).
    pub hourly_rate_minor: i64,
    /// Duration rounding rule.
    pub rounding_rule: RoundingRule,
    /// Tax rate in basis points (0..=10_000, where 1000 = 10.00%).
    pub tax_rate_bps: u16,
    /// Default discount in basis points (0..=10_000).
    pub default_discount_bps: u16,
    /// Warning thresholds in minutes before expiry.
    pub warning_minutes: Vec<u16>,
}

impl Default for PricingConfig {
    fn default() -> Self {
        Self {
            currency: "USD".to_owned(),
            hourly_rate_minor: 500,
            rounding_rule: RoundingRule::ExactMinute,
            tax_rate_bps: 0,
            default_discount_bps: 0,
            warning_minutes: vec![10, 5, 1],
        }
    }
}

/// Computed price breakdown in minor currency units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceQuote {
    /// Minutes after applying [`RoundingRule`].
    pub billed_minutes: u32,
    /// Base price before discount and tax.
    pub base_minor: i64,
    /// Discount subtracted from `base_minor`.
    pub discount_minor: i64,
    /// Tax added after discount.
    pub tax_minor: i64,
    /// Final total payable (`base_minor - discount_minor + tax_minor`).
    pub total_minor: i64,
}

/// Package definition validation specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSpec {
    /// Package display name.
    pub name: String,
    /// Duration in minutes.
    pub minutes: u32,
    /// Fixed price in minor units.
    pub price_minor: i64,
}

impl PackageSpec {
    /// Validates package invariants.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.name.trim().is_empty() || self.name.len() > 64 {
            return Err(DomainError::Validation(
                "package name must be 1..=64 characters".to_owned(),
            ));
        }
        if self.minutes == 0 || self.minutes > MAX_OPERATION_MINUTES {
            return Err(DomainError::InvalidDuration {
                minutes: self.minutes,
                max: MAX_OPERATION_MINUTES,
            });
        }
        if self.price_minor < 0 {
            return Err(DomainError::InvalidAmount {
                amount_minor: self.price_minor,
            });
        }
        Ok(())
    }
}

/// Computes an exact integer price quote for `minutes` using `config`.
///
/// Uses `i128` intermediates with round-half-up division so there is never floating-point drift.
pub fn calculate_price(
    minutes: u32,
    config: &PricingConfig,
    override_discount_bps: Option<u16>,
) -> Result<PriceQuote, DomainError> {
    if minutes == 0 || minutes > MAX_OPERATION_MINUTES {
        return Err(DomainError::InvalidDuration {
            minutes,
            max: MAX_OPERATION_MINUTES,
        });
    }
    if config.hourly_rate_minor < 0 {
        return Err(DomainError::InvalidAmount {
            amount_minor: config.hourly_rate_minor,
        });
    }
    if config.tax_rate_bps > 10_000 {
        return Err(DomainError::InvalidRateBps {
            bps: config.tax_rate_bps,
        });
    }
    let discount_bps = override_discount_bps.unwrap_or(config.default_discount_bps);
    if discount_bps > 10_000 {
        return Err(DomainError::InvalidRateBps { bps: discount_bps });
    }

    let billed_minutes = config.rounding_rule.apply(minutes);

    // base = round_half_up(hourly_rate_minor * billed_minutes / 60)
    let base_num = i128::from(config.hourly_rate_minor)
        .checked_mul(i128::from(billed_minutes))
        .ok_or(DomainError::ArithmeticOverflow)?;
    let base_128 = (base_num + 30) / 60;

    let discount_128 = (base_128 * i128::from(discount_bps) + 5_000) / 10_000;
    let discounted_128 = base_128 - discount_128;
    let tax_128 = (discounted_128 * i128::from(config.tax_rate_bps) + 5_000) / 10_000;
    let total_128 = discounted_128 + tax_128;

    let base_minor = i64::try_from(base_128).map_err(|_| DomainError::ArithmeticOverflow)?;
    let discount_minor =
        i64::try_from(discount_128).map_err(|_| DomainError::ArithmeticOverflow)?;
    let tax_minor = i64::try_from(tax_128).map_err(|_| DomainError::ArithmeticOverflow)?;
    let total_minor = i64::try_from(total_128).map_err(|_| DomainError::ArithmeticOverflow)?;

    Ok(PriceQuote {
        billed_minutes,
        base_minor,
        discount_minor,
        tax_minor,
        total_minor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_rules_work() {
        assert_eq!(RoundingRule::ExactMinute.apply(17), 17);
        assert_eq!(RoundingRule::RoundUp5Min.apply(15), 15);
        assert_eq!(RoundingRule::RoundUp5Min.apply(16), 20);
        assert_eq!(RoundingRule::RoundUp15Min.apply(1), 15);
        assert_eq!(RoundingRule::RoundUp60Min.apply(61), 120);
    }

    #[test]
    fn pricing_calculates_discount_and_tax() {
        let cfg = PricingConfig {
            currency: "USD".to_owned(),
            hourly_rate_minor: 600,
            rounding_rule: RoundingRule::ExactMinute,
            tax_rate_bps: 1000,         // 10%
            default_discount_bps: 2000, // 20%
            warning_minutes: vec![10, 5, 1],
        };
        // 60 min -> base 600, 20% discount = 120 -> 480, 10% tax = 48 -> total 528
        let quote = calculate_price(60, &cfg, None).expect("valid quote");
        assert_eq!(quote.billed_minutes, 60);
        assert_eq!(quote.base_minor, 600);
        assert_eq!(quote.discount_minor, 120);
        assert_eq!(quote.tax_minor, 48);
        assert_eq!(quote.total_minor, 528);
    }
}
