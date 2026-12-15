// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Exact decimal arithmetic matching Python's `decimal.Context(prec=700)` and money bounds.

use std::cmp::Ordering;
use std::fmt;

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{ToPrimitive, Zero};

use super::ReviewError;

pub const MONEY_PREC: usize = 700;
const MAX_EXPONENT: i64 = 999_999_999_999_999_999;
const MAX_INT_MONEY: u128 = 1_000_000_000_000_000_000_000_000;
const MIN_MONEY_EXP: i64 = -324;
const MAX_MONEY_LEN: usize = 350;

/// Exact base-10 floating point value (`(-1)^negative * coeff * 10^exp`).
#[derive(Clone, Debug)]
pub struct Decimal {
    negative: bool,
    coeff: BigUint,
    exp: i64,
}

impl Decimal {
    pub fn zero() -> Self {
        Self {
            negative: false,
            coeff: BigUint::ZERO,
            exp: 0,
        }
    }

    pub fn from_bigint(value: &BigInt) -> Self {
        Self {
            negative: value.sign() == Sign::Minus,
            coeff: value.magnitude().clone(),
            exp: 0,
        }
    }

    /// Parse a finite base-10 literal (`[-]<int>[.<frac>][e|E[+|-]<exp>]`).
    pub fn parse(text: &str) -> Result<Self, ReviewError> {
        let err = || ReviewError::new("invalid_measurement_input");
        let (negative, rest) = match text.strip_prefix('-') {
            Some(tail) => (true, tail),
            None => (false, text),
        };
        let (mantissa, exp_part) = match rest.find(['e', 'E']) {
            Some(pos) => (&rest[..pos], parse_exponent(&rest[pos + 1..])?),
            None => (rest, 0i64),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((i, f)) => (i, f),
            None => (mantissa, ""),
        };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(err());
        }
        let exp = exp_part
            .checked_sub(frac_part.len() as i64)
            .ok_or_else(err)?;
        if !(-MAX_EXPONENT..=MAX_EXPONENT).contains(&exp) {
            return Err(err());
        }
        let mut combined = String::with_capacity(int_part.len() + frac_part.len());
        combined.push_str(int_part);
        combined.push_str(frac_part);
        let trimmed = combined.trim_start_matches('0');
        let coeff = if trimmed.is_empty() {
            BigUint::ZERO
        } else {
            BigUint::parse_bytes(trimmed.as_bytes(), 10).ok_or_else(err)?
        };
        Ok(Self {
            negative,
            coeff,
            exp,
        })
    }

    pub fn digits(&self) -> String {
        self.coeff.to_str_radix(10)
    }

    pub fn exponent(&self) -> i64 {
        self.exp
    }

    /// Mathematical order (`-0.0 == 0.0 == 0`, `0.1 == 0.10`).
    pub fn cmp_numeric(&self, other: &Self) -> Ordering {
        let s_zero = self.coeff.is_zero();
        let o_zero = other.coeff.is_zero();
        if s_zero && o_zero {
            return Ordering::Equal;
        }
        let s_sign = if s_zero {
            0i8
        } else if self.negative {
            -1
        } else {
            1
        };
        let o_sign = if o_zero {
            0i8
        } else if other.negative {
            -1
        } else {
            1
        };
        if s_sign != o_sign {
            return s_sign.cmp(&o_sign);
        }
        let mag = cmp_mag(self, other);
        if s_sign < 0 { mag.reverse() } else { mag }
    }

    /// Non-negative addition matching `Context(prec=prec, rounding=ROUND_HALF_EVEN).add`.
    pub fn add_nonneg(&self, other: &Self, prec: usize) -> Self {
        if self.coeff.is_zero() && other.coeff.is_zero() {
            return Self {
                negative: false,
                coeff: BigUint::ZERO,
                exp: self.exp.min(other.exp),
            };
        }
        if self.coeff.is_zero() {
            return align_zero(other, self.exp, prec);
        }
        if other.coeff.is_zero() {
            return align_zero(self, other.exp, prec);
        }
        let s_top = self.exp + self.digits().len() as i64 - 1;
        let o_top = other.exp + other.digits().len() as i64 - 1;
        let (hi, hi_top, lo, lo_top) = if s_top >= o_top {
            (self, s_top, other, o_top)
        } else {
            (other, o_top, self, s_top)
        };
        let target_exp = (hi_top - prec as i64 - 1).min(hi.exp - 1);
        if lo_top < target_exp {
            let shift = (hi.exp - target_exp) as usize;
            let sum = &hi.coeff * pow10(shift) + BigUint::from(1u8);
            return round_to_prec(sum, target_exp, prec);
        }
        let (sum, exp) = if hi.exp >= lo.exp {
            (
                &hi.coeff * pow10((hi.exp - lo.exp) as usize) + &lo.coeff,
                lo.exp,
            )
        } else {
            (
                &hi.coeff + &lo.coeff * pow10((lo.exp - hi.exp) as usize),
                hi.exp,
            )
        };
        round_to_prec(sum, exp, prec)
    }

    /// Exact non-negative multiplication by a token count, rounded to `prec`.
    pub fn mul_u64(&self, factor: u64, prec: usize) -> Self {
        if self.coeff.is_zero() || factor == 0 {
            return Self {
                negative: false,
                coeff: BigUint::ZERO,
                exp: self.exp,
            };
        }
        round_to_prec(&self.coeff * BigUint::from(factor), self.exp, prec)
    }

    /// Exact division by `1_000_000`, matching Python `Decimal / Decimal(1_000_000)`.
    pub fn div_million(&self) -> Self {
        let ideal_exp = self.exp;
        if self.coeff.is_zero() {
            return Self {
                negative: false,
                coeff: BigUint::ZERO,
                exp: ideal_exp,
            };
        }
        let mut coeff = self.coeff.clone();
        let mut exp = self.exp - 6;
        while exp < ideal_exp {
            if !(&coeff % 10u8).is_zero() {
                break;
            }
            coeff /= 10u8;
            exp += 1;
        }
        Self {
            negative: false,
            coeff,
            exp,
        }
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = self.digits();
        let adj = self.exp + digits.len() as i64 - 1;
        if self.negative {
            f.write_str("-")?;
        }
        if self.exp <= 0 && adj >= -6 {
            if self.exp == 0 {
                f.write_str(&digits)
            } else {
                let frac = (-self.exp) as usize;
                if frac < digits.len() {
                    let split = digits.len() - frac;
                    write!(f, "{}.{}", &digits[..split], &digits[split..])
                } else {
                    write!(f, "0.{}{digits}", "0".repeat(frac - digits.len()))
                }
            }
        } else if digits.len() == 1 {
            write!(f, "{digits}E{adj:+}")
        } else {
            write!(f, "{}.{}E{adj:+}", &digits[..1], &digits[1..])
        }
    }
}

/// A validated monetary JSON value: either a JSON integer or a JSON decimal float.
#[derive(Clone, Debug)]
pub enum Money {
    Int(BigInt),
    Decimal(Decimal),
}

impl Money {
    pub fn is_valid(&self) -> bool {
        match self {
            Money::Int(n) => is_valid_money_int(n),
            Money::Decimal(d) => is_valid_money_decimal(d),
        }
    }

    pub fn to_decimal(&self) -> Decimal {
        match self {
            Money::Int(n) => Decimal::from_bigint(n),
            Money::Decimal(d) => d.clone(),
        }
    }
}

impl PartialEq for Money {
    fn eq(&self, other: &Self) -> bool {
        self.to_decimal().cmp_numeric(&other.to_decimal()) == Ordering::Equal
    }
}

impl Eq for Money {}

pub fn is_valid_money_int(value: &BigInt) -> bool {
    value.to_u128().is_some_and(|n| n < MAX_INT_MONEY)
}

pub fn is_valid_money_decimal(value: &Decimal) -> bool {
    let non_negative = !value.negative || value.coeff.is_zero();
    if !non_negative || value.exp < MIN_MONEY_EXP {
        return false;
    }
    let max = Decimal::parse("1.7976931348623157e308").expect("constant");
    value.digits().len() <= MAX_MONEY_LEN && value.cmp_numeric(&max) != Ordering::Greater
}

/// Price input and output tokens at the policy's per-million list rates.
pub fn call_cost(
    input_tokens: u64,
    output_tokens: u64,
    input_price: &Decimal,
    output_price: &Decimal,
) -> Decimal {
    let input = input_price.mul_u64(input_tokens, MONEY_PREC);
    let output = output_price.mul_u64(output_tokens, MONEY_PREC);
    input.add_nonneg(&output, MONEY_PREC).div_million()
}

/// Report a one-sided bound: the float never rounds below the decimal amount.
pub fn guard_amount(value: &Decimal) -> f64 {
    let amount = value.to_string().parse::<f64>().expect("decimal literal");
    if f64_less_than_decimal(amount, value) {
        amount.next_up()
    } else {
        amount
    }
}

fn parse_exponent(text: &str) -> Result<i64, ReviewError> {
    let err = || ReviewError::new("invalid_measurement_input");
    let digits = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err());
    }
    let exp = text.parse::<i64>().map_err(|_| err())?;
    if !(-MAX_EXPONENT..=MAX_EXPONENT).contains(&exp) {
        return Err(err());
    }
    Ok(exp)
}

fn cmp_mag(a: &Decimal, b: &Decimal) -> Ordering {
    let da = a.digits();
    let db = b.digits();
    let adj_a = a.exp + da.len() as i64 - 1;
    let adj_b = b.exp + db.len() as i64 - 1;
    if adj_a != adj_b {
        return adj_a.cmp(&adj_b);
    }
    let len = da.len().max(db.len());
    let (ba, bb) = (da.as_bytes(), db.as_bytes());
    for i in 0..len {
        let ca = ba.get(i).copied().unwrap_or(b'0');
        let cb = bb.get(i).copied().unwrap_or(b'0');
        if ca != cb {
            return ca.cmp(&cb);
        }
    }
    Ordering::Equal
}

fn align_zero(nz: &Decimal, zero_exp: i64, prec: usize) -> Decimal {
    if zero_exp >= nz.exp {
        return round_to_prec(nz.coeff.clone(), nz.exp, prec);
    }
    let max_shift = (prec as i64 - nz.digits().len() as i64).max(0);
    let shift = (nz.exp - zero_exp).min(max_shift) as usize;
    round_to_prec(&nz.coeff * pow10(shift), nz.exp - shift as i64, prec)
}

fn round_to_prec(coeff: BigUint, mut exp: i64, prec: usize) -> Decimal {
    let digits = coeff.to_str_radix(10);
    if digits.len() <= prec {
        return Decimal {
            negative: false,
            coeff,
            exp,
        };
    }
    let drop = digits.len() - prec;
    let scale = pow10(drop);
    let mut q = &coeff / &scale;
    let rem = &coeff % &scale;
    let half = BigUint::from(5u8) * pow10(drop - 1);
    let round_up = rem > half || (rem == half && q.bit(0));
    if round_up {
        q += BigUint::from(1u8);
        if q == pow10(prec) {
            q /= BigUint::from(10u8);
            exp += 1;
        }
    }
    Decimal {
        negative: false,
        coeff: q,
        exp: exp + drop as i64,
    }
}

fn f64_less_than_decimal(amount: f64, value: &Decimal) -> bool {
    if !amount.is_finite() {
        return amount.is_sign_negative();
    }
    if amount == 0.0 {
        return !value.coeff.is_zero() && !value.negative;
    }
    let bits = amount.to_bits();
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let (mantissa, e2) = if exp_bits == 0 {
        (frac, -1074i64)
    } else {
        ((1u64 << 52) | frac, i64::from(exp_bits) - 1075)
    };
    let mut lhs = BigUint::from(mantissa);
    let mut rhs = value.coeff.clone();
    let p2 = e2 - value.exp;
    if p2 > 0 {
        lhs <<= p2 as usize;
    } else {
        rhs <<= (-p2) as usize;
    }
    if value.exp > 0 {
        rhs *= pow5(value.exp as usize);
    } else {
        lhs *= pow5((-value.exp) as usize);
    }
    if value.negative { lhs > rhs } else { lhs < rhs }
}

fn pow10(n: usize) -> BigUint {
    BigUint::from(10u8).pow(u32::try_from(n).expect("exponent fits u32"))
}

fn pow5(n: usize) -> BigUint {
    BigUint::from(5u8).pow(u32::try_from(n).expect("exponent fits u32"))
}
