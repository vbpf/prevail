// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cassert>

#include "crab/interval.hpp"

namespace prevail {

static ExtendedNumber divide_bound_by_negative_singleton(const ExtendedNumber& bound, const Number& divisor) {
    assert(divisor < 0);
    return bound.is_infinite() ? -bound : bound / divisor;
}

Interval Interval::operator*(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    const auto [clb, cub] = std::minmax({
        _lb * x._lb,
        _lb * x._ub,
        _ub * x._lb,
        _ub * x._ub,
    });
    return Interval{clb, cub};
}

// Signed division. eBPF has no instruction for this.
Interval Interval::operator/(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto n = x.singleton()) {
        // Divisor is a singleton:
        //   the linear interval solver can perform many divisions where
        //   the divisor is a singleton interval. We optimize for this case.
        const Number c = *n;
        if (c == 1) {
            return *this;
        } else if (c > 0) {
            return Interval{_lb / c, _ub / c};
        } else if (c < 0) {
            return Interval{divide_bound_by_negative_singleton(_ub, c), divide_bound_by_negative_singleton(_lb, c)};
        } else {
            // The eBPF ISA defines division by 0 as resulting in 0.
            return Interval{0};
        }
    }
    if (x.contains(0)) {
        // The divisor contains 0.
        const Interval l{x._lb, -1};
        const Interval u{1, x._ub};
        return operator/(l) | operator/(u) | Interval{0};
    } else if (contains(0)) {
        // The dividend contains 0.
        const Interval l{_lb, -1};
        const Interval u{1, _ub};
        return (l / x) | (u / x) | Interval{0};
    } else {
        // Neither the dividend nor the divisor contains 0. eBPF signed division
        // truncates toward zero (matching Number::operator/), and truncated
        // division is monotone in each argument on a sign-consistent box, so the
        // extreme quotients are attained at the corners of the operand box.
        if ((_lb.is_infinite() || _ub.is_infinite()) && (x._lb.is_infinite() || x._ub.is_infinite())) {
            return (_lb > 0) == (x._lb > 0) ? Interval{0, PLUS_INFINITY} : Interval{MINUS_INFINITY, 0};
        }
        const auto [clb, cub] = std::minmax({
            _lb / x._lb,
            _lb / x._ub,
            _ub / x._lb,
            _ub / x._ub,
        });
        return Interval{clb, cub};
    }
}

// Signed division.
Interval Interval::sdiv(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto n = x.singleton()) {
        // Divisor is a singleton:
        //   the linear interval solver can perform many divisions where
        //   the divisor is a singleton interval. We optimize for this case.
        const Number c = *n;
        if (c == 1) {
            return *this;
        } else if (c > 0) {
            return Interval{_lb / c, _ub / c};
        } else if (c < 0) {
            return Interval{divide_bound_by_negative_singleton(_ub, c), divide_bound_by_negative_singleton(_lb, c)};
        } else {
            // The eBPF ISA defines division by 0 as resulting in 0.
            return Interval{0};
        }
    }
    if (x.contains(0)) {
        // The divisor contains 0.
        const Interval l{x._lb, -1};
        const Interval u{1, x._ub};
        return sdiv(l) | sdiv(u) | Interval{0};
    } else if (contains(0)) {
        // The dividend contains 0.
        const Interval l{_lb, -1};
        const Interval u{1, _ub};
        return l.sdiv(x) | u.sdiv(x) | Interval{0};
    } else {
        // Neither the dividend nor the divisor contains 0. eBPF signed division
        // truncates toward zero (matching Number::operator/), and truncated
        // division is monotone in each argument on a sign-consistent box, so the
        // extreme quotients are attained at the corners of the operand box.
        if ((_lb.is_infinite() || _ub.is_infinite()) && (x._lb.is_infinite() || x._ub.is_infinite())) {
            return (_lb > 0) == (x._lb > 0) ? Interval{0, PLUS_INFINITY} : Interval{MINUS_INFINITY, 0};
        }
        const auto [clb, cub] = std::minmax({
            _lb / x._lb,
            _lb / x._ub,
            _ub / x._lb,
            _ub / x._ub,
        });
        return Interval{clb, cub};
    }
}

// Unsigned division.
Interval Interval::udiv(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (x.contains(0)) {
        // The divisor contains 0.
        if (x == Interval{0}) {
            // The eBPF ISA defines division by 0 as resulting in 0.
            return Interval{0};
        }
        const Interval l{x._lb, -1};
        const Interval u{1, x._ub};
        return udiv(l) | udiv(u) | Interval{0};
    }
    if (contains(0)) {
        // The dividend contains 0.
        const Interval l{_lb, -1};
        const Interval u{1, _ub};
        return l.udiv(x) | u.udiv(x) | Interval{0};
    }
    // Neither the dividend nor the divisor contains 0, so both have consistent signs.
    // ExtendedNumber::udiv casts negative bounds via cast_to<uint64_t>(), which requires
    // bounds in [INT64_MIN, -1]; widen out-of-range negative bounds (and -oo) soundly.
    const auto is_valid_udiv_operand = [](const Interval& itv) {
        return itv._lb >= 0 || (itv._lb.is_finite() && itv._lb.number()->fits_cast_to<uint64_t>());
    };
    if (!is_valid_udiv_operand(*this) || !is_valid_udiv_operand(x)) {
        return Interval{0, PLUS_INFINITY};
    }
    if ((_lb.is_infinite() || _ub.is_infinite()) && (x._lb.is_infinite() || x._ub.is_infinite())) {
        return Interval{0, PLUS_INFINITY};
    }
    if (const auto n = x.singleton()) {
        if (n->fits_cast_to<uint64_t>()) {
            const Number c{n->cast_to<uint64_t>()};
            if (c == 1 && _lb >= 0) {
                return *this;
            }
            return Interval{_lb.udiv(c), _ub.udiv(c)};
        }
    }
    // On a sign-consistent non-zero box with representable negative bounds, unsigned
    // division is monotone per argument, so the extreme quotients occur at the corners.
    const auto [clb, cub] = std::minmax({
        _lb.udiv(x._lb),
        _lb.udiv(x._ub),
        _ub.udiv(x._lb),
        _ub.udiv(x._ub),
    });
    return Interval{clb, cub};
}

// Signed remainder (modulo).
Interval Interval::srem(const Interval& x) const {
    // note that the sign of the divisor does not matter

    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto dividend = singleton()) {
        if (const auto divisor = x.singleton()) {
            if (*divisor == 0) {
                return Interval{*dividend};
            }
            return Interval{*dividend % *divisor};
        }
    }
    if (x.contains(0)) {
        // The divisor contains 0.
        const Interval l{x._lb, -1};
        const Interval u{1, x._ub};
        return srem(l) | srem(u) | *this;
    }
    if (x.ub().is_finite() && x.lb().is_finite()) {
        auto [xlb, xub] = x.pair_number();
        const auto [min_divisor, max_divisor] = std::minmax({xlb.abs(), xub.abs()});

        if (ub() < min_divisor && -lb() < min_divisor) {
            // The modulo operation won't change the destination register.
            return *this;
        }

        if (lb() < 0) {
            if (ub() > 0) {
                return Interval{-(max_divisor - 1), max_divisor - 1};
            } else {
                return Interval{-(max_divisor - 1), 0};
            }
        }
        return Interval{0, max_divisor - 1};
    }
    // Divisor has infinite range, so result can be anything between the dividend and zero.
    return *this | Interval{0};
}

// Unsigned remainder (modulo).
Interval Interval::urem(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto dividend = singleton()) {
        if (const auto divisor = x.singleton()) {
            if (dividend->fits_cast_to<uint64_t>() && divisor->fits_cast_to<uint64_t>()) {
                // The BPF ISA defines modulo by 0 as resulting in the original value.
                if (*divisor == 0) {
                    return Interval{*dividend};
                }
                const uint64_t dividend_val = dividend->cast_to<uint64_t>();
                const uint64_t divisor_val = divisor->cast_to<uint64_t>();
                return Interval{dividend_val % divisor_val};
            }
        }
    }
    if (x.contains(0)) {
        // The divisor contains 0.
        const Interval l{x._lb, -1};
        const Interval u{1, x._ub};
        return urem(l) | urem(u) | *this;
    } else if (contains(0)) {
        // The dividend contains 0.
        const Interval l{_lb, -1};
        const Interval u{1, _ub};
        return l.urem(x) | u.urem(x) | *this;
    } else {
        // Neither the dividend nor the divisor contains 0
        if (x._lb.is_infinite() || x._ub.is_infinite()) {
            // Divisor is infinite. A "negative" dividend could result in anything except
            // a value between the upper bound and 0, so set to top. A "positive" dividend
            // could result in anything between 0 and the dividend itself (when divisor > dividend).
            return _ub < 0 ? top() : (*this | Interval{0});
        } else if (!x._lb.number()->fits_cast_to<uint64_t>() || !x._ub.number()->fits_cast_to<uint64_t>()) {
            return top();
        } else if (_ub.is_finite() && _ub.number()->fits_cast_to<uint64_t>() &&
                   _ub.number()->cast_to<uint64_t>() < x._lb.number()->cast_to<uint64_t>()) {
            // Dividend lower than divisor, so the dividend is the remainder.
            return *this;
        } else {
            const Number max_divisor{x._ub.number()->cast_to<uint64_t>()};
            return Interval{0, max_divisor - 1};
        }
    }
}

void Interval::mask_value(const int width) {
    // we assume never to have wider widths than 64
    if (width > 0 && width < 64) {
        *this = bitwise_and(Interval{(1ULL << width) - 1});
    }
}

void Interval::mask_shift_count(const int width) {
    if (width > 0) {
        *this = bitwise_and(Interval{width - 1});
    }
}

// Do a bitwise-AND between two uvalue intervals.
Interval Interval::bitwise_and(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }

    // Bitwise operations are defined over unsigned machine values.
    // If an interval temporarily carries a signed lower bound (e.g., after
    // relational joins before re-establishing uvalue>=0), convert it to the
    // corresponding 64-bit unsigned range conservatively.
    Interval left = *this;
    Interval right = x;
    if (!left.is_top() && left.lb() < 0) {
        left = left.zero_extend(64);
    }
    if (!right.is_top() && right.lb() < 0) {
        right = right.zero_extend(64);
    }
    assert(left.is_top() || left.lb() >= 0);
    assert(right.is_top() || right.lb() >= 0);

    if (left == Interval{0} || right == Interval{0}) {
        return Interval{0};
    }

    if (const auto right_singleton = right.singleton()) {
        if (const auto left_singleton = left.singleton()) {
            return Interval{*left_singleton & *right_singleton};
        }
        if (right_singleton == Number::max_uint(64)) {
            return left.truncate_to<uint64_t>();
        }
        if (right_singleton == Number::max_uint(32)) {
            return left.zero_extend(32);
        }
        if (right_singleton == Number::max_uint(16)) {
            return left.zero_extend(16);
        }
        if (right_singleton == Number::max_uint(8)) {
            return left.zero_extend(8);
        }
    }
    if (right.contains(std::numeric_limits<uint64_t>::max())) {
        return Interval{0, left.truncate_to<uint64_t>().ub()};
    } else if (!left.is_top() && !right.is_top()) {
        return Interval{0, std::min(left.ub(), right.ub())};
    } else if (!right.is_top()) {
        return Interval{0, right.ub()};
    } else if (!left.is_top()) {
        return Interval{0, left.ub()};
    } else {
        return top();
    }
}

Interval Interval::bitwise_or(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto left_op = singleton()) {
        if (const auto right_op = x.singleton()) {
            return Interval{*left_op | *right_op};
        }
    }
    if (lb() >= 0 && x.lb() >= 0) {
        if (const auto left_ub = ub().number()) {
            if (const auto right_ub = x.ub().number()) {
                // Zone closure can derive finite non-negative bounds above UINT64_MAX (up to 2^65),
                // whereas Number::fill_ones() requires a 64-bit value (bits <= 64). Falling back to
                // [0, +oo] is a sound over-approximation for non-negative operands.
                const Number max_ub = std::max(*left_ub, *right_ub);
                if (max_ub.fits<uint64_t>()) {
                    return Interval{0, max_ub.fill_ones()};
                }
            }
        }
        return Interval{0, PLUS_INFINITY};
    }
    return top();
}

Interval Interval::bitwise_xor(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto left_op = singleton()) {
        if (const auto right_op = x.singleton()) {
            return Interval{*left_op ^ *right_op};
        }
    }
    return bitwise_or(x);
}

Interval Interval::shl(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto shift = x.singleton()) {
        const Number k = *shift;
        if (k < 0) {
            return top();
        }
        // Number is a checked 128-bit integer, so only form bound * 2^k when it is known to fit: a shift count
        // below 64 and bounds that are 64-bit machine values. Callers mask the count, but a stored bound need not
        // be representable: zone closure can derive a finite one outside [INT64_MIN, UINT64_MAX].
        const auto is_machine_value = [](const Bound& bound) {
            return bound.is_infinite() || bound.number()->fits_cast_to<int64_t>();
        };
        if (k < 64 && is_machine_value(_lb) && is_machine_value(_ub)) {
            return this->operator*(Interval{Number{1} << k});
        }
    }
    return top();
}

Interval Interval::ashr(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto shift = x.singleton()) {
        const Number k = *shift;
        if (k < 0) {
            return top();
        }
        // Shift amount must fit Number::operator>> ([0, 127]); preserve the k < 127
        // ceiling so extreme shifts widen to top. Arithmetic right shift rounds toward
        // -infinity (x >> k = floor(x / 2^k)), which is monotone in x, so shifting the
        // finite endpoints directly is sound and exact (unlike operator/, which truncates
        // toward zero).
        if (k < 127) {
            const Bound lb = _lb.is_infinite() ? _lb : Bound{*_lb.number() >> k};
            const Bound ub = _ub.is_infinite() ? _ub : Bound{*_ub.number() >> k};
            return Interval{lb, ub};
        }
    }
    return top();
}

Interval Interval::lshr(const Interval& x) const {
    if (is_bottom() || x.is_bottom()) {
        return bottom();
    }
    if (const auto shift = x.singleton()) {
        if (*shift > 0 && *shift < 128 && lb() >= 0 && ub().is_finite()) {
            const auto [lb, ub] = this->pair_number();
            return Interval{lb >> *shift, ub >> *shift};
        }
    }
    return top();
}

Interval Interval::sign_extend(const int width) const {
    if (width <= 0) {
        CRAB_ERROR("Invalid width ", width);
    }
    if (is_bottom()) {
        return bottom();
    }

    const Interval full_range = signed_int(width);
    if (size() < full_range.size()) {
        if (Interval extended{_lb.sign_extend(width), _ub.sign_extend(width)}) {
            // If the sign–extended endpoints are in order, no wrap occurred.
            return extended;
        }
    }
    // [0b0111..., 0b1000...] is in the original range, so the result is [0b1000..., 0b0111...] which is the full range.
    return full_range;
}

Interval Interval::zero_extend(const int width) const {
    if (width <= 0) {
        CRAB_ERROR("Invalid width ", width);
    }
    if (is_bottom()) {
        return bottom();
    }

    const Interval full_range = unsigned_int(width);
    if (size() < full_range.size()) {
        if (Interval extended{_lb.zero_extend(width), _ub.zero_extend(width)}) {
            // If the sign–extended endpoints are in order, no wrap occurred.
            return extended;
        }
    }
    // [0b1111..., 0b0000...] is in the original range, so the result is [0b0000..., 0b1111...] which is the full
    return full_range;
}

} // namespace prevail
