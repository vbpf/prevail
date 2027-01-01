// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <cassert>
#include <optional>
#include <sstream>
#include <utility>

#include "arith/dsl_syntax.hpp"
#include "arith/linear_constraint.hpp"
#include "arith/variable.hpp"
#include "crab/finite_domain.hpp"
#include "crab/interval.hpp"
#include "crab/zone_domain.hpp"
#include "ir/syntax.hpp"

namespace prevail {

using Operand = FiniteDomain::Operand;

// ============================================================================
// The two views of a number
// ============================================================================

// How many different numbers fit into a register: the difference between the views of a negative number.
static const Number MODULUS = Number::max_uint(64) + 1;

// The registers that are not negative as a signed number, whose two views are the same number, and those that are.
static const Interval LOW_HALF = Interval::nonnegative(64);
static const Interval HIGH_HALF = Interval::unsigned_high(64);

static const Interval ANY_SIGNED = Interval::signed_int(64);
static const Interval ANY_UNSIGNED = Interval::unsigned_int(64);

static Interval shifted(const Interval& interval, const Number& n) { return interval + Interval{n}; }

namespace {
// The registers whose unsigned view is in some interval, as signed numbers.
struct SignedParts {
    Interval nonnegative;
    Interval negative;

    explicit SignedParts(const Interval& unsigned_interval)
        : nonnegative{unsigned_interval & LOW_HALF}, negative{shifted(unsigned_interval & HIGH_HALF, -MODULUS)} {}
};
} // namespace

static Variable svalue_of(const Variable uvalue) { return (*Location::of(uvalue))[DataKind::svalues]; }
static Variable uvalue_of(const Variable svalue) { return (*Location::of(svalue))[DataKind::uvalues]; }
static bool is_number(const Variable v) { return Location::kind_of(v) == DataKind::svalues; }

static bool mentions_unsigned(const LinearExpression& e) {
    return std::ranges::any_of(e.variable_terms(), [](const auto& term) { return is_unsigned(term.first); });
}

static LinearExpression in_signed_view(const Operand& operand) {
    return std::visit([](const auto& x) { return LinearExpression{x}; }, operand);
}

Interval FiniteDomain::signed_interval(const Operand& number, const int width) const {
    if (const auto* imm = std::get_if<int64_t>(&number)) {
        return Interval{*imm}.sign_extend(width);
    }
    const Variable svalue = std::get<Variable>(number);
    const Interval in_zone = dom.eval_interval(svalue);
    // Either view may tell more of the low half: [2^31 - 1, 2^31] is one interval of unsigned 32-bit numbers only.
    const Interval res = width == 64 ? in_zone & ANY_SIGNED
                                     : in_zone.sign_extend(width) & unsigned_interval(number, 64).sign_extend(width);
    // The closure of the zone may derive bounds that no register satisfies, in a state that is not known to be empty.
    return res.is_bottom() ? Interval::signed_int(width) : res;
}

Interval FiniteDomain::unsigned_interval(const Operand& number, const int width) const {
    if (const auto* imm = std::get_if<int64_t>(&number)) {
        return Interval{*imm}.zero_extend(width);
    }
    const Variable svalue = std::get<Variable>(number);
    const Interval in_zone = dom.eval_interval(svalue);
    const auto it = spanning_.find(svalue);
    const SignedParts parts{it == spanning_.end() ? ANY_UNSIGNED : it->second};
    Interval res = (parts.nonnegative & in_zone) | shifted(parts.negative & in_zone, MODULUS);
    if (width < 64) {
        res = res.zero_extend(width) & in_zone.zero_extend(width);
    }
    return res.is_bottom() ? Interval::unsigned_int(width) : res;
}

bool FiniteDomain::settle() {
    for (auto it = spanning_.begin(); it != spanning_.end();) {
        const auto [number, interval] = *it;
        const Interval in_zone = dom.eval_interval(number);
        const SignedParts parts{interval};
        const Interval nonnegative = parts.nonnegative & in_zone;
        const Interval negative = parts.negative & in_zone;
        if (!nonnegative.is_bottom() && !negative.is_bottom()) {
            if (interval == ANY_UNSIGNED) {
                it = spanning_.erase(it);
            } else {
                ++it;
            }
            continue;
        }
        spanning_.erase(it);
        const Interval rest = nonnegative | negative;
        if (rest.is_bottom() || !restrict_signed(number, rest)) {
            return false;
        }
        // The zone may have learned of other numbers too.
        it = spanning_.begin();
    }
    return true;
}

bool FiniteDomain::restrict_signed(const Variable number, const Interval& interval) {
    using namespace dsl_syntax;
    if (interval.is_bottom()) {
        return false;
    }
    // The zone does not hold the bounds of the type, which are true of every number. If it did for some numbers, a
    // widening would find this bound in one state and not in the next, and never end.
    const Interval before = dom.eval_interval(number);
    if (before.lb() < interval.lb() && ANY_SIGNED.lb() < interval.lb() &&
        !dom.add_constraint(number >= *interval.lb().number())) {
        return false;
    }
    if (interval.ub() < before.ub() && interval.ub() < ANY_SIGNED.ub() &&
        !dom.add_constraint(number <= *interval.ub().number())) {
        return false;
    }
    return true;
}

bool FiniteDomain::restrict_unsigned(const Variable number, const Interval& interval) {
    if (unsigned_interval(number) <= interval) {
        return true;
    }
    const auto [it, _] = spanning_.try_emplace(number, ANY_UNSIGNED);
    it->second = it->second & interval;
    if (it->second.is_bottom()) {
        return false;
    }
    return settle();
}

std::optional<LinearExpression> FiniteDomain::in_signed_view(const LinearExpression& e) const {
    LinearExpression res{e.constant_term()};
    LinearExpression unknown{0};
    for (const auto& [variable, coefficient] : e.variable_terms()) {
        if (!is_unsigned(variable)) {
            res = res.plus(LinearExpression{coefficient, variable});
            continue;
        }
        const Variable svalue = svalue_of(variable);
        const LinearExpression term{coefficient, svalue};
        const Interval interval = unsigned_interval(svalue);
        if (interval <= LOW_HALF) {
            res = res.plus(term);
        } else if (interval <= HIGH_HALF) {
            res = res.plus(term).plus(coefficient * MODULUS);
        } else {
            unknown = unknown.plus(term);
        }
    }
    // Two numbers that are equal as signed ones are equal as unsigned ones, so their difference is 0 in both views.
    if (unknown.is_constant()) {
        return res;
    }
    if (unknown.variable_terms().size() == 2 && dom.eval_interval(unknown) == Interval{0}) {
        return res;
    }
    return {};
}

std::vector<Variable> FiniteDomain::numbers() const {
    std::vector<Variable> res = dom.variables();
    std::erase_if(res, [](const Variable v) { return !is_number(v); });
    for (const Variable number : spanning_ | std::views::keys) {
        const auto it = std::lower_bound(res.begin(), res.end(), number);
        if (it == res.end() || *it != number) {
            res.insert(it, number);
        }
    }
    return res;
}

// ============================================================================
// Lattice
// ============================================================================

bool FiniteDomain::operator<=(const FiniteDomain& o) const {
    return dom <= o.dom && std::ranges::all_of(o.spanning_, [&](const auto& entry) {
               return unsigned_interval(entry.first) <= entry.second;
           });
}

FiniteDomain FiniteDomain::operator|(const FiniteDomain& o) const {
    std::map<Variable, Interval> spanning;
    // A number may be negative in one operand only: 1 and -1 are joined to [-1, 1], and to "not zero".
    for (const Variable number : numbers()) {
        const Interval left = dom.eval_interval(number);
        const Interval right = o.dom.eval_interval(number);
        if ((left.lb() >= Number{0} && right.lb() >= Number{0}) || (left.ub() < Number{0} && right.ub() < Number{0})) {
            continue;
        }
        const Interval joined = unsigned_interval(number) | o.unsigned_interval(number);
        if (joined != ANY_UNSIGNED) {
            spanning.emplace(number, joined);
        }
    }
    FiniteDomain res{dom | o.dom, std::move(spanning)};
    [[maybe_unused]]
    const bool nonempty = res.settle();
    assert(nonempty);
    return res;
}

FiniteDomain FiniteDomain::widen(const FiniteDomain& o) const {
    // Widen each unsigned interval to the bounds of its type. `settle` moves the result into the zone if it is on one
    // side of 2^63, and this must not restore, time and again, what the zone gives up.
    //
    // It does so at most once for each number. If the widened interval is on one side, so are both operands, and then
    // their zones hold all their bounds. The zone thus keeps those that are stable, and `settle` has nothing to add but
    // that a number whose lower bound decreased is still not negative. From then on this is a stable bound as well.
    std::map<Variable, Interval> spanning;
    for (const Variable number : numbers()) {
        const Interval before = unsigned_interval(number);
        const Interval after = o.unsigned_interval(number);
        const Interval widened{after.lb() < before.lb() ? ANY_UNSIGNED.lb() : before.lb(),
                               before.ub() < after.ub() ? ANY_UNSIGNED.ub() : before.ub()};
        if (widened != ANY_UNSIGNED) {
            spanning.emplace(number, widened);
        }
    }
    FiniteDomain res{dom.widen(o.dom), std::move(spanning)};
    [[maybe_unused]]
    const bool nonempty = res.settle();
    assert(nonempty);
    return res;
}

std::optional<FiniteDomain> FiniteDomain::meet(const FiniteDomain& o) const {
    auto zone = dom.meet(o.dom);
    if (!zone) {
        return {};
    }
    FiniteDomain res{std::move(*zone), std::map{spanning_}};
    for (const auto& [number, interval] : o.spanning_) {
        if (!res.restrict_unsigned(number, interval)) {
            return {};
        }
    }
    if (!res.settle()) {
        return {};
    }
    return res;
}

std::optional<FiniteDomain> FiniteDomain::narrow(const FiniteDomain& o) const {
    // A bound that is not one of the type stays, so each changes at most once.
    std::map<Variable, Interval> spanning = spanning_;
    for (const auto& [number, interval] : o.spanning_) {
        const Interval before = unsigned_interval(number);
        spanning.insert_or_assign(number, Interval{before.lb() == ANY_UNSIGNED.lb() ? interval.lb() : before.lb(),
                                                   before.ub() == ANY_UNSIGNED.ub() ? interval.ub() : before.ub()});
    }
    FiniteDomain res{dom.narrow(o.dom), std::move(spanning)};
    if (!res.settle()) {
        return {};
    }
    return res;
}

// ============================================================================
// Queries
// ============================================================================

Interval FiniteDomain::eval_interval(const Variable v) const {
    return is_unsigned(v) ? unsigned_interval(svalue_of(v)) : dom.eval_interval(v);
}

Interval FiniteDomain::eval_interval(const LinearExpression& e) const {
    if (!mentions_unsigned(e)) {
        return dom.eval_interval(e);
    }
    if (const auto in_zone = in_signed_view(e)) {
        return dom.eval_interval(*in_zone);
    }
    Interval res{e.constant_term()};
    for (const auto& [variable, coefficient] : e.variable_terms()) {
        res += Interval{coefficient} * eval_interval(variable);
    }
    return res;
}

bool FiniteDomain::is_for_zone(const LinearExpression& e) const {
    return std::ranges::none_of(e.variable_terms(), [&](const auto& term) {
        return is_unsigned(term.first) || spanning_.contains(term.first);
    });
}

bool FiniteDomain::intersect(const LinearConstraint& cst) const {
    return is_for_zone(cst.expression()) ? dom.intersect(cst) : FiniteDomain(*this).add_constraint(cst);
}

bool FiniteDomain::entail(const LinearConstraint& cst) const {
    if (is_for_zone(cst.expression())) {
        return dom.entail(cst);
    }
    if (cst.kind() == ConstraintKind::EQUALS_ZERO) {
        return eval_interval(cst.expression()) == Interval{0};
    }
    return !intersect(cst.negate());
}

// ============================================================================
// Assumptions
// ============================================================================

bool FiniteDomain::add_constraint(const LinearConstraint& cst) {
    using namespace dsl_syntax;
    const LinearExpression& e = cst.expression();
    if (!mentions_unsigned(e)) {
        return dom.add_constraint(cst) && settle();
    }
    if (const auto in_zone = in_signed_view(e)) {
        return dom.add_constraint(LinearConstraint(*in_zone, cst.kind())) && settle();
    }
    if (cst.kind() == ConstraintKind::EQUALS_ZERO && e.constant_term() == 0 && e.variable_terms().size() == 2) {
        const auto [x, m] = *e.variable_terms().begin();
        const auto [y, n] = *e.variable_terms().rbegin();
        if (m == -n && (is_unsigned(x) || is_number(x)) && (is_unsigned(y) || is_number(y))) {
            // One number is equal to another. If one of them is taken as signed, neither is negative.
            const Variable a = is_unsigned(x) ? svalue_of(x) : x;
            const Variable b = is_unsigned(y) ? svalue_of(y) : y;
            if (!(is_unsigned(x) && is_unsigned(y)) && !dom.add_constraint(a >= 0)) {
                return false;
            }
            return a == b ? settle() : assume_equal(a, b);
        }
    }
    // Give each unsigned number the interval that the rest of the constraint leaves to it.
    for (const auto& [variable, coefficient] : e.variable_terms()) {
        if (!is_unsigned(variable) || (coefficient != 1 && coefficient != -1)) {
            continue;
        }
        const Interval rest = eval_interval(e.subtract(LinearExpression{coefficient, variable}));
        Interval left = ANY_UNSIGNED;
        switch (cst.kind()) {
        case ConstraintKind::EQUALS_ZERO: left = coefficient == 1 ? -rest : rest; break;
        case ConstraintKind::LESS_THAN_OR_EQUALS_ZERO:
        case ConstraintKind::LESS_THAN_ZERO: {
            const Bound strict{cst.kind() == ConstraintKind::LESS_THAN_ZERO ? 1 : 0};
            left = coefficient == 1 ? Interval{MINUS_INFINITY, -rest.lb() - strict}
                                    : Interval{rest.lb() + strict, PLUS_INFINITY};
            break;
        }
        case ConstraintKind::NOT_ZERO:
            if (const auto n = (coefficient == 1 ? -rest : rest).singleton()) {
                const Interval interval = eval_interval(variable);
                left = Interval{interval.lb() == Bound{*n} ? interval.lb() + Bound{1} : interval.lb(),
                                interval.ub() == Bound{*n} ? interval.ub() - Bound{1} : interval.ub()};
            }
            break;
        }
        if (!restrict_unsigned(svalue_of(variable), left)) {
            return false;
        }
    }
    // Now it may be known on which side of 2^63 they are, and then they can be related.
    if (const auto in_zone = in_signed_view(e)) {
        return dom.add_constraint(LinearConstraint(*in_zone, cst.kind())) && settle();
    }
    return true;
}

bool FiniteDomain::assume_equal(const Variable left, const Operand& right) {
    using namespace dsl_syntax;
    if (!dom.add_constraint(LinearExpression{left} == prevail::in_signed_view(right))) {
        return false;
    }
    if (const auto* variable = std::get_if<Variable>(&right)) {
        const Interval both = unsigned_interval(left) & unsigned_interval(*variable);
        return restrict_unsigned(left, both) && restrict_unsigned(*variable, both);
    }
    return settle();
}

bool FiniteDomain::assume_not_equal(const Variable left, const Operand& right) {
    using namespace dsl_syntax;
    // In an interval, one number can be left out only at an end. That of the unsigned view may be another one: that a
    // number is not 0 says nothing of its signed interval, unless this starts or ends there.
    const auto leave_out = [&](const Variable number, const std::optional<Number>& n) {
        const Interval before = unsigned_interval(number);
        if (n && before.lb() == Bound{*n}) {
            return restrict_unsigned(number, Interval{*n + 1, ANY_UNSIGNED.ub()});
        }
        if (n && before.ub() == Bound{*n}) {
            return restrict_unsigned(number, Interval{ANY_UNSIGNED.lb(), *n - 1});
        }
        return true;
    };
    if (!dom.add_constraint(LinearExpression{left} != prevail::in_signed_view(right)) ||
        !leave_out(left, unsigned_interval(right).singleton())) {
        return false;
    }
    if (const auto* variable = std::get_if<Variable>(&right);
        variable && !leave_out(*variable, unsigned_interval(left).singleton())) {
        return false;
    }
    return settle();
}

bool FiniteDomain::assume_signed_less(const Operand& a, const Operand& b, const bool strict) {
    using namespace dsl_syntax;
    const LinearExpression left = prevail::in_signed_view(a);
    const LinearExpression right = prevail::in_signed_view(b);
    return dom.add_constraint(strict ? left < right : left <= right) && settle();
}

bool FiniteDomain::assume_unsigned_less(const Operand& a, const Operand& b, const bool strict) {
    // Each operand bounds the interval of the other one.
    const Bound gap{strict ? 1 : 0};
    const Interval below{ANY_UNSIGNED.lb(), unsigned_interval(b).ub() - gap};
    const Interval above{unsigned_interval(a).lb() + gap, ANY_UNSIGNED.ub()};
    if ((unsigned_interval(a) & below).is_bottom() || (unsigned_interval(b) & above).is_bottom()) {
        return false;
    }
    if (const auto* variable = std::get_if<Variable>(&a); variable && !restrict_unsigned(*variable, below)) {
        return false;
    }
    if (const auto* variable = std::get_if<Variable>(&b); variable && !restrict_unsigned(*variable, above)) {
        return false;
    }
    // On either side of 2^63 the order of the signed numbers is the same.
    const Interval both = unsigned_interval(a) | unsigned_interval(b);
    if (both <= LOW_HALF || both <= HIGH_HALF) {
        return assume_signed_less(a, b, strict);
    }
    return !strict || dom.eval_interval(prevail::in_signed_view(a).subtract(prevail::in_signed_view(b))) != Interval{0};
}

bool FiniteDomain::assume_bits(const Condition::Op op, const Variable left, const Operand& right,
                               const int width) const {
    const auto a = unsigned_interval(left, width).singleton();
    const auto b = unsigned_interval(right, width).singleton();
    if (!a || !b) {
        return true;
    }
    const bool any = (a->cast_to<uint64_t>() & b->cast_to<uint64_t>()) != 0;
    return any == (op == Condition::Op::SET);
}

bool FiniteDomain::assume(const Condition::Op op, const bool is64, const Variable left, const Operand& right) {
    using Op = Condition::Op;
    if (op == Op::SET || op == Op::NSET) {
        return assume_bits(op, left, right, is64 ? 64 : 32);
    }
    if (!is64) {
        return assume_low_half(op, left, right);
    }
    switch (op) {
    case Op::EQ: return assume_equal(left, right);
    case Op::NE: return assume_not_equal(left, right);
    case Op::LT:
    case Op::LE: return assume_unsigned_less(left, right, op == Op::LT);
    case Op::GT:
    case Op::GE: return assume_unsigned_less(right, left, op == Op::GT);
    case Op::SLT:
    case Op::SLE: return assume_signed_less(left, right, op == Op::SLT);
    case Op::SGT:
    case Op::SGE: return assume_signed_less(right, left, op == Op::SGT);
    case Op::SET:
    case Op::NSET: break;
    }
    std::unreachable();
}

// The numbers of `interval` that are `n` modulo 2^32, or bottom if there is none. The interval is finite.
static Interval numbers_with_low_half(const Interval& interval, const Number& n) {
    const auto [lb, ub] = interval.pair_number();
    return Interval{lb + (n - lb).zero_extend(32), ub - (ub - n).zero_extend(32)};
}

bool FiniteDomain::assume_low_half(const Condition::Op op, const Variable left, const Operand& right) {
    using Op = Condition::Op;
    const bool is_signed = op == Op::SLT || op == Op::SLE || op == Op::SGT || op == Op::SGE;

    // The comparison of the low halves is the one of the registers, if both are zero-extended or both sign-extended
    // from 32 bits. An immediate is what we need it to be. The first does not hold for a signed comparison, unless
    // both numbers are on the same side of 2^31.
    const Interval zero_extended =
        unsigned_interval(left) |
        (std::holds_alternative<Variable>(right) ? unsigned_interval(right) : unsigned_interval(right, 32));
    if (is_signed ? zero_extended <= Interval::nonnegative(32) || zero_extended <= Interval::unsigned_high(32)
                  : zero_extended <= Interval::unsigned_int(32)) {
        if (const auto* imm = std::get_if<int64_t>(&right)) {
            return assume(op, true, left, static_cast<int64_t>(gsl::narrow_cast<uint32_t>(*imm)));
        }
        return assume(op, true, left, right);
    }
    if ((signed_interval(left) | signed_interval(right)) <= Interval::signed_int(32)) {
        return assume(op, true, left, right);
    }

    // Otherwise compare the intervals of the low halves.
    const auto view = [&](const Operand& operand) {
        return is_signed ? signed_interval(operand, 32) : unsigned_interval(operand, 32);
    };
    const Interval a = view(left);
    const Interval b = view(right);
    switch (op) {
    case Op::EQ:
        if ((a & b).is_bottom() || (signed_interval(left, 32) & signed_interval(right, 32)).is_bottom()) {
            return false;
        }
        if (const auto n = b.singleton()) {
            return restrict_signed(left, numbers_with_low_half(signed_interval(left), *n)) && settle();
        }
        return true;
    case Op::NE: return !(a.is_singleton() && a == b);
    case Op::LT:
    case Op::SLT: return a.lb() < b.ub();
    case Op::LE:
    case Op::SLE: return a.lb() <= b.ub();
    case Op::GT:
    case Op::SGT: return b.lb() < a.ub();
    case Op::GE:
    case Op::SGE: return b.lb() <= a.ub();
    case Op::SET:
    case Op::NSET: break;
    }
    std::unreachable();
}

// ============================================================================
// Changes
// ============================================================================

void FiniteDomain::havoc(const Variable x) {
    if (!is_unsigned(x)) {
        dom.havoc(x);
        spanning_.erase(x);
    }
}

bool FiniteDomain::project_out(const std::vector<Variable>& xs) {
    // Where the zone has all that is known of a variable, it can be projected out exactly. This leaves the variables
    // with a range in `spanning_`. Such a range is not convex as a signed number, but it says nothing of the variables
    // that stay unless something relates them to it, directly by now.
    std::vector<Variable> spanning;
    for (const Variable x : xs) {
        if (spanning_.contains(x)) {
            spanning.push_back(x);
        } else if (!is_unsigned(x)) {
            dom.project_out(x);
        }
    }
    const bool exact = std::ranges::all_of(spanning, [&](const Variable x) {
        return std::ranges::all_of(dom.related_to(x),
                                   [&](const Variable y) { return std::ranges::find(spanning, y) != spanning.end(); });
    });
    for (const Variable x : spanning) {
        havoc(x);
    }
    return exact;
}

void FiniteDomain::assign(const Variable x, const LinearExpression& e) {
    assert(!is_unsigned(x));
    const auto in_zone = in_signed_view(e);
    if (!in_zone) {
        set(x, eval_interval(e));
        return;
    }
    // A copy of a number has the same unsigned view.
    std::optional<Interval> copied;
    if (is_number(x) && in_zone->constant_term() == 0 && in_zone->variable_terms().size() == 1) {
        const auto& [y, coefficient] = *in_zone->variable_terms().begin();
        if (const auto it = spanning_.find(y); coefficient == 1 && it != spanning_.end()) {
            copied = it->second;
        }
    }
    dom.assign(x, *in_zone);
    spanning_.erase(x);
    if (copied) {
        spanning_.emplace(x, *copied);
    }
}

void FiniteDomain::set(const Variable x, const Interval& interval) {
    if (is_unsigned(x)) {
        // The two views may each allow some numbers, and no number in common.
        if (FiniteDomain restricted = *this; restricted.restrict_unsigned(svalue_of(x), interval)) {
            *this = std::move(restricted);
        }
        return;
    }
    dom.set(x, interval);
    spanning_.erase(x);
}

void FiniteDomain::rename(const std::vector<std::pair<Variable, Variable>>& renaming) {
    std::vector<std::pair<Variable, Variable>> in_zone;
    std::map<Variable, Interval> renamed;
    for (const auto& [from, to] : renaming) {
        if (is_unsigned(from)) {
            continue;
        }
        in_zone.emplace_back(from, to);
        if (auto entry = spanning_.extract(from)) {
            renamed.emplace(to, entry.mapped());
        }
    }
    dom.rename(in_zone);
    spanning_.merge(renamed);
}

void FiniteDomain::assign_number(const Variable number, const Number& n) { set(number, Interval{n.sign_extend(64)}); }

void FiniteDomain::set_result(const Variable dst, const Interval& a, const Interval& b, const int width) {
    // Both intervals describe the result, so their intersection does. It is not empty, unless the state is.
    const auto meet_or_first = [](const Interval& x, const Interval& y) {
        const Interval both = x & y;
        return both.is_bottom() ? x : both;
    };
    const Interval unsigned_result = meet_or_first(a.zero_extend(width), b.zero_extend(width));
    if (width < 64) {
        set(dst, unsigned_result);
        return;
    }
    const Interval signed_result = meet_or_first(a.sign_extend(64), b.sign_extend(64));
    if (signed_result == ANY_SIGNED) {
        havoc(dst);
    } else {
        set(dst, signed_result);
    }
    restrict_unsigned(dst, unsigned_result);
}

void FiniteDomain::wrap(const Variable dst, const Interval& b, const int width) {
    const Interval a = dom.eval_interval(dst);
    spanning_.erase(dst);
    if (!(a <= (width == 64 ? ANY_SIGNED : Interval::unsigned_int(width)))) {
        set_result(dst, a, b, width);
    } else if (width == 64) {
        // Nothing is cut off, so what relates the result to other variables is still true.
        restrict_unsigned(dst, b.zero_extend(64));
    }
}

void FiniteDomain::truncate(const Variable number, const int width) {
    const Interval interval = unsigned_interval(number);
    if (!(interval <= Interval::unsigned_int(width))) {
        set_result(number, unsigned_interval(number, width), width);
    }
}

void FiniteDomain::assign_difference(const Variable dst, const Variable a, const Variable b, const int width) {
    using namespace dsl_syntax;
    dom.assign(dst, a - b);
    wrap(dst, dom.eval_interval(dst), width);
}

void FiniteDomain::negate(const Variable number, const int width) {
    set_result(number, -signed_interval(number, width), -unsigned_interval(number, width), width);
}

void FiniteDomain::apply(const Bin::Op op, const Variable dst, const Operand& src, const int width) {
    using Op = Bin::Op;
    // The operands, as an instruction of this width reads them.
    const auto signed_operands = [&] { return std::pair{signed_interval(dst, width), signed_interval(src, width)}; };
    const auto unsigned_operands = [&] {
        return std::pair{unsigned_interval(dst, width), unsigned_interval(src, width)};
    };
    // Only the low bits of a shift count are read.
    const auto shift_count = [&] { return unsigned_interval(src, width).bitwise_and(Interval{width - 1}); };
    switch (op) {
    case Op::ADD:
    case Op::SUB: {
        // The sum of any two integers that are equal to the operands modulo 2^width is equal to the result.
        const auto [a, b] = unsigned_operands();
        const LinearExpression left{dst};
        const LinearExpression right = prevail::in_signed_view(src);
        dom.assign(dst, op == Op::ADD ? left.plus(right) : left.subtract(right));
        wrap(dst, op == Op::ADD ? a + b : a - b, width);
        return;
    }
    case Op::MUL: {
        const auto [a, b] = signed_operands();
        set_result(dst, a * b, width);
        return;
    }
    case Op::UDIV: {
        const auto [a, b] = unsigned_operands();
        set_result(dst, a.udiv(b), width);
        return;
    }
    case Op::UMOD: {
        const auto [a, b] = unsigned_operands();
        set_result(dst, a.urem(b), width);
        return;
    }
    case Op::SDIV: {
        const auto [a, b] = signed_operands();
        set_result(dst, a.sdiv(b), width);
        return;
    }
    case Op::SMOD: {
        const auto [a, b] = signed_operands();
        set_result(dst, a.srem(b), width);
        return;
    }
    case Op::OR: {
        const auto [a, b] = unsigned_operands();
        set_result(dst, a.bitwise_or(b), width);
        return;
    }
    case Op::AND: {
        const auto [a, b] = unsigned_operands();
        if (const auto mask = b.singleton(); mask && *mask == mask->fill_ones() && a <= Interval{0, *mask}) {
            // All the bits that may be set are kept. If the upper half is cleared, that is all that happens.
            truncate(dst, width);
            return;
        }
        set_result(dst, a.bitwise_and(b), width);
        return;
    }
    case Op::XOR: {
        const auto [a, b] = unsigned_operands();
        set_result(dst, a.bitwise_xor(b), width);
        return;
    }
    case Op::LSH: {
        const Interval count = shift_count();
        const Interval a = unsigned_interval(dst, width);
        const auto n = count.singleton();
        if (!n) {
            set_result(dst, Interval::unsigned_int(width), width);
            return;
        }
        // The bits that stay. If the ones that are shifted out may differ, these can be anything.
        const Number stay = Number::max_uint(width - n->narrow<int>()) + 1;
        const auto [lb, ub] = a.pair_number();
        const Interval kept = lb / stay == ub / stay ? Interval{lb % stay, ub % stay} : Interval{0, stay - 1};
        set_result(dst, kept.shl(count), width);
        return;
    }
    case Op::RSH: {
        const auto [lb, ub] = unsigned_interval(dst, width).pair_number();
        const auto [least, most] = shift_count().pair<int>();
        set_result(dst, Interval{lb >> most, ub >> least}, width);
        return;
    }
    case Op::ARSH: {
        const auto [lb, ub] = signed_interval(dst, width).pair_number();
        const auto [least, most] = shift_count().pair<int>();
        // A shift moves a number towards 0, or -1 if it is negative.
        set_result(dst, Interval{std::min(lb >> least, lb >> most), std::max(ub >> least, ub >> most)}, width);
        return;
    }
    case Op::MOVSX8:
    case Op::MOVSX16:
    case Op::MOVSX32: {
        const int source_width = op == Op::MOVSX8 ? 8 : op == Op::MOVSX16 ? 16 : 32;
        if (const auto* number = std::get_if<Variable>(&src);
            number && width == 64 && signed_interval(src) <= Interval::signed_int(source_width)) {
            assign(dst, *number);
            return;
        }
        set_result(dst, signed_interval(src, source_width), width);
        return;
    }
    case Op::MOV: break;
    }
    CRAB_ERROR("Not an operation on two numbers");
}

// ============================================================================
// Printing
// ============================================================================

StringInvariant FiniteDomain::to_set() const {
    const std::map<Variable, Variable> representatives = dom.representatives();
    std::set<std::string> result;
    for (const Variable number : numbers()) {
        const auto it = representatives.find(number);
        const Variable representative = it == representatives.end() ? number : it->second;
        const Interval interval = unsigned_interval(number);
        std::stringstream s;
        s << uvalue_of(number) << "=";
        if (interval.is_singleton()) {
            s << interval.lb();
        } else if (interval <= LOW_HALF) {
            s << representative;
        } else if (is_number(representative) && representative != number) {
            // The same number, so the same unsigned one.
            s << uvalue_of(representative);
        } else if (interval <= HIGH_HALF) {
            s << interval;
        } else if (interval != ANY_UNSIGNED) {
            // The upper bound of the type says nothing.
            s << Interval{interval.lb(), interval.ub() == ANY_UNSIGNED.ub() ? PLUS_INFINITY : interval.ub()};
        } else {
            continue;
        }
        result.insert(s.str());
    }
    return dom.to_set() + StringInvariant{std::move(result)};
}

} // namespace prevail
