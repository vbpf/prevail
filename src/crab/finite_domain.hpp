// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include "arith/linear_constraint.hpp"
#include "arith/variable.hpp"
#include "crab/interval.hpp"
#include "crab/var_registry.hpp"
#include "crab/zone_domain.hpp"
#include "ir/syntax.hpp"
#include "string_constraints.hpp"

namespace prevail {

/// The numeric state: ZoneDomain, with the numbers of the machine.
///
/// A register or a stack cell that holds a number holds 64 bits. They are one signed number, the `svalue`, and one
/// unsigned number, the `uvalue`, and each tells the other: they are equal if the signed one is not negative, and
/// differ by 2^64 if it is. So the zone has a variable for the signed number only, and the unsigned one is a view of
/// it. What a zone can say about the unsigned number, it says about the signed one:
///
///     uvalue = svalue         is  0 <= svalue
///     a.uvalue = b.uvalue     is  a.svalue = b.svalue
///     5 <= uvalue <= 9        is  5 <= svalue <= 9
///     2^64 - 9 <= uvalue      is  -9 <= svalue <= -1
///
/// What is left are the intervals of unsigned numbers that contain both 2^63 - 1 and 2^63, such as that of any number
/// but zero, 1 <= uvalue. For the signed number this is a hole, which the zone cannot express. `spanning_` holds these
/// intervals. How two unsigned numbers are related is not kept, unless both are known to be on the same side of 2^63,
/// where it is the relation of the signed ones.
///
/// The functions that take a Variable for a number take its svalue. The uvalue is for constraints and queries.
class FiniteDomain {
    ZoneDomain dom;

    /// For the svalue of a number: an interval that contains the uvalue, and both 2^63 - 1 and 2^63. The signed
    /// interval in the zone overlaps both of its halves; `settle` establishes this.
    std::map<Variable, Interval> spanning_;

    FiniteDomain(ZoneDomain&& dom, std::map<Variable, Interval>&& spanning)
        : dom{std::move(dom)}, spanning_{std::move(spanning)} {}

  public:
    /// The second operand of an instruction: the svalue of a number, or an immediate, which is sign-extended.
    using Operand = std::variant<Variable, int64_t>;

    explicit FiniteDomain() = default;

    void set_to_top() { *this = FiniteDomain{}; }

    static FiniteDomain top() { return FiniteDomain{}; }

    [[nodiscard]]
    bool is_top() const {
        return dom.is_top() && spanning_.empty();
    }

    // ------------------------------------------------------------------------
    // Lattice
    // ------------------------------------------------------------------------

    bool operator<=(const FiniteDomain& o) const;

    void operator|=(const FiniteDomain& o) { *this = *this | o; }

    FiniteDomain operator|(const FiniteDomain& o) const;

    [[nodiscard]]
    FiniteDomain widen(const FiniteDomain& o) const;

    [[nodiscard]]
    std::optional<FiniteDomain> meet(const FiniteDomain& o) const;

    [[nodiscard]]
    std::optional<FiniteDomain> narrow(const FiniteDomain& o) const;

    // ------------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------------

    [[nodiscard]]
    Interval eval_interval(Variable v) const;

    [[nodiscard]]
    Interval eval_interval(const LinearExpression& e) const;

    /// The low `width` bits of a number, as a signed or as an unsigned number.
    [[nodiscard]]
    Interval signed_interval(const Operand& number, int width = 64) const;

    [[nodiscard]]
    Interval unsigned_interval(const Operand& number, int width = 64) const;

    /// Return true if some state satisfies `cst`.
    [[nodiscard]]
    bool intersect(const LinearConstraint& cst) const;

    /// Return true if every state satisfies `cst`.
    [[nodiscard]]
    bool entail(const LinearConstraint& cst) const;

    // ------------------------------------------------------------------------
    // Assumptions. Each returns false if no state is left.
    // ------------------------------------------------------------------------

    bool add_constraint(const LinearConstraint& cst);

    /// Keep the states in which `left op right` holds, of the 64 bits of the numbers or of the low 32.
    bool assume(Condition::Op op, bool is64, Variable left, const Operand& right);

    // ------------------------------------------------------------------------
    // Changes
    // ------------------------------------------------------------------------

    /// Forget everything we know about the value of a variable. The uvalue has nothing of its own to forget: it goes
    /// with the svalue.
    void havoc(Variable x);

    /// Forget `xs`, but keep everything that they imply about the other variables (see ZoneDomain::project_out).
    /// Returns false if something may be lost. This is so where a range such as "x is not 0", which is not one interval
    /// of signed numbers, belongs to a number that is related to a variable that stays: what follows for that variable
    /// need not be an interval in either view.
    [[nodiscard]]
    bool project_out(const std::vector<Variable>& xs);

    /// Let `x`, which is not a uvalue, be the value of `e`.
    void assign(Variable x, const LinearExpression& e);

    /// Let `x` be anything in `interval`. The uvalue is not free once the svalue is set: setting it as well restricts
    /// the number, unless no number would be left. Then it has no effect.
    void set(Variable x, const Interval& interval);

    void rename(const std::vector<std::pair<Variable, Variable>>& renaming);

    /// Let `number` be `n` modulo 2^64.
    void assign_number(Variable number, const Number& n);

    /// Keep the low `width` bits of `number`, zero-extended.
    void truncate(Variable number, int width);

    /// Let `dst` be the low `width` bits of `a - b`, zero-extended. These are any variables.
    void assign_difference(Variable dst, Variable a, Variable b, int width);

    /// dst op= src, of the low `width` bits of the numbers, 32 or 64. The result is zero-extended. For a sign
    /// extension it is dst = src, with the low bits of `src` that `op` takes.
    void apply(Bin::Op op, Variable dst, const Operand& src, int width);

    void negate(Variable number, int width);

    // ------------------------------------------------------------------------

    /// The number of vertices and edges of the zone.
    [[nodiscard]]
    std::pair<std::size_t, std::size_t> size() const {
        return dom.size();
    }

    [[nodiscard]]
    StringInvariant to_set() const;

    friend std::ostream& operator<<(std::ostream& o, const FiniteDomain& dom) { return o << dom.to_set(); }

    static void clear_thread_local_state() { ZoneDomain::clear_thread_local_state(); }

  private:
    /// The svalues of the numbers of which something may be known.
    [[nodiscard]]
    std::vector<Variable> numbers() const;

    /// Establish what `spanning_` says of its intervals: move those that the zone can express into the zone.
    bool settle();

    bool restrict_signed(Variable number, const Interval& interval);
    bool restrict_unsigned(Variable number, const Interval& interval);

    /// Whether the zone has all that is known of the variables of `e`.
    [[nodiscard]]
    bool is_for_zone(const LinearExpression& e) const;

    /// `e` without uvalues, if it is known for each of them on which side of 2^63 it is.
    [[nodiscard]]
    std::optional<LinearExpression> in_signed_view(const LinearExpression& e) const;

    /// Let `dst` hold the low `width` bits of a number, zero-extended. Each of the intervals has an integer that is
    /// equal to the number modulo 2^width.
    void set_result(Variable dst, const Interval& a, const Interval& b, int width);
    void set_result(const Variable dst, const Interval& a, const int width) { set_result(dst, a, a, width); }

    /// `dst` was assigned an integer that need not fit into a register, and is equal modulo 2^width to one in `b`.
    /// Let it hold the low `width` bits.
    void wrap(Variable dst, const Interval& b, int width);

    bool assume_equal(Variable left, const Operand& right);
    bool assume_not_equal(Variable left, const Operand& right);
    bool assume_signed_less(const Operand& a, const Operand& b, bool strict);
    bool assume_unsigned_less(const Operand& a, const Operand& b, bool strict);
    bool assume_bits(Condition::Op op, Variable left, const Operand& right, int width) const;
    bool assume_low_half(Condition::Op op, Variable left, const Operand& right);
};

} // namespace prevail
