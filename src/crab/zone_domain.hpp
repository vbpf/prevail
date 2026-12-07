// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: Apache-2.0
/*******************************************************************************
 *
 * Difference Bound Matrix domain based on the paper "Exploiting
 * Sparsity in Difference-Bound Matrices" by Gange, Navas, Schachte,
 * Sondergaard, and Stuckey published in SAS'16.

 * A re-engineered implementation of the Difference Bound Matrix
 * domain, which maintains bounds and relations separately.
 *
 * Closure operations based on the paper "Fast and Flexible Difference
 * Constraint Propagation for DPLL(T)" by Cotton and Maler.
 *
 * Author: Graeme Gange (gkgange@unimelb.edu.au)
 *
 * Contributors: Jorge A. Navas (jorge.navas@sri.com)
 ******************************************************************************/

#pragma once

#include <memory>
#include <optional>
#include <utility>

#include <boost/container/flat_map.hpp>

#include "arith/linear_constraint.hpp"
#include "arith/num_big.hpp"
#include "arith/variable.hpp"
#include "crab/interval.hpp"
#include "crab/splitdbm/split_dbm.hpp"
#include "string_constraints.hpp"

namespace prevail {

enum class ArithBinOp { ADD, SUB, MUL };

class ZoneDomain final {
    friend ZoneDomain do_join(const ZoneDomain&, const ZoneDomain&);

  public:
    using Graph = splitdbm::AdaptGraph;
    using VertMap = boost::container::flat_map<Variable, splitdbm::VertId>;

  private:
    using VariableVector = std::vector<Variable>;

    using RevMap = std::vector<std::optional<Variable>>;
    // < <x, y>, k> == x - y <= k.
    using diffcst_t = std::pair<std::pair<Variable, Variable>, splitdbm::Weight>;
    friend class VertSetWrap;

    std::unique_ptr<splitdbm::SplitDBM> core_;

    VertMap vert_map_; // Mapping from variables to vertices
    RevMap rev_map_;

    splitdbm::VertId get_vert(Variable v);
    // Evaluate the potential value of a variable.
    [[nodiscard]]
    splitdbm::Weight pot_value(Variable v) const;

    // Evaluate an expression under the chosen potentials
    [[nodiscard]]
    splitdbm::Weight eval_expression(const LinearExpression& e) const;

    [[nodiscard]]
    Interval compute_residual(const LinearExpression& e, Variable pivot) const;

    /**
     *  Turn an assignment into a set of difference constraints.
     *
     *  Given v := a*x + b*y + k, where a,b >= 0, we generate the
     *  difference constraints:
     *
     *  if extract_upper_bounds
     *     v - x <= ub((a-1)*x + b*y + k)
     *     v - y <= ub(a*x + (b-1)*y + k)
     *  else
     *     x - v <= lb((a-1)*x + b*y + k)
     *     y - v <= lb(a*x + (b-1)*y + k)
     **/
    void diffcsts_of_assign(const LinearExpression& exp,
                            /* if true then process the upper
                               bounds, else the lower bounds */
                            bool extract_upper_bounds,
                            /* foreach {v, k} \in diff_csts we have
                               the difference constraint v - k <= k */
                            std::vector<std::pair<Variable, splitdbm::Weight>>& diff_csts) const;

    // Turn an assignment into a set of difference constraints.
    void diffcsts_of_assign(const LinearExpression& exp, std::vector<std::pair<Variable, splitdbm::Weight>>& lb,
                            std::vector<std::pair<Variable, splitdbm::Weight>>& ub) const;

    /**
     * Turn a linear inequality into a set of difference
     * constraints.
     **/
    void diffcsts_of_lin_leq(const LinearExpression& exp,
                             /* difference constraints */
                             std::vector<diffcst_t>& csts,
                             /* x >= lb for each {x,lb} in lbs */
                             std::vector<std::pair<Variable, splitdbm::Weight>>& lbs,
                             /* x <= ub for each {x,ub} in ubs */
                             std::vector<std::pair<Variable, splitdbm::Weight>>& ubs) const;

    bool add_linear_leq(const LinearExpression& exp);

    // x != n
    bool add_univar_disequation(Variable x, const Number& n);

    void normalize();

    std::optional<splitdbm::VertId> get_vertid(Variable x) const;
    Bound get_lb(const std::optional<splitdbm::VertId>& v) const;
    Bound get_ub(const std::optional<splitdbm::VertId>& v) const;

    Interval get_interval(Variable x) const;
    Interval eval_difference(Variable x, Variable y) const;
    std::optional<Interval> eval_difference(const LinearExpression& e) const;

    Bound get_lb(Variable x) const;
    Bound get_ub(Variable x) const;

    // widen_raw after any projection of dropped vertices.
    [[nodiscard]]
    ZoneDomain widen_raw_aligned(const ZoneDomain& o) const;

    // Private constructor for internal use (join, meet, widen, etc.)
    ZoneDomain(VertMap&& vert_map, RevMap&& rev_map, std::unique_ptr<splitdbm::SplitDBM> core);

    // Build AlignedPair from intersection of variables (for join/widen)
    static std::tuple<splitdbm::AlignedPair, RevMap> make_intersection_alignment(const ZoneDomain& left,
                                                                                 const ZoneDomain& right);
    // Build AlignedPair from union of variables (for meet)
    static std::tuple<splitdbm::AlignedPair, RevMap> make_union_alignment(const ZoneDomain& left,
                                                                          const ZoneDomain& right);

  public:
    explicit ZoneDomain();
    ~ZoneDomain();

    ZoneDomain(const ZoneDomain& o);
    ZoneDomain(ZoneDomain&& o) noexcept;

    ZoneDomain& operator=(const ZoneDomain& o);
    ZoneDomain& operator=(ZoneDomain&& o) noexcept;

    void set_to_top();

    static ZoneDomain top() { return ZoneDomain(); }

    [[nodiscard]]
    bool is_top() const;

    bool operator<=(const ZoneDomain& o) const;

    void operator|=(const ZoneDomain& right);
    ZoneDomain operator|(const ZoneDomain& right) const;

    [[nodiscard]]
    ZoneDomain widen(const ZoneDomain& o) const;

    /// `widen` without normalizing the result; see `SplitDBM::widen_raw`.
    /// Call `normalize_closure()` on a copy before using it for transfers or
    /// queries.
    [[nodiscard]]
    ZoneDomain widen_raw(const ZoneDomain& o) const;

    /// Run the closure recovery a raw widen deferred.
    void normalize_closure() { normalize(); }

    std::optional<ZoneDomain> meet(const ZoneDomain& o) const;

    [[nodiscard]]
    ZoneDomain narrow(const ZoneDomain& o) const;

    void assign(Variable lhs, const LinearExpression& e);

    void assign(const std::optional<Variable> x, const LinearExpression& e) {
        if (x) {
            assign(*x, e);
        }
    }
    void assign(const Variable x, const signed long long int n) { assign(x, LinearExpression(n)); }

    void assign(const Variable x, const Variable v) { assign(x, LinearExpression{v}); }

    void assign(const Variable x, const std::optional<LinearExpression>& e) {
        if (e) {
            assign(x, *e);
        } else {
            havoc(x);
        }
    }

    void havoc(Variable v);

    void apply(ArithBinOp op, Variable x, Variable y, Variable z);

    void apply(ArithBinOp op, Variable x, Variable y, const Number& k);

    bool add_constraint(const LinearConstraint& cst);

    [[nodiscard]]
    Interval eval_interval(const LinearExpression& e) const;

    [[nodiscard]]
    Interval eval_interval(const Variable e) const {
        return get_interval(e);
    }

    void set(Variable x, const Interval& intv);

    void forget(const VariableVector& variables);

    void rename(const std::vector<std::pair<Variable, Variable>>& renaming);

    // return number of vertices and edges
    [[nodiscard]]
    std::pair<std::size_t, std::size_t> size() const;

  private:
    [[nodiscard]]
    bool entail_aux(const LinearConstraint& cst) const {
        // Full copy of *this is needed because add_constraint mutates the DBM.
        // Potential optimization: a read-only constraint check on the graph
        // (without closure) could avoid this copy, but would require a separate
        // code path that reasons about feasibility without modifying edges.
        return !ZoneDomain(*this).add_constraint(cst.negate());
    }

    [[nodiscard]]
    bool intersect_aux(const LinearConstraint& cst) const {
        // Same copy overhead as entail_aux — see comment above.
        return ZoneDomain(*this).add_constraint(cst);
    }

  public:
    // Return true if inv intersects with cst.
    [[nodiscard]]
    bool intersect(const LinearConstraint& cst) const;

    // Return true if entails rhs.
    [[nodiscard]]
    bool entail(const LinearConstraint& rhs) const;

    /**
     * Checks logical implication between two constraints in the current abstract state.
     * Returns true if, for all states represented by this ZoneDomain, whenever 'premise' holds,
     * 'conclusion' also holds. This is implemented by adding 'premise' to the current state:
     * - If 'premise' is inconsistent with the current state, implication holds vacuously (returns true).
     * - Otherwise, checks if 'conclusion' is entailed by the state with 'premise' added.
     */
    [[nodiscard]]
    bool implies(const LinearConstraint& premise, const LinearConstraint& conclusion) const {
        ZoneDomain result(*this);
        return !result.add_constraint(premise) || result.entail(conclusion);
    }

    friend std::ostream& operator<<(std::ostream& o, const ZoneDomain& dom);
    [[nodiscard]]
    StringInvariant to_set() const;

  public:
    static void clear_thread_local_state();
}; // class ZoneDomain

} // namespace prevail
