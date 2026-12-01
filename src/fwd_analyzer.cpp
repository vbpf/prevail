// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cassert>
#include <exception>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <utility>
#include <variant>
#include <vector>

#include "analysis_context.hpp"
#include "cfg/cfg.hpp"
#include "cfg/wto.hpp"
#include "config.hpp"
#include "crab/ebpf_domain.hpp"
#include "crab/extrapolator.hpp"
#include "ir/program.hpp"
#include "result.hpp"
#include "verifier.hpp"

namespace prevail {

// Resets the SplitDBM thread-local scratch buffer used for transient graph
// operations. Call between analyses to keep peak memory down.
void ebpf_verifier_clear_thread_local_state() { ZoneDomain::clear_thread_local_state(); }

namespace {
/// Thrown when a limit of RuntimeConfig ends the analysis before a fixpoint. The states computed so far are
/// not invariants and prove nothing, so nothing more may be derived from them: the exception unwinds the
/// nested fixpoint computations, and InterleavedFwdFixpointIterator::run() catches it and rejects the program.
struct AnalysisGivenUp final : std::exception {
    /// Where to keep the error: a label with a reachable state, or find_first_error() would not find it.
    Label label;
    VerificationError error;

    AnalysisGivenUp(Label label, VerificationError error) : label(std::move(label)), error(std::move(error)) {}

    [[nodiscard]]
    const char* what() const noexcept override {
        return error.message.c_str();
    }
};
} // namespace

class InterleavedFwdFixpointIterator final {
    const AnalysisContext& context;
    const Program& _prog;
    const Cfg& _cfg;
    const Wto _wto;
    AnalysisResult& result;
    Extrapolator _extrapolator;

    /// Used to skip the analysis until _entry is found
    bool _skip{true};

    /// How many more instruction evaluations the analysis may make. Without loops every instruction is
    /// evaluated once. A loop is solved by evaluating its body a few times, and it is solved again, from its
    /// entry state, on every such pass of each loop around it: the evaluations of a nest of loops multiply
    /// with its depth. Counting them bounds the number of evaluations by the size of the program plus a
    /// constant, whatever its shape. It does not bound the time of one evaluation, which grows with the
    /// state the program builds.
    size_t _evaluations_left;

    [[nodiscard]]
    bool has_error(const Label& node) const {
        return result.invariants.at(node).error.has_value();
    }

    void set_error(const Label& node, VerificationError&& error) {
        result.failed = true;
        result.invariants.at(node).error = std::move(error);
    }

    void set_pre(const Label& label, EbpfDomain&& v) { result.invariants.at(label).pre = std::move(v); }
    void set_pre(const Label& label, const EbpfDomain& v) { result.invariants.at(label).pre = v; }

    [[nodiscard]]
    const EbpfDomain& get_pre(const Label& node) const {
        return result.invariants.at(node).pre;
    }

    [[nodiscard]]
    const EbpfDomain& get_post(const Label& node) const {
        return result.invariants.at(node).post;
    }

    void transform_to_post(const Label& label, EbpfDomain pre) {
        if (_evaluations_left == 0) {
            // This is about the program as a whole, so the error names no instruction. It is kept at the entry,
            // which is always reachable.
            throw AnalysisGivenUp{_cfg.entry_label(),
                                  VerificationError{"Program is too complex to analyze: its loops take more than " +
                                                    std::to_string(context.runtime().max_fixpoint_evaluations) +
                                                    " instruction re-evaluations (max_fixpoint_evaluations)"}};
        }
        --_evaluations_left;

        const auto& ins = _prog.instruction_at(label);

        if (context.options.verbosity_opts.collect_instruction_deps) {
            result.invariants.at(label).deps = extract_instruction_deps(ins, pre, context.runtime().total_stack_size());
        }

        if (!std::holds_alternative<IncrementLoopCounter>(ins)) {
            if (has_error(label)) {
                return;
            }
            for (const auto& assertion : _prog.assertions_at(label)) {
                if (auto error = ebpf_domain_check(pre, assertion, label, context)) {
                    set_error(label, std::move(*error));
                    return;
                }
            }
        }
        ebpf_domain_transform(pre, ins, context);

        result.invariants.at(label).post = std::move(pre);
    }

    EbpfDomain join_all_prevs(const Label& node) const {
        if (node == _cfg.entry_label()) {
            return get_pre(node);
        }
        EbpfDomain res = EbpfDomain::bottom();
        for (const Label& prev : _cfg.parents_of(node)) {
            res |= get_post(prev);
        }
        return res;
    }

    static std::vector<Variable> collect_loop_counters(const Wto& wto, bool check_for_termination) {
        std::vector<Variable> counters;
        if (check_for_termination) {
            wto.for_each_loop_head(
                [&](const Label& label) { counters.push_back(variable_registry.loop_counter(to_string(label))); });
        }
        return counters;
    }

    explicit InterleavedFwdFixpointIterator(const AnalysisContext& context, AnalysisResult& result)
        : context(context), _prog(context.program), _cfg(context.program.cfg()),
          _wto(context.program.cfg(), context.runtime().max_loop_nesting_depth), result(result),
          _extrapolator(context, collect_loop_counters(_wto, context.runtime().check_for_termination)),
          // One evaluation for each instruction, and the configured number for the loops to repeat (none, if
          // the option was set below its valid range and not validated).
          _evaluations_left(_cfg.size() +
                            static_cast<size_t>(std::max(context.runtime().max_fixpoint_evaluations, 0))) {
        for (const auto& label : _cfg.labels()) {
            result.invariants.emplace(label, InvariantMapPair{EbpfDomain::bottom(), {}, EbpfDomain::bottom()});
        }
    }

    [[nodiscard]]
    static std::optional<VerificationError> check_loop_bound(const Program& prog, const Label& label,
                                                             const EbpfDomain& pre, const AnalysisContext& context) {
        if (std::holds_alternative<IncrementLoopCounter>(prog.instruction_at(label))) {
            const auto assertions = prog.assertions_at(label);
            if (assertions.size() != 1) {
                CRAB_ERROR("Expected exactly 1 assertion for IncrementLoopCounter");
            }
            return ebpf_domain_check(pre, assertions.front(), label, context);
        }
        return {};
    }

    void find_termination_errors(const Program& prog) {
        for (const auto& [label, inv_pair] : result.invariants) {
            if (inv_pair.pre.is_bottom()) {
                continue;
            }
            if (auto error = check_loop_bound(prog, label, inv_pair.pre, context)) {
                set_error(label, std::move(*error));
            }
        }
    }

    // Some rules are about an instruction, not about one state of it (ebpf_domain_check_instruction).
    // This gathers, for each instruction, the reachable states of all its copies: the labels that differ
    // only in the call sites their subprogram was inlined at.
    void find_instruction_errors(const Program& prog) {
        std::map<std::pair<int, int>, std::vector<Label>> copies;
        for (const auto& [label, inv_pair] : result.invariants) {
            if (!inv_pair.pre.is_bottom()) {
                copies[{label.from, label.to}].push_back(label);
            }
        }
        for (const auto& labels : copies | std::views::values) {
            std::vector<const EbpfDomain*> states;
            for (const Label& label : labels) {
                states.push_back(&result.invariants.at(label).pre);
            }
            if (const auto error =
                    ebpf_domain_check_instruction(states, prog.instruction_at(labels.front()), context)) {
                for (const Label& label : labels) {
                    VerificationError at_label = *error;
                    at_label.where = label;
                    set_error(label, std::move(at_label));
                }
            }
        }
    }

    int max_loop_count() const {
        ExtendedNumber loop_count{0};
        for (const auto& inv_pair : std::views::values(result.invariants)) {
            loop_count = std::max(loop_count, inv_pair.post.get_loop_count_upper_bound(_extrapolator.loop_counters()));
        }
        const auto m = loop_count.number();
        if (m && m->fits<int32_t>()) {
            return m->cast_to<int32_t>();
        }
        return std::numeric_limits<int>::max();
    }

    [[nodiscard]]
    int max_call_depth() const {
        int max_call_depth = 0;
        std::set<Label> visited;
        std::vector<Label> worklist{_cfg.entry_label()};
        while (!worklist.empty()) {
            const Label label = worklist.back();
            worklist.pop_back();
            if (!visited.insert(label).second) {
                continue;
            }

            // Label depth includes the entry frame; callers need only BPF-to-BPF calls.
            max_call_depth = std::max(max_call_depth, label.call_stack_depth() - 1);
            for (const Label& child : _cfg.children_of(label)) {
                worklist.push_back(child);
            }
        }
        return max_call_depth;
    }

  public:
    void operator()(const Label& node);

    void operator()(const std::shared_ptr<WtoCycle>& cycle);

    static AnalysisResult run(const AnalysisContext& context, EbpfDomain entry_inv);
};

AnalysisResult analyze(const Program& prog, const VerifierOptions& options) {
    return analyze(AnalysisContext{prog, options});
}

AnalysisResult analyze(const AnalysisContext& context) {
    const auto* ctx = context.program_info().type.ctx_descriptor;
    const bool init_r1 = ctx != nullptr && ctx->size > 0;
    return InterleavedFwdFixpointIterator::run(context, EbpfDomain::setup_entry(init_r1, context));
}

AnalysisResult analyze(const EbpfDomain& entry_invariant, const AnalysisContext& context) {
    return InterleavedFwdFixpointIterator::run(context, entry_invariant);
}

void InterleavedFwdFixpointIterator::operator()(const Label& node) {
    if (_skip && node == _cfg.entry_label()) {
        _skip = false;
    }
    if (_skip) {
        return;
    }

    EbpfDomain pre = join_all_prevs(node);

    set_pre(node, pre);
    transform_to_post(node, std::move(pre));
}

void InterleavedFwdFixpointIterator::operator()(const std::shared_ptr<WtoCycle>& cycle) {
    const Label head = cycle->head();

    bool entry_in_this_cycle = false;
    if (_skip) {
        entry_in_this_cycle = is_component_member(_cfg.entry_label(), cycle);
        _skip = !entry_in_this_cycle;
        if (_skip) {
            return;
        }
    }

    const auto initial_head_state = [&]() -> EbpfDomain {
        if (entry_in_this_cycle) {
            return get_pre(_cfg.entry_label());
        }
        const WtoNesting cycle_nesting = _wto.nesting(head);
        EbpfDomain inv = EbpfDomain::bottom();
        for (const Label& prev : _cfg.parents_of(head)) {
            if (!(_wto.nesting(prev) > cycle_nesting)) {
                inv |= get_post(prev);
            }
        }
        return inv;
    };

    const Extrapolator::Step propagate = [this, &head, &cycle](const EbpfDomain& invariant) {
        set_pre(head, invariant);
        transform_to_post(head, invariant);
        for (const auto& component : *cycle) {
            const auto plabel = std::get_if<Label>(&component);
            if (!plabel || *plabel != head) {
                // Recurses on cycle-nesting depth, which Wto bounds by max_loop_nesting_depth.
                std::visit(*this, component);
            }
        }
        return join_all_prevs(head);
    };

    std::optional<EbpfDomain> invariant = _extrapolator.compute_fixpoint(initial_head_state(), propagate);
    if (!invariant) {
        // The state at the head was still growing when the extrapolator gave up. It had grown before, so it is
        // not bottom, and the head is reachable.
        VerificationError error{"Loop is too complex to analyze: its invariant is not stable after " +
                                std::to_string(context.runtime().max_widening_iterations) +
                                " widening iterations (max_widening_iterations)"};
        error.where = head;
        throw AnalysisGivenUp{head, std::move(error)};
    }
    set_pre(head, std::move(*invariant));
}

AnalysisResult InterleavedFwdFixpointIterator::run(const AnalysisContext& context, EbpfDomain entry_inv) {
    const Program& prog = context.program;
    AnalysisResult result;
    InterleavedFwdFixpointIterator analyzer(context, result);
    result.max_call_depth = analyzer.max_call_depth();
    if (context.runtime().check_for_termination) {
        analyzer._wto.for_each_loop_head(
            [&](const Label& label) { ebpf_domain_initialize_loop_counter(entry_inv, label, context); });
    }
    analyzer.set_pre(prog.cfg().entry_label(), std::move(entry_inv));
    try {
        for (const auto& component : analyzer._wto) {
            std::visit(analyzer, component);
        }
    } catch (AnalysisGivenUp& given_up) {
        // An error that an assertion has already raised stands, since the whole iteration would have raised it
        // too and errors are never withdrawn. Otherwise the limit is the error.
        if (!result.find_first_error()) {
            analyzer.set_error(given_up.label, std::move(given_up.error));
        }
    }
    if (!result.failed) {
        analyzer.find_instruction_errors(prog);
    }
    if (!result.failed && context.runtime().check_for_termination) {
        analyzer.find_termination_errors(prog);
        if (!result.failed) {
            result.max_loop_count = analyzer.max_loop_count();
        }
    }
    result.exit_value = analyzer.get_post(Label::exit).get_r0();
    return result;
}

} // namespace prevail
