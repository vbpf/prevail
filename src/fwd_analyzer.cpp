// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cassert>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <span>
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

/// When the fixpoint iterator may forget the post-state of each label: after which component of the weak
/// topological order (a label that is not a head, or a cycle) has been visited.
///
/// The iterator works by visits. Visiting a label evaluates it: its pre-state is the join of the
/// post-states of its parents, and its post-state is stored. Visiting a cycle runs passes until the head
/// stabilizes; a pass evaluates the head from the state it is given, visits the components of the body in
/// order, and joins the post-states of the parents of the head. Before its first pass a cycle reads the
/// post-states of the parents of its head that lie outside it. Nothing else reads a stored post-state, and
/// no stored pre-state is read but that of the entry.
///
/// A weak topological order has, for every edge L -> R, either L before R, or R the head of a cycle that
/// contains L. So in every visit of a scope (a cycle, or the top level, which is visited once), each label
/// in it is evaluated before its post-state is read: the readers come later in the order, or read at the end
/// of a pass. A state written in one visit is therefore never read in the next, and what is left to find is
/// the last read within a visit.
///
/// Take a label L and the outermost scope S that contains L together with one of its children. All the
/// children of L are in S, and those that share only S with L (no cycle inside it) read last:
///
///   - If L has an edge to the head of S, the head reads L at the end of every pass of S. L is dead once
///     S has been visited.
///   - Otherwise those children lie in components of S that come after the one L is in. Each reads L only
///     while its component is visited (as often as that component iterates), and L is dead once the last
///     of these components has been visited. The rest of the pass does not read L, and the next pass, or
///     the next visit of S, evaluates L again first.
///
/// A label without children (the exit) is never dead: its post-state is a result. A label whose edges are
/// not of the two kinds above is kept as well. The iterator checks every read against what it released,
/// so a mistake here stops the analysis instead of feeding it a state that is not an invariant.
class ReleaseSchedule final {
    /// One of the nested components that contain a label.
    struct Hop {
        size_t position;       ///< Among the components of its scope, in visiting order. A head is first.
        const WtoCycle* cycle; ///< Null if the component is the label itself.
    };
    /// The components that contain a label, outermost first. The last is the label itself.
    using Path = std::vector<Hop>;

    std::map<Label, std::vector<Label>> after_label;
    std::map<const WtoCycle*, std::vector<Label>> after_cycle;

    // Recurses on cycle-nesting depth, which Wto bounds by Wto::max_nesting_depth.
    static void collect_paths(const auto& scope, Path& path, std::map<Label, Path>& paths) {
        size_t position = 0;
        for (const CycleOrLabel& component : scope) {
            if (const auto plabel = std::get_if<Label>(&component)) {
                path.push_back({position, nullptr});
                paths.emplace(*plabel, path);
            } else {
                const WtoCycle* cycle = std::get<std::shared_ptr<WtoCycle>>(component).get();
                path.push_back({position, cycle});
                collect_paths(*cycle, path, paths);
            }
            path.pop_back();
            position++;
        }
    }

    /// The last read of a label by one of its children, as far as the scope they share goes.
    struct LastRead {
        size_t depth;          ///< How deeply the shared scope is nested. The outermost one decides.
        bool by_head;          ///< The child is the head of the shared scope, which reads at the end of a pass.
        size_t position;       ///< Otherwise, the position in that scope of the component the child is in,
        const WtoCycle* cycle; ///< and that component if it is a cycle, or null if it is the child itself.
        Label child;

        [[nodiscard]]
        bool later_than(const LastRead& other) const {
            if (depth != other.depth) {
                return depth < other.depth;
            }
            if (by_head != other.by_head) {
                return by_head;
            }
            return !by_head && position > other.position;
        }
    };

    static std::optional<LastRead> last_read(const Path& label, const Path& child, const Label& child_label) {
        size_t depth = 0;
        while (depth < label.size() && depth < child.size() && label[depth].position == child[depth].position) {
            depth++;
        }
        if (depth == label.size() && depth == child.size()) {
            // An edge from a label to itself: the label has to be the head of the cycle it makes.
            depth--;
        } else if (depth == label.size() || depth == child.size()) {
            return {};
        } else if (child[depth].position > label[depth].position) {
            return LastRead{depth, false, child[depth].position, child[depth].cycle, child_label};
        }
        // The child comes first: it has to be the head of the scope, the cycle one level up.
        const bool child_is_head = depth + 1 == child.size() && child[depth].position == 0 && !child[depth].cycle;
        if (depth == 0 || !child_is_head || !label[depth - 1].cycle) {
            return {};
        }
        return LastRead{depth, true, 0, label[depth - 1].cycle, child_label};
    }

  public:
    ReleaseSchedule(const Cfg& cfg, const Wto& wto) {
        std::map<Label, Path> paths;
        Path path;
        collect_paths(wto, path, paths);
        for (const auto& [label, label_path] : paths) {
            std::optional<LastRead> last;
            bool known = true;
            for (const Label& child : cfg.children_of(label)) {
                const auto child_path = paths.find(child);
                const auto read =
                    child_path == paths.end() ? std::nullopt : last_read(label_path, child_path->second, child);
                if (!read) {
                    known = false;
                    break;
                }
                if (!last || read->later_than(*last)) {
                    last = read;
                }
            }
            if (!known || !last) {
                continue;
            }
            if (last->cycle) {
                after_cycle[last->cycle].push_back(label);
            } else {
                after_label[last->child].push_back(label);
            }
        }
    }

    /// The labels whose post-states are dead once `component` has been visited.
    [[nodiscard]]
    std::span<const Label> dead_after(const CycleOrLabel& component) const {
        if (const auto plabel = std::get_if<Label>(&component)) {
            const auto it = after_label.find(*plabel);
            return it == after_label.end() ? std::span<const Label>{} : std::span<const Label>{it->second};
        }
        const auto it = after_cycle.find(std::get<std::shared_ptr<WtoCycle>>(component).get());
        return it == after_cycle.end() ? std::span<const Label>{} : std::span<const Label>{it->second};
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

    /// When to forget post-states, unless the invariants are to be kept (VerbosityOptions::keep_invariants).
    const std::optional<ReleaseSchedule> _release;

    /// What stands in `result` for a reachable state that is not kept: top over an empty stack. One is
    /// stored at every reachable point, so it must cost nothing per point; a top over the configured stack
    /// would carry a bitmap of the whole stack in each. It says that the point is reachable and is never read
    /// as a state (AnalysisResult::invariants_kept).
    const EbpfDomain _reached;

    /// What the analysis notes of a label while it has the states to take it from. The passes that
    /// follow the fixpoint read this and no state, so what they find does not depend on which states
    /// were kept.
    struct Noted {
        /// The facts of the pre-state last set, if it was reachable.
        std::optional<InstructionFacts> facts;
        /// Why that pre-state fails the bound on a loop counter that the label increments, if it does.
        std::optional<VerificationError> loop_bound_error;
        /// The bound on the loop count in the post-state that was released.
        ExtendedNumber released_loop_count{0};
        /// The post-state was released and the label has not been evaluated since.
        bool post_released{};
        /// `result` holds a reachable pre-state, or post-state, of the label.
        bool pre_held{};
        bool post_held{};
    };
    std::map<Label, Noted> _noted;

    size_t _states_held{};

    void count_held(bool& held, const bool now) {
        if (now && !held) {
            result.peak_states_held = std::max(result.peak_states_held, ++_states_held);
        } else if (held && !now) {
            _states_held--;
        }
        held = now;
    }

    void set_error(const Label& node, VerificationError&& error) {
        result.failed = true;
        result.invariants.at(node).error = std::move(error);
    }

    /// Notes what is needed of the pre-state of `label`. Returns where to store the state if it is to be
    /// kept; otherwise stores no more than whether the label is reachable.
    EbpfDomain* note_pre(const Label& label, const EbpfDomain& pre) {
        Noted& noted = _noted.at(label);
        const bool reachable = !pre.is_bottom();
        if (reachable) {
            noted.facts = ebpf_domain_instruction_facts(pre, _prog.instruction_at(label), context);
        } else {
            noted.facts.reset();
        }
        if (context.runtime().check_for_termination) {
            noted.loop_bound_error = check_loop_bound(_prog, label, pre, context);
        }
        EbpfDomain& stored = result.invariants.at(label).pre;
        // The pre-state of the entry is the one pre-state that the iteration reads.
        if (!_release || label == _cfg.entry_label()) {
            count_held(noted.pre_held, reachable);
            return &stored;
        }
        stored = reachable ? _reached : EbpfDomain::bottom();
        return nullptr;
    }

    void set_pre(const Label& label, EbpfDomain&& pre) {
        if (EbpfDomain* stored = note_pre(label, pre)) {
            *stored = std::move(pre);
        }
    }
    void set_pre(const Label& label, const EbpfDomain& pre) {
        if (EbpfDomain* stored = note_pre(label, pre)) {
            *stored = pre;
        }
    }

    [[nodiscard]]
    const EbpfDomain& get_pre(const Label& node) const {
        return result.invariants.at(node).pre;
    }

    [[nodiscard]]
    const EbpfDomain& get_post(const Label& node) const {
        if (_release && _noted.at(node).post_released) {
            CRAB_ERROR("The post-state of ", to_string(node), " is read after it was released");
        }
        return result.invariants.at(node).post;
    }

    void set_post(const Label& label, Noted& noted, EbpfDomain&& post) {
        count_held(noted.post_held, !post.is_bottom());
        result.invariants.at(label).post = std::move(post);
    }

    /// Forgets the post-state of `label`, which nothing reads before the label is evaluated again.
    void release_post(const Label& label) {
        Noted& noted = _noted.at(label);
        EbpfDomain& post = result.invariants.at(label).post;
        if (context.runtime().check_for_termination) {
            noted.released_loop_count = post.get_loop_count_upper_bound(_extrapolator.loop_counters());
        }
        count_held(noted.post_held, false);
        // Assigned from a temporary, so that the buffers of the state go with it. A bottom state is replaced
        // too: an infeasible branch makes the numbers bottom and leaves the types and the stack as they were.
        post = post.is_bottom() ? EbpfDomain::bottom() : EbpfDomain{_reached};
        noted.post_released = true;
    }

    /// Forgets the post-states that are dead now that `component` has been visited.
    void release_after(const CycleOrLabel& component) {
        if (_release) {
            for (const Label& label : _release->dead_after(component)) {
                release_post(label);
            }
        }
    }

    void transform_to_post(const Label& label, EbpfDomain pre) {
        const auto& ins = _prog.instruction_at(label);
        InvariantMapPair& stored = result.invariants.at(label);
        Noted& noted = _noted.at(label);
        // From here the stored post-state is the one of this evaluation.
        noted.post_released = false;

        if (context.options.verbosity_opts.collect_instruction_deps) {
            stored.deps = extract_instruction_deps(ins, pre, context.runtime().total_stack_size());
        }

        if (!std::holds_alternative<IncrementLoopCounter>(ins)) {
            if (stored.error) {
                return;
            }
            for (const auto& assertion : _prog.assertions_at(label)) {
                if (auto error = ebpf_domain_check(pre, assertion, label, context)) {
                    set_error(label, std::move(*error));
                    // The verdict is settled; what remains is which further errors are found. A failing
                    // instruction passes nothing on, whether the invariants are kept or not: the
                    // post-state of an earlier evaluation may have been released, and with one rule for
                    // both, the two analyses find the same errors and report the same first one.
                    set_post(label, noted, EbpfDomain::bottom());
                    return;
                }
            }
        }
        ebpf_domain_transform(pre, ins, context);

        set_post(label, noted, std::move(pre));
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
        : context(context), _prog(context.program), _cfg(context.program.cfg()), _wto(context.program.cfg()),
          result(result), _extrapolator(context, collect_loop_counters(_wto, context.runtime().check_for_termination)),
          _release(context.options.verbosity_opts.keep_invariants
                       ? std::optional<ReleaseSchedule>{}
                       : std::optional<ReleaseSchedule>{std::in_place, _cfg, _wto}),
          _reached(EbpfDomain::top(size_t{0})) {
        for (const auto& label : _cfg.labels()) {
            result.invariants.emplace(label, InvariantMapPair{EbpfDomain::bottom(), {}, EbpfDomain::bottom()});
            _noted.emplace(label, Noted{});
        }
        result.invariants_kept = !_release;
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

    void find_termination_errors() {
        for (const auto& [label, noted] : _noted) {
            if (noted.loop_bound_error) {
                set_error(label, VerificationError{*noted.loop_bound_error});
            }
        }
    }

    // Some rules are about an instruction, not about one state of it (ebpf_domain_check_instruction).
    // This gathers, for each instruction, the facts of the reachable states of all its copies: the labels
    // that differ only in the call sites their subprogram was inlined at.
    void find_instruction_errors(const Program& prog) {
        std::map<std::pair<int, int>, std::vector<Label>> copies;
        for (const auto& [label, noted] : _noted) {
            if (noted.facts) {
                copies[{label.from, label.to}].push_back(label);
            }
        }
        for (const auto& labels : copies | std::views::values) {
            std::vector<InstructionFacts> facts;
            for (const Label& label : labels) {
                facts.push_back(*_noted.at(label).facts);
            }
            if (const auto error = ebpf_domain_check_instruction(facts, prog.instruction_at(labels.front()), context)) {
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
        for (const auto& [label, inv_pair] : result.invariants) {
            const Noted& noted = _noted.at(label);
            loop_count =
                std::max(loop_count, noted.post_released
                                         ? noted.released_loop_count
                                         : inv_pair.post.get_loop_count_upper_bound(_extrapolator.loop_counters()));
        }
        const auto m = loop_count.number();
        if (m && m->fits<int32_t>()) {
            return m->cast_to<int32_t>();
        }
        return std::numeric_limits<int>::max();
    }

    /// Leaves in `result` no more of the states than whether each is reachable.
    void forget_states() {
        for (auto& inv_pair : result.invariants | std::views::values) {
            for (EbpfDomain* state : {&inv_pair.pre, &inv_pair.post}) {
                *state = state->is_bottom() ? EbpfDomain::bottom() : EbpfDomain{_reached};
            }
        }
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
                // Recurses on cycle-nesting depth, which Wto bounds by Wto::max_nesting_depth.
                std::visit(*this, component);
                release_after(component);
            }
        }
        return join_all_prevs(head);
    };

    set_pre(head, _extrapolator.compute_fixpoint(initial_head_state(), propagate));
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
    for (const auto& component : analyzer._wto) {
        std::visit(analyzer, component);
        // What comes before the entry in the order is not visited, and has nothing to release.
        if (!analyzer._skip) {
            analyzer.release_after(component);
        }
    }
    if (!result.failed) {
        analyzer.find_instruction_errors(prog);
    }
    if (!result.failed && context.runtime().check_for_termination) {
        analyzer.find_termination_errors();
        if (!result.failed) {
            result.max_loop_count = analyzer.max_loop_count();
        }
    }
    result.exit_value = analyzer.get_post(Label::exit).get_r0();
    if (analyzer._release) {
        analyzer.forget_states();
    }
    return result;
}

} // namespace prevail
