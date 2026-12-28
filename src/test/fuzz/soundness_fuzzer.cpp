// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// Runs random instructions on concrete states and on the abstract state that describes them, side by side, and stops
// when the two disagree. docs/soundness-fuzzing.md explains what it checks and how to read a failure.
#include <algorithm>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>

#include "crab/ebpf_domain.hpp"
#include "ir/call_resolver.hpp"
#include "ir/program.hpp"
#include "platform.hpp"
#include "test/fuzz/concrete_machine.hpp"
#include "test/fuzz/containment.hpp"
#include "test/fuzz/program_check.hpp"
#include "test/parse.hpp"
#include "verifier.hpp"

// Avoid affecting other headers by macros.
#include <CLI11/CLI11.hpp>

using namespace prevail;
using namespace prevail::fuzz;

static AnalysisContext make_context() {
    VerifierOptions options{};
    options.runtime.big_endian = false;
    // An array, a hash map and a queue. Only the queue has elements to take out, and it has no keys to look up.
    const std::vector<EbpfMapDescriptor> maps{
        {.original_fd = 1, .type = 2, .key_size = 4, .value_size = 16, .max_entries = 4, .inner_map_fd = 0, .name = {}},
        {.original_fd = 2, .type = 1, .key_size = 4, .value_size = 8, .max_entries = 4, .inner_map_fd = 0, .name = {}},
        {.original_fd = 3, .type = 22, .key_size = 0, .value_size = 8, .max_entries = 4, .inner_map_fd = 0, .name = {}},
    };
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make(maps),
                           .type = g_ebpf_platform_linux.get_program_type("xdp", "")};
    const InstructionSeq only_exit{{Label{0}, Exit{}, std::nullopt}};
    return AnalysisContext{Program::from_sequence(only_exit, info, options), options};
}

/// Calls `check` with `count` seeds, and prints what it finds. Returns how often the analysis was wrong.
template <typename Check>
static int check_seeds(const uint64_t first_seed, const uint64_t count, const Check& check) {
    int failures = 0;
    for (uint64_t seed = first_seed; seed - first_seed < count; seed++) {
        try {
            check(seed);
        } catch (const Disagreement& e) {
            std::cout << "seed " << seed << ": " << e.what();
            if (++failures == 5) {
                break;
            }
        }
    }
    return failures;
}

/// Writes instructions, in the notation of the YAML tests.
///
/// The parts of a line are listed in braces because that fixes the order in which the random choices are made. The
/// order of the operands of `+` or of the arguments of a function would be up to the compiler.
///
/// A register chosen blindly rarely suits the instruction, and the checks would refuse nearly all atomic operations and
/// comparisons. So the generator looks at an example, one of the runs that will execute the instructions.
class Generator final {
    Random& random;
    const ConcreteState& example;

    using Parts = std::initializer_list<std::string>;
    static std::string line(const Parts parts) {
        std::string res;
        for (const std::string& part : parts) {
            res += part;
        }
        return res;
    }

    std::string pick(const Parts options) { return random.pick(options); }
    std::string digit(const int first, const int last) {
        return std::to_string(first + static_cast<int>(random.below(last - first + 1)));
    }
    /// A register that the instructions may change: r9 always holds the context.
    std::string reg() { return digit(0, 8); }
    std::string any_reg() { return digit(0, 10); }
    /// Mostly a register whose value in the example is a number, or a pointer. Not always, since the checks for the
    /// others must be tried as well.
    std::string reg_where(bool (ConcreteValue::*suits)() const) {
        std::vector<std::string> suitable;
        for (int i = 0; i <= 8; i++) {
            if ((example.registers.at(i).*suits)()) {
                suitable.push_back(std::to_string(i));
            }
        }
        return suitable.empty() || random.one_in(8) ? reg() : suitable.at(random.below(suitable.size()));
    }
    std::string number_reg() { return reg_where(&ConcreteValue::is_number); }
    std::string pointer_reg() { return reg_where(&ConcreteValue::is_pointer); }
    std::string width() { return pick({"8", "16", "32", "64", "64", "64"}); }
    std::string immediate() {
        return pick({"0",   "1",  "-1", "2",  "3",  "4",   "7",     "8",          "-8",          "-4",
                     "-16", "16", "24", "32", "63", "255", "65535", "2147483647", "-2147483648", "-512"});
    }
    std::string offset() {
        return pick({" + 0", " + 4", " + 8", " - 8", " - 4", " - 16", " + 1", " - 24", " + 12", " + 2"});
    }
    /// A cell at a known place of the stack.
    std::string stack_cell(const std::string& width) {
        return line({"*(u", width, " *)(r10 - ", pick({"8", "16", "24", "32", "4", "12", "6", "28"}), ")"});
    }

    std::vector<std::string> arithmetic();
    std::vector<std::string> memory_access();
    std::vector<std::string> call();
    std::vector<std::string> atomic();
    std::vector<std::string> assume();

  public:
    Generator(Random& random, const ConcreteState& example) : random{random}, example{example} {}

    /// Instructions of all kinds, that belong together.
    std::vector<std::string> any();

    /// Mostly accesses through r6-r8, few of which make them anything but pointers to the stack or to a map value.
    /// Instructions of all kinds soon leave no register that may be used for an access.
    std::vector<std::string> through_pointers();
};

std::vector<std::string> Generator::arithmetic() {
    const std::string view = random.one_in(4) ? "w" : "r";
    const std::string dst = line({view, reg()});
    switch (random.below(9)) {
    case 0: return {line({dst, " = ", immediate()})};
    case 1:
    case 2: return {line({dst, " = r", any_reg()})};
    case 3: {
        const std::string op = view == "w" ? pick({"s8", "s16"}) : pick({"s8", "s16", "s32"});
        return {line({dst, " ", op, "= r", reg()})};
    }
    case 4: {
        if (random.one_in(9)) {
            return {line({dst, " = -", dst})};
        }
        const std::string full = line({"r", reg()});
        const std::string op = pick({"be16", "be32", "be64", "le16", "le32", "le64", "swap16", "swap32", "swap64"});
        return {line({full, " = ", op, " ", full})};
    }
    default: {
        const std::string op = pick({"+=", "-=", "+=", "-=", "+=", "-=", "*=", "/=", "%=", "s/=", "s%=", "|=", "&=",
                                     "^=", "<<=", ">>=", "s>>="});
        const std::string left = random.one_in(2) ? dst : line({view, number_reg()});
        return {line({left, " ", op, " ", random.one_in(2) ? immediate() : "r" + number_reg()})};
    }
    }
}

std::vector<std::string> Generator::memory_access() {
    const std::string bits = width();
    const auto cell = [&] { return line({"*(u", bits, " *)(r", pointer_reg(), offset(), ")"}); };
    switch (random.below(7)) {
    case 0: return {line({"r", reg(), " = ", cell()})};
    case 1: {
        const std::string narrow = pick({"8", "16", "32"});
        return {line({"r", reg(), " = *(s", narrow, " *)(r", any_reg(), offset(), ")"})};
    }
    case 2: return {line({"r", reg(), " = ", stack_cell(bits)})};
    case 3: return {line({cell(), " = r", any_reg()})};
    case 4: return {line({stack_cell(bits), " = r", any_reg()})};
    case 5: return {line({stack_cell(bits), " = ", immediate()})};
    default: {
        const std::string pointer = line({"r", reg()});
        return {line({pointer, " = r10"}), line({pointer, " += ", pick({"-8", "-16", "-24", "-32", "-12"})})};
    }
    }
}

std::vector<std::string> Generator::call() {
    if (random.one_in(8)) {
        return {"call 7"}; // bpf_get_prandom_u32
    }
    if (random.one_in(4)) { // bpf_map_pop_elem
        return {line({"r2 = r", reg()}), "r1 = map_fd 3", "call 88"};
    }
    if (random.one_in(2)) { // bpf_xdp_load_bytes
        return {line({"r3 = r", reg()}), line({"r4 = ", pick({"0", "4", "8", "16", "1"})}), "r1 = r9", "r2 = 0",
                "call 189"};
    }
    // bpf_map_lookup_elem
    return {line({stack_cell("32"), " = 0"}),
            "r2 = r10",
            "r2 += -8",
            line({"r1 = map_fd ", digit(1, 2)}),
            "call 1",
            random.one_in(2) ? line({"r", digit(6, 8), " = r0"}) : "assume r0 != 0"};
}

std::vector<std::string> Generator::atomic() {
    const std::string op = pick({"+=", "|=", "&=", "^=", "x=", "cx="});
    const bool fetches = op == "x=" || op == "cx=" || random.one_in(2);
    const std::string value = line({"r", number_reg()});
    const std::string base = random.one_in(2) ? "r10 - 8" : line({"r", pointer_reg(), " + 0"});
    std::vector<std::string> res;
    if (random.one_in(2)) {
        // The operand must be a number in every run, and so must r0 for a compare-and-exchange.
        res.push_back(line({value, " = ", immediate()}));
        if (op == "cx=") {
            res.push_back(line({"r0 = ", immediate()}));
        }
    }
    res.push_back(line({"lock *(u", pick({"32", "64"}), " *)(", base, ") ", op, " ", value, fetches ? " fetch" : ""}));
    return res;
}

std::vector<std::string> Generator::assume() {
    if (random.one_in(4)) {
        const std::string left = line({"r", pointer_reg()});
        const std::string op = pick({"==", "!=", "<", "<=", ">", ">="});
        return {line({"assume ", left, " ", op, " ", random.one_in(3) ? "0" : "r" + pointer_reg()})};
    }
    const std::string left = line({pick({"r", "r", "r", "w"}), number_reg()});
    const std::string op = pick({"==", "!=", "<", "<=", ">", ">=", "s<", "s<=", "s>", "s>="});
    return {line({"assume ", left, " ", op, " ", random.one_in(2) ? immediate() : "r" + number_reg()})};
}

std::vector<std::string> Generator::any() {
    switch (random.below(20)) {
    case 0:
    case 1: return assume();
    case 2: return atomic();
    case 3: return call();
    case 4:
    case 5:
    case 6:
    case 7:
    case 8:
    case 9:
    case 10: return memory_access();
    default: return arithmetic();
    }
}

std::vector<std::string> Generator::through_pointers() {
    if (random.one_in(4)) {
        return any();
    }
    const std::string bits = pick({"8", "16", "32", "64", "64"});
    const std::string pointer = line({"r", digit(6, 8)});
    const std::string data = line({"r", digit(0, 5)});
    const std::string cell = line({"*(u", bits, " *)(", pointer, " + ", pick({"0", "0", "0", "4", "8", "2"}), ")"});
    switch (random.below(12)) {
    case 0:
    case 1: return {line({cell, " = ", data})};
    case 2: return {line({cell, " = ", digit(0, 299)})};
    case 3:
    case 4: return {line({data, " = ", cell})};
    case 5: return {line({stack_cell(bits), " = r", any_reg()})};
    case 6:
    case 7: return {line({data, " = ", stack_cell(bits)})};
    case 8:
        if (random.one_in(4)) {
            return {line({"r2 = ", pointer}), "r1 = map_fd 3", "call 88"};
        }
        return {line({"r3 = ", pointer}), line({"r4 = ", pick({"4", "8", "1"})}), "r1 = r9", "r2 = 0", "call 189"};
    case 9: return {line({pointer, pick({" += ", " -= "}), pick({"4", "8"})})};
    case 10: return {line({pointer, " = r", digit(6, 8)})};
    default: return {line({data, " = ", digit(0, 19)})};
    }
}

/// What the statistics count an instruction as.
static std::string kind_of(const Instruction& ins) {
    if (const auto* call = std::get_if<Call>(&ins)) {
        return "call " + std::to_string(call->func);
    }
    if (const auto* mem = std::get_if<Mem>(&ins)) {
        return mem->is_load ? "load" : "store";
    }
    return std::holds_alternative<Assume>(ins)      ? "assume"
           : std::holds_alternative<Atomic>(ins)    ? "atomic"
           : std::holds_alternative<LoadMapFd>(ins) ? "map_fd"
                                                    : "arithmetic";
}

struct Statistics {
    struct Verdicts {
        uint64_t accepted{};
        uint64_t rejected{};
    };

    uint64_t scenarios{};
    /// By the kind of the instruction. A kind that is never accepted is not tested.
    std::map<std::string, Verdicts> instructions;
    uint64_t joins{};
    uint64_t widenings{};
    uint64_t meets{};
    uint64_t narrowings{};
};

/// Two branches of a program, and what became of a few runs through each. All of it follows from the seed.
class Scenario final {
    /// The invariant is that `state` contains each of `runs`.
    struct Branch {
        EbpfDomain state = EbpfDomain::bottom();
        std::vector<ConcreteState> runs;
        /// What happened so far.
        std::vector<std::string> history;
    };

    static constexpr int STEPS = 24;
    static constexpr size_t MAX_RUNS = 8;

    const AnalysisContext& context;
    Statistics& statistics;
    const bool verbose;
    Random random;
    ConcreteMachine machine{context, random};
    /// Whether most instructions are accesses through pointers.
    const bool pointers;
    std::array<Branch, 2> branches;

    ConcreteValue initial_pointer_to_memory();
    ConcreteValue initial_value();
    ConcreteState initial_run(int64_t usual_packet_size);

    void require_containment(const Branch& branch) const;
    void combine(Branch& branch, Branch& other);
    void execute(Branch& branch, const std::vector<std::string>& lines);
    [[noreturn]]
    void fail(const Branch& branch, const ConcreteState& run, const std::string& what) const;

  public:
    Scenario(const uint64_t seed, const AnalysisContext& context, Statistics& statistics, const bool verbose)
        : context{context}, statistics{statistics}, verbose{verbose}, random{seed}, pointers{seed % 2 == 1} {}

    /// Throws Disagreement.
    void run();
};

ConcreteValue Scenario::initial_pointer_to_memory() {
    if (!random.one_in(3)) {
        const int64_t top = context.runtime().total_stack_size();
        return ConcreteValue::pointer(T_STACK, top - 8 * static_cast<int64_t>(1 + random.below(4)));
    }
    ConcreteValue res = ConcreteValue::pointer(T_SHARED, random.pick<int64_t>({0, 4}));
    res.region_address = 0xffffc90000000000;
    res.region_size = 16;
    return res;
}

ConcreteValue Scenario::initial_value() {
    switch (random.below(8)) {
    case 0: return ConcreteValue::number(random.number());
    case 1: return ConcreteValue::number(0);
    case 2: return ConcreteValue::number(random.below(10));
    case 3: return ConcreteValue::pointer(T_CTX, random.pick<int64_t>({0, 4, 8}));
    case 4: return ConcreteValue::pointer(T_PACKET, random.pick<int64_t>({0, 4, 8}));
    case 5:
    case 6: return initial_pointer_to_memory();
    default: return {};
    }
}

ConcreteState Scenario::initial_run(const int64_t usual_packet_size) {
    ConcreteState res;
    res.packet_size = random.one_in(2) ? usual_packet_size : static_cast<int64_t>(random.below(70));
    res.meta_offset = random.pick<int64_t>({0, -4, -8});
    res.data_meta_offset = res.meta_offset;
    res.registers.at(1) = ConcreteValue::pointer(T_CTX, 0);
    res.registers.at(9) = ConcreteValue::pointer(T_CTX, 0);
    res.registers.at(10) = ConcreteValue::pointer(T_STACK, context.runtime().total_stack_size());
    if (!pointers) {
        res.registers.at(0) = initial_value();
    }
    for (const int i : {6, 7, 8}) {
        res.registers.at(i) = pointers ? initial_pointer_to_memory() : initial_value();
    }
    for (const int distance : {8, 16, 24, 32}) {
        if (random.one_in(4)) {
            continue;
        }
        const ConcreteValue value =
            random.one_in(4) ? res.registers.at(6 + random.below(3)) : ConcreteValue::number(random.below(500));
        machine.spill(res, context.runtime().total_stack_size() - distance, value);
    }
    return res;
}

void Scenario::fail(const Branch& branch, const ConcreteState& run, const std::string& what) const {
    std::stringstream ss;
    ss << what << "\n";
    for (const std::string& line : branch.history) {
        ss << "    " << line << "\n";
    }
    ss << "  The run:   " << to_string(run) << "\n";
    ss << "  The state: " << branch.state << "\n";
    throw Disagreement{ss.str()};
}

void Scenario::require_containment(const Branch& branch) const {
    if (verbose) {
        std::cout << "    " << branch.history.back() << "\n        " << branch.state << "\n";
    }
    const PrintedState printed{branch.state};
    for (const ConcreteState& run : branch.runs) {
        if (const auto untrue = printed.untrue_of(run)) {
            fail(branch, run, "The state after the last line does not contain the run. It says " + *untrue);
        }
    }
}

/// Adds what happened to `other` to the history of `branch`, and then `operation`.
static void append_history(std::vector<std::string>& history, const std::vector<std::string>& other,
                           const std::string& operation) {
    history.emplace_back("the other branch:");
    for (const std::string& line : other) {
        history.push_back("  " + line);
    }
    history.push_back(operation);
}

void Scenario::combine(Branch& branch, Branch& other) {
    Branch res{.state = branch.state, .runs = branch.runs, .history = branch.history};
    const auto add_runs_of_other = [&] { res.runs.insert(res.runs.end(), other.runs.begin(), other.runs.end()); };
    switch (random.below(5)) {
    case 0:
        statistics.joins++;
        append_history(res.history, other.history, "join");
        res.state |= other.state;
        add_runs_of_other();
        break;
    case 1: {
        statistics.widenings++;
        const bool with_join = random.one_in(2);
        append_history(res.history, other.history, with_join ? "widen with the join" : "widen");
        res.state = branch.state.widen(with_join ? branch.state | other.state : other.state);
        add_runs_of_other();
        break;
    }
    case 2: {
        statistics.meets++;
        append_history(res.history, other.history, "meet");
        res.state = branch.state & other.state;
        const PrintedState printed{other.state};
        std::erase_if(res.runs, [&](const ConcreteState& run) { return printed.untrue_of(run).has_value(); });
        break;
    }
    case 3:
        statistics.meets++;
        append_history(res.history, other.history, "join, then meet with the state before it");
        res.state = (branch.state | other.state) & branch.state;
        break;
    default:
        statistics.narrowings++;
        append_history(res.history, other.history, "join, then narrow with the state before it");
        res.state = (branch.state | other.state).narrow(branch.state);
        break;
    }
    require_containment(res);
    if (res.runs.empty()) {
        // No run is in both branches. Nothing more would be checked, so go on without the meet.
        return;
    }
    while (res.runs.size() > MAX_RUNS) {
        res.runs.erase(res.runs.begin() + static_cast<std::ptrdiff_t>(random.below(res.runs.size())));
    }
    branch = std::move(res);
    if (random.one_in(4)) {
        other = branch;
    }
}

static const Instruction& parse(const std::string& line, const AnalysisContext& context) {
    static std::map<std::string, Instruction> parsed;
    const auto found = parsed.find(line);
    if (found != parsed.end()) {
        return found->second;
    }
    const Instruction ins = parse_instruction(line, {}, context.program_info().type);
    const auto* call = std::get_if<Call>(&ins);
    if (std::holds_alternative<Undefined>(ins) || (call && !resolve(*call, context.program_info()).is_supported)) {
        // Were it skipped, the fuzzer would silently test less than it seems to.
        throw std::logic_error("the generator wrote something that is no instruction: " + line);
    }
    return parsed.emplace(line, ins).first->second;
}

void Scenario::execute(Branch& branch, const std::vector<std::string>& lines) {
    for (const std::string& line : lines) {
        const Instruction& ins = parse(line, context);
        for (const Assertion& assertion : get_assertions(ins, context.program_info(), context.runtime(), Label{0})) {
            if (const auto error = ebpf_domain_check(branch.state, assertion, Label{0}, context)) {
                // The analysis may refuse anything. Go on as if the instruction were not there.
                statistics.instructions[kind_of(ins)].rejected++;
                if (verbose) {
                    std::cout << "    (rejected: " << line << ": " << error->message << ")\n";
                }
                return;
            }
        }
        statistics.instructions[kind_of(ins)].accepted++;
        std::vector<ConcreteState> runs;
        for (const ConcreteState& before : branch.runs) {
            ConcreteState run = before;
            try {
                if (machine.step(run, ins)) {
                    runs.push_back(std::move(run));
                }
            } catch (const NotModelled&) {
                // This run ends here.
            } catch (const UnsafeOperation& e) {
                fail(branch, before,
                     "The checks accept `" + line + "` after the last line, but in the run: " + e.what());
            }
        }
        ebpf_domain_transform(branch.state, ins, context);
        branch.runs = std::move(runs);
        branch.history.push_back(line);
        if (branch.runs.empty()) {
            return;
        }
        require_containment(branch);
    }
}

void Scenario::run() {
    statistics.scenarios++;
    const int64_t usual_packet_size = random.pick<int64_t>({0, 4, 14, 20, 64});
    for (Branch& branch : branches) {
        for (uint64_t remaining = 1 + random.below(3); remaining > 0; remaining--) {
            branch.runs.push_back(initial_run(usual_packet_size));
            branch.state |= describe(branch.runs.back(), context);
            branch.history.push_back("a run starts in " + to_string(branch.runs.back()));
        }
        require_containment(branch);
    }
    for (int i = 0; i < STEPS; i++) {
        const uint64_t chosen = random.below(2);
        Branch& branch = branches.at(chosen);
        Branch& other = branches.at(1 - chosen);
        if (branch.runs.empty()) {
            branch = other;
        }
        if (branch.runs.empty()) {
            return;
        }
        if (!other.runs.empty() && random.one_in(8)) {
            combine(branch, other);
        } else {
            Generator generator{random, branch.runs.front()};
            const std::vector<std::string> lines = pointers ? generator.through_pointers() : generator.any();
            execute(branch, lines);
        }
    }
}

int main(const int argc, char** argv) {
    CLI::App app{"Compare the analysis with random concrete runs"};

    uint64_t first_seed = 1;
    app.add_option("--seed", first_seed, "The first seed")->capture_default_str();

    uint64_t count = 1;
    app.add_option("--count", count, "How many seeds to try, each a scenario or a program of its own")
        ->capture_default_str();

    bool programs = false;
    app.add_flag("--programs", programs, "Analyze and run whole programs, instead of single instructions");

    bool verbose = false;
    app.add_flag("-v", verbose, "Print every step, and the state after it; or every program, and the verdict");

    CLI11_PARSE(app, argc, argv);

    const ThreadLocalGuard clear_thread_local_state;
    const AnalysisContext context = make_context();
    if (programs) {
        ProgramStatistics statistics;
        const int failures = check_seeds(first_seed, count, [&](const uint64_t seed) {
            check_random_program(seed, context.program_info(), statistics, verbose);
        });
        std::cout << statistics.accepted << " programs accepted, " << statistics.rejected << " rejected ("
                  << statistics.seen_unsafe << " of them seen to be unsafe), " << statistics.states
                  << " states compared, " << statistics.iterations << " iterations of loops, " << failures
                  << " failures\n"
                  << statistics.runs << " runs, " << statistics.runs_not_modelled
                  << " of them ended at an instruction that is not modelled, " << statistics.runs_cut_off
                  << " after too many steps\n";
        return failures ? 1 : 0;
    }
    Statistics statistics;
    const int failures = check_seeds(first_seed, count,
                                     [&](const uint64_t seed) { Scenario{seed, context, statistics, verbose}.run(); });
    for (const auto& [kind, verdicts] : statistics.instructions) {
        std::cout << kind << ": " << verdicts.accepted << " accepted, " << verdicts.rejected << " rejected\n";
    }
    std::cout << statistics.scenarios << " scenarios, " << statistics.joins << " joins, " << statistics.widenings
              << " widenings, " << statistics.meets << " meets, " << statistics.narrowings << " narrowings, "
              << failures << " failures\n";
    return failures ? 1 : 0;
}
