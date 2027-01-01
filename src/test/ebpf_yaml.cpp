// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <bit>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <map>
#include <ranges>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <variant>

#include <yaml-cpp/yaml.h>

#include "config.hpp"
#include "ebpf_verifier.hpp"
#include "ir/syntax.hpp"
#include "linux/linux_platform.hpp"
#include "string_constraints.hpp"
#include "test/ebpf_yaml.hpp"
#include "test/parse.hpp"
#include "verifier.hpp"

using std::string;
using std::vector;

namespace prevail {
// The YAML tests for Call depend on Linux prototypes.
// parse_instruction() in asm_parse.cpp explicitly uses
// g_ebpf_platform_linux when parsing Call instructions
// so we do the same here.

static EbpfProgramType ebpf_get_program_type(const string& section, const string& path) {
    return g_ebpf_platform_linux.get_program_type(section, path);
}

static EbpfMapType ebpf_get_map_type(const uint32_t platform_specific_type) {
    return g_ebpf_platform_linux.get_map_type(platform_specific_type);
}

// A test case declares its own context and names no Linux program type. To the Linux helper tables it is a
// program of unknown type, which may call what some program type may.
static EbpfProgramType as_linux_program_type(EbpfProgramType program_type) {
    program_type.name = linux_unknown_program_type.name;
    return program_type;
}

static EbpfHelperPrototype ebpf_get_helper_prototype(const int32_t n, const EbpfProgramType& program_type) {
    return g_ebpf_platform_linux.get_helper_prototype(n, as_linux_program_type(program_type));
}

static bool ebpf_is_helper_usable(const int32_t n, const EbpfProgramType& program_type) {
    return g_ebpf_platform_linux.is_helper_usable(n, as_linux_program_type(program_type));
}

static std::optional<int32_t> ebpf_resolve_builtin_call(const std::string& name) {
    if (!g_ebpf_platform_linux.resolve_builtin_call) {
        return std::nullopt;
    }
    return g_ebpf_platform_linux.resolve_builtin_call(name);
}

static std::optional<KsymBtfId> ebpf_resolve_ksym_btf_id(const std::string& name) {
    if (!g_ebpf_platform_linux.resolve_ksym_btf_id) {
        return std::nullopt;
    }
    return g_ebpf_platform_linux.resolve_ksym_btf_id(name);
}

static std::optional<ResolvedCall> ebpf_get_builtin_call(const int32_t id) {
    if (!g_ebpf_platform_linux.get_builtin_call) {
        return std::nullopt;
    }
    return g_ebpf_platform_linux.get_builtin_call(id);
}

static std::optional<ResolvedCall> ebpf_resolve_kfunc_call(const int32_t btf_id, const int16_t module,
                                                           const EbpfProgramType& program_type, std::string* why_not) {
    if (!g_ebpf_platform_linux.resolve_kfunc_call) {
        return std::nullopt;
    }
    return g_ebpf_platform_linux.resolve_kfunc_call(btf_id, module, program_type, why_not);
}

static void ebpf_parse_maps_section(vector<EbpfMapDescriptor>&, const char*, size_t, int, const ebpf_platform_t*,
                                    const VerifierOptions&) {}

static EbpfMapDescriptor test_map_descriptor = {.original_fd = 0,
                                                .type = 0,
                                                .key_size = sizeof(uint32_t),
                                                .value_size = sizeof(uint32_t),
                                                .max_entries = 4,
                                                .inner_map_fd = 0};

// Returns the shared fake descriptor regardless of map_fd: yaml tests do not exercise
// map lookup, so (unlike the Linux implementation) this stub never throws.
static const EbpfMapDescriptor& ebpf_get_map_descriptor(int, const std::vector<EbpfMapDescriptor>&) {
    return test_map_descriptor;
}

ebpf_platform_t g_platform_test = {.get_program_type = ebpf_get_program_type,
                                   .get_helper_prototype = ebpf_get_helper_prototype,
                                   .is_helper_usable = ebpf_is_helper_usable,
                                   .resolve_builtin_call = ebpf_resolve_builtin_call,
                                   .resolve_ksym_btf_id = ebpf_resolve_ksym_btf_id,
                                   .get_builtin_call = ebpf_get_builtin_call,
                                   .resolve_kfunc_call = ebpf_resolve_kfunc_call,
                                   .map_record_size = 0,
                                   .parse_maps_section = ebpf_parse_maps_section,
                                   .get_map_descriptor = ebpf_get_map_descriptor,
                                   .get_map_type = ebpf_get_map_type,
                                   .sock_common_layout = g_ebpf_platform_linux.sock_common_layout,
                                   .sock_layout = g_ebpf_platform_linux.sock_layout,
                                   .tcp_sock_layout = g_ebpf_platform_linux.tcp_sock_layout,
                                   .supported_conformance_groups = bpf_conformance_groups_t::default_groups |
                                                                   bpf_conformance_groups_t::packet |
                                                                   bpf_conformance_groups_t::callx,
                                   // The context that a test case declares is memory.
                                   .runs_ctx_access_as_written = true};

static EbpfProgramType make_program_type(const string& name, const ebpf_ctx_descriptor_t* ctx_descriptor) {
    return EbpfProgramType{.name = name,
                           .ctx_descriptor = ctx_descriptor,
                           .platform_specific_data = 0,
                           .section_prefixes = {},
                           .is_privileged = false,
                           .ctx_writable = true,
                           // The test declares the context, so the packet group alone decides LD_ABS/LD_IND.
                           .legacy_packet_access = true,
                           .packet_writable = true};
}

// An invariant that does not state a register's shared_access lets the program read and write the shared memory
// the register may point to, as a map without access flags does.
static StringInvariant with_default_shared_access(const StringInvariant& inv) {
    if (inv.is_bottom()) {
        return inv;
    }
    std::set<string> constraints = inv.value();
    for (int i = 0; i <= R10_STACK_POINTER; i++) {
        const string access = "r" + std::to_string(i) + ".shared_access";
        if (std::ranges::none_of(constraints, [&](const string& c) { return c.find(access) != string::npos; })) {
            constraints.insert(access + "=" + std::to_string(static_cast<int>(EbpfMapAccess::read_write)));
        }
    }
    return StringInvariant{std::move(constraints)};
}

// Parse a textual invariant and lift it to an EbpfDomain. The shared parsing core
// used by both the entry-domain and observation-domain bridges below.
static EbpfDomain parse_string_invariant_to_domain(const StringInvariant& inv, const AnalysisContext& context) {
    if (inv.is_bottom()) {
        return EbpfDomain::bottom();
    }
    return EbpfDomain::from_constraints(parse_linear_constraints(with_default_shared_access(inv).value()), context);
}

// Test-only bridge for entry-domain construction. Resets the SplitDBM
// thread-local scratch buffer before parsing so peak memory stays bounded
// across test cases that don't wrap with ThreadLocalGuard
// (run_conformance_test_case is one such caller). When
// `setup_constraints` is on, composes the parsed invariant with
// `setup_entry()` so the entry state carries the standard BPF entry
// preconditions (r10 = stack pointer, etc.) on top of whatever the
// test specified.
static EbpfDomain string_invariant_to_entry_domain(const StringInvariant& inv, const AnalysisContext& context) {
    ebpf_verifier_clear_thread_local_state();
    EbpfDomain dom = parse_string_invariant_to_domain(inv, context);
    if (context.runtime().setup_constraints && !dom.is_bottom()) {
        dom = dom & EbpfDomain::setup_entry(false, context);
    }
    return dom;
}

// Test-only bridge for observation-domain construction, called after
// analyze() has produced invariants. Skips the scratch reset because
// analysis is done and the next entry build will reset if it cares.
static EbpfDomain string_invariant_to_observation_domain(const StringInvariant& inv, const AnalysisContext& context) {
    return parse_string_invariant_to_domain(inv, context);
}

static std::set<string> vector_to_set(const vector<string>& s) {
    std::set<string> res;
    for (const auto& item : s) {
        res.insert(item);
    }
    return res;
}

std::set<string> operator-(const std::set<string>& a, const std::set<string>& b) {
    std::set<string> res;
    std::ranges::set_difference(a, b, std::inserter(res, res.begin()));
    return res;
}

static StringInvariant read_invariant(const vector<string>& raw_invariant) {
    std::set<string> res = vector_to_set(raw_invariant);
    if (res == std::set<string>{"_|_"}) {
        return StringInvariant{};
    }
    return StringInvariant{std::move(res)};
}

static Label parse_label_scalar(const YAML::Node& node) {
    if (!node.IsDefined() || node.IsNull() || !node.IsScalar()) {
        throw RuntimeInputError("Invalid observation label; expected scalar 'entry'/'exit' or instruction index");
    }

    const auto s = node.as<string>();
    if (s == "entry") {
        return Label::entry;
    }
    if (s == "exit") {
        return Label::exit;
    }

    try {
        size_t pos = 0;
        const int index = std::stoi(s, &pos);
        if (pos != s.size()) {
            throw RuntimeInputError("Invalid observation label: " + s);
        }
        if (index < 0) {
            throw RuntimeInputError("Invalid observation label: " + s);
        }
        return Label{index};
    } catch (const std::exception&) {
        throw RuntimeInputError("Invalid observation label: " + s);
    }
}

static InvariantPoint parse_point(const YAML::Node& node) {
    if (!node.IsDefined() || node.IsNull()) {
        return InvariantPoint::pre;
    }
    const auto s = node.as<string>();
    if (s == "pre") {
        return InvariantPoint::pre;
    }
    if (s == "post") {
        return InvariantPoint::post;
    }
    throw RuntimeInputError("Invalid observation point: " + s);
}

static ObservationCheckMode parse_mode(const YAML::Node& node) {
    if (!node.IsDefined() || node.IsNull()) {
        return ObservationCheckMode::consistent;
    }
    const auto s = node.as<string>();
    if (s == "consistent") {
        return ObservationCheckMode::consistent;
    }
    if (s == "entailed") {
        return ObservationCheckMode::entailed;
    }
    throw RuntimeInputError("Invalid observation mode: " + s);
}

// A key that nothing reads is an error: with a misspelled `messages` or `observe`, a case would pass without
// checking what it says it checks.
static void require_known_keys(const YAML::Node& node, const std::initializer_list<std::string_view> known) {
    for (const auto& entry : node) {
        const auto key = entry.first.as<string>();
        if (std::ranges::find(known, key) == known.end()) {
            throw RuntimeInputError("unknown key '" + key + "'");
        }
    }
}

static std::vector<TestCase::Observation> parse_observations(const YAML::Node& observe_node) {
    std::vector<TestCase::Observation> res;
    if (!observe_node.IsDefined() || observe_node.IsNull()) {
        return res;
    }
    if (!observe_node.IsSequence()) {
        throw RuntimeInputError("observe must be a sequence");
    }
    for (const auto& item : observe_node) {
        if (!item.IsMap()) {
            throw RuntimeInputError("observe item must be a map");
        }
        require_known_keys(item, {"at", "point", "mode", "constraints"});
        const Label label = parse_label_scalar(item["at"]);
        const InvariantPoint point = parse_point(item["point"]);
        const ObservationCheckMode mode = parse_mode(item["mode"]);
        const YAML::Node constraints_node = item["constraints"];
        if (!constraints_node.IsDefined() || constraints_node.IsNull()) {
            throw RuntimeInputError("observe item missing required 'constraints' field");
        }
        if (!constraints_node.IsSequence()) {
            throw RuntimeInputError("observe.constraints must be a sequence of strings");
        }
        const auto constraints_vec = constraints_node.as<vector<string>>();
        TestCase::Observation obs;
        obs.label = label;
        obs.point = point;
        obs.mode = mode;
        obs.constraints = read_invariant(constraints_vec);
        res.push_back(std::move(obs));
    }
    return res;
}

struct RawTestCase {
    string test_case;
    std::set<string> options;
    vector<string> pre;
    vector<std::tuple<string, vector<string>>> raw_blocks;
    vector<string> post;
    std::set<string> messages;
    YAML::Node observe;
};

static vector<string> parse_block(const YAML::Node& block_node) {
    vector<string> block;
    std::istringstream is{block_node.as<string>()};
    string line;
    while (std::getline(is, line)) {
        block.emplace_back(line);
    }
    return block;
}

static auto parse_code(const YAML::Node& code_node) {
    vector<std::tuple<string, vector<string>>> res;
    for (const auto& item : code_node) {
        res.emplace_back(item.first.as<string>(), parse_block(item.second));
    }
    return res;
}

static std::set<string> as_set_empty_default(const YAML::Node& optional_node) {
    if (!optional_node.IsDefined() || optional_node.IsNull()) {
        return {};
    }
    return vector_to_set(optional_node.as<vector<string>>());
}

static std::optional<string> as_optional_string(const YAML::Node& optional_node) {
    if (!optional_node.IsDefined() || optional_node.IsNull()) {
        return std::nullopt;
    }
    return optional_node.as<string>();
}

static RawTestCase parse_case(const YAML::Node& case_node) {
    require_known_keys(case_node,
                       {"test-case", "expected-exception", "options", "pre", "code", "post", "messages", "observe"});
    return RawTestCase{
        .test_case = case_node["test-case"].as<string>(),
        .options = as_set_empty_default(case_node["options"]),
        .pre = case_node["pre"].as<vector<string>>(),
        .raw_blocks = parse_code(case_node["code"]),
        .post = case_node["post"].as<vector<string>>(),
        .messages = as_set_empty_default(case_node["messages"]),
        .observe = case_node["observe"],
    };
}

// A line that is no instruction is an error of the test, not a program with an undefined instruction in it.
static Instruction parse_code_line(const string& line, const std::map<string, Label>& label_name_to_label) {
    const string context = "cannot parse instruction '" + line + "'";
    Instruction ins = Undefined{0};
    try {
        ins = parse_instruction(line, label_name_to_label, {});
    } catch (const RuntimeInputError& e) {
        throw RuntimeInputError(context + ": " + e.what());
    }
    if (std::holds_alternative<Undefined>(ins)) {
        throw RuntimeInputError(context);
    }
    return ins;
}

static InstructionSeq raw_cfg_to_instruction_seq(const vector<std::tuple<string, vector<string>>>& raw_blocks) {
    std::map<string, Label> label_name_to_label;

    int label_index = 0;
    for (const auto& [label_name, raw_block] : raw_blocks) {
        label_name_to_label.emplace(label_name, label_index);
        // don't count large instructions as 2
        label_index += gsl::narrow<int>(raw_block.size());
    }

    InstructionSeq res;
    label_index = 0;
    for (const auto& [label_name, raw_block] : raw_blocks) {
        for (const string& line : raw_block) {
            res.emplace_back(label_index, parse_code_line(line, label_name_to_label), std::optional<btf_line_info_t>());
            label_index++;
        }
    }
    return res;
}

static VerifierOptions raw_options_to_options(const std::set<string>& raw_options) {
    VerifierOptions options{};

    // Use ~simplify for YAML tests unless otherwise specified.
    options.verbosity_opts.simplify = false;

    // All YAML tests use !setup_constraints.
    options.runtime.setup_constraints = false;

    // Default to the machine's native endianness.
    options.runtime.big_endian = std::endian::native == std::endian::big;

    // Permit test cases to not have an exit instruction.
    options.must_have_exit = false;

    for (const string& name : raw_options) {
        if (name == "!allow_division_by_zero") {
            options.runtime.allow_division_by_zero = false;
        } else if (name == "termination") {
            options.runtime.check_for_termination = true;
        } else if (name == "strict") {
            options.runtime.strict = true;
        } else if (name == "simplify") {
            options.verbosity_opts.simplify = true;
        } else if (name == "big_endian") {
            options.runtime.big_endian = true;
        } else if (name == "!big_endian") {
            options.runtime.big_endian = false;
        } else if (const auto eq = name.find('='); eq != string::npos) {
            // The integer limits of RuntimeConfig, by the name of the field (stack_size is the size of each
            // stack frame; the whole stack is max_call_stack_frames of them).
            static const std::map<string, int RuntimeConfig::*> int_options{
                {"stack_size", &RuntimeConfig::subprogram_stack_size},
                {"max_call_stack_frames", &RuntimeConfig::max_call_stack_frames},
                {"max_inlined_calls", &RuntimeConfig::max_inlined_calls},
                {"max_packet_size", &RuntimeConfig::max_packet_size},
                {"max_loop_nesting_depth", &RuntimeConfig::max_loop_nesting_depth},
                {"max_loop_iterations", &RuntimeConfig::max_loop_iterations},
                {"max_map_fd_range", &RuntimeConfig::max_map_fd_range},
            };
            const auto field = int_options.find(name.substr(0, eq));
            if (field == int_options.end()) {
                throw RuntimeInputError("Unknown option: " + name);
            }
            options.runtime.*(field->second) = std::stoi(name.substr(eq + 1));
            options.runtime.validate();
        } else {
            throw RuntimeInputError("Unknown option: " + name);
        }
    }
    return options;
}

static TestCase read_case(const RawTestCase& raw_case) {
    return TestCase{.name = raw_case.test_case,
                    .options = raw_options_to_options(raw_case.options),
                    .assumed_pre_invariant = read_invariant(raw_case.pre),
                    .instruction_seq = raw_cfg_to_instruction_seq(raw_case.raw_blocks),
                    .expected_post_invariant = read_invariant(raw_case.post),
                    .expected_messages = raw_case.messages,
                    .observations = parse_observations(raw_case.observe)};
}

vector<TestCase> read_yaml_suite(std::istream& input, const string& path) {
    vector<TestCase> res;
    std::set<string> names;
    try {
        for (const YAML::Node& config : YAML::LoadAll(input)) {
            const auto name = config["test-case"].as<string>();
            // Each case is a Catch2 section, and Catch2 runs only one of the sections that share a name.
            if (!names.insert(name).second) {
                throw RuntimeInputError("in YAML suite " + path + ": two test cases are named '" + name + "'");
            }
            if (const auto expected_exception = as_optional_string(config["expected-exception"])) {
                TestCase tc;
                tc.name = name;
                tc.expected_exception = expected_exception;

                try {
                    (void)read_case(parse_case(config));
                    tc.actual_exception = std::nullopt;
                } catch (const RuntimeInputError& ex) {
                    tc.actual_exception = ex.what();
                } catch (const YAML::Exception& ex) {
                    tc.actual_exception = std::string("in YAML suite ") + path + ": " + ex.what();
                }
                // InternalError (and any other unexpected exception) is *not* caught
                // here so a Prevail bug cannot match an `expected-exception` clause.

                res.push_back(std::move(tc));
            } else {
                try {
                    res.push_back(read_case(parse_case(config)));
                } catch (const RuntimeInputError& e) {
                    throw RuntimeInputError("in YAML suite " + path + ", test case '" + name + "': " + e.what());
                }
            }
        }
    } catch (const YAML::Exception& e) {
        // yaml-cpp's what() includes line/column when available.
        throw RuntimeInputError("in YAML suite " + path + ": " + e.what());
    }
    return res;
}

template <typename T>
static Diff<T> make_diff(const T& actual, const T& expected) {
    return Diff<T>{
        .unexpected = actual - expected,
        .unseen = expected - actual,
    };
}

std::string conclusions(const AnalysisSummary& summary) {
    std::ostringstream os;
    os << (summary.failed ? "failed" : "passed");
    if (summary.first_error) {
        os << ", " << to_string(*summary.first_error);
    }
    os << ", loop count " << summary.max_loop_count << ", call depth " << summary.max_call_depth << ", context size "
       << summary.required_context_size << ", exit value " << summary.exit_value;
    return os.str();
}

std::optional<Failure> run_yaml_test_case(TestCase test_case, bool debug) {
    if (test_case.expected_exception.has_value()) {
        const std::set<string> expected_messages{"Exception: " + *test_case.expected_exception};
        std::set<string> actual_messages;
        if (test_case.actual_exception.has_value()) {
            actual_messages.insert("Exception: " + *test_case.actual_exception);
        }
        if (actual_messages == expected_messages) {
            return {};
        }
        return Failure{
            .invariant = make_diff(StringInvariant::top().to_lines(), StringInvariant::top().to_lines()),
            .messages = make_diff(actual_messages, expected_messages),
        };
    }

    ThreadLocalGuard clear_thread_local_state;
    test_case.options.verbosity_opts.print_failures = true;
    if (debug) {
        test_case.options.verbosity_opts.print_invariants = true;
    }

    ebpf_ctx_descriptor_t ctx_descriptor{64, 0, 4, -1};
    EbpfProgramType program_type = make_program_type(test_case.name, &ctx_descriptor);

    ProgramInfo info{.platform = &g_platform_test, .type = program_type};
    info.map_descriptors.get_mutable().push_back(test_map_descriptor);
    try {
        Program prog = Program::from_sequence(test_case.instruction_seq, info, test_case.options);
        const AnalysisContext context{std::move(prog), test_case.options};
        const EbpfDomain entry = string_invariant_to_entry_domain(test_case.assumed_pre_invariant, context);
        const AnalysisResult result = analyze(entry, context);
        const StringInvariant actual_last_invariant = result.invariant_at(Label::exit);
        std::set<string> actual_messages;
        const auto first_error = result.find_first_error();
        if (first_error) {
            actual_messages.insert(to_string(*first_error));
        }
        if (result.failed != first_error.has_value()) {
            // A case states its verdict by the error that it expects, or by expecting none.
            actual_messages.insert(result.failed ? "rejected without an error" : "accepted with an error");
        }
        for (const auto& [label, msgs] : result.find_unreachable(context.program)) {
            for (const auto& msg : msgs) {
                actual_messages.insert(msg);
            }
        }

        // summarize() forgets the states and must conclude the same.
        const AnalysisSummary summary = summarize(entry, context);
        if (conclusions(summary) != conclusions(result)) {
            actual_messages.insert("summarize() concludes otherwise: " + conclusions(summary));
        }

        // Evaluate optional observation checks.
        for (const auto& obs : test_case.observations) {
            const EbpfDomain observed = string_invariant_to_observation_domain(obs.constraints, context);
            const ObservationCheckResult check =
                result.check_observation_at_label(obs.label, obs.point, observed, obs.mode);
            if (!check.ok) {
                const std::string point_s = (obs.point == InvariantPoint::pre) ? "pre" : "post";
                const std::string mode_s = (obs.mode == ObservationCheckMode::consistent) ? "consistent" : "entailed";
                // Keep the message stable for YAML expectations; details are available via debug logging.
                actual_messages.insert(to_string(obs.label) + ": observation " + mode_s + " failed at " + point_s);
                if (debug && !check.message.empty()) {
                    std::cout << "Observation check failed at " << obs.label << " (" << point_s << ", " << mode_s
                              << "): " << check.message << "\n";
                }
            }
        }

        if (actual_last_invariant == test_case.expected_post_invariant &&
            actual_messages == test_case.expected_messages) {
            return {};
        }
        return Failure{
            .invariant = make_diff(actual_last_invariant.to_lines(), test_case.expected_post_invariant.to_lines()),
            .messages = make_diff(actual_messages, test_case.expected_messages),
        };
    } catch (InvalidControlFlow& ex) {
        const std::set<string> actual_messages{ex.what()};
        if (test_case.expected_post_invariant == StringInvariant::top() &&
            actual_messages == test_case.expected_messages) {
            return {};
        }
        return Failure{
            .invariant = make_diff(StringInvariant::top().to_lines(), test_case.expected_post_invariant.to_lines()),
            .messages = make_diff(actual_messages, test_case.expected_messages),
        };
    } catch (const std::exception& ex) {
        const std::set<string> actual_messages{std::string{"Exception: "} + ex.what()};
        return Failure{
            .invariant = make_diff(StringInvariant::top().to_lines(), test_case.expected_post_invariant.to_lines()),
            .messages = make_diff(actual_messages, test_case.expected_messages),
        };
    }
}

template <std::signed_integral TS>
void add_stack_variable(std::set<std::string>& more, int& offset, const std::vector<std::byte>& memory_bytes,
                        const int total_stack_size) {
    using TU = std::make_unsigned_t<TS>;
    constexpr size_t size = sizeof(TS);
    static_assert(sizeof(TU) == size);
    const auto src = memory_bytes.data() + offset + memory_bytes.size() - total_stack_size;
    TS svalue;
    std::memcpy(&svalue, src, size);
    TU uvalue;
    std::memcpy(&uvalue, src, size);
    const auto range = "s[" + std::to_string(offset) + "..." + std::to_string(offset + size - 1) + "]";
    more.insert(range + ".svalue=" + std::to_string(svalue));
    more.insert(range + ".uvalue=" + std::to_string(uvalue));
    offset += size;
}

StringInvariant stack_contents_invariant(const std::vector<std::byte>& memory_bytes, const int total_stack_size) {
    std::set<std::string> more = {"r1.type=stack",
                                  "r1.stack_offset=" + std::to_string(total_stack_size - memory_bytes.size()),
                                  "r1.stack_numeric_size=" + std::to_string(memory_bytes.size()),
                                  "r1.stack_frame_top=" + std::to_string(total_stack_size),
                                  "r10.type=stack",
                                  "r10.stack_offset=" + std::to_string(total_stack_size),
                                  "r10.stack_frame_top=" + std::to_string(total_stack_size),
                                  "s[" + std::to_string(total_stack_size - memory_bytes.size()) + "..." +
                                      std::to_string(total_stack_size - 1) + "].type=number"};

    int offset = total_stack_size - gsl::narrow<int>(memory_bytes.size());
    if (offset % 2 != 0) {
        add_stack_variable<int8_t>(more, offset, memory_bytes, total_stack_size);
    }
    if (offset % 4 != 0) {
        add_stack_variable<int16_t>(more, offset, memory_bytes, total_stack_size);
    }
    if (offset % 8 != 0) {
        add_stack_variable<int32_t>(more, offset, memory_bytes, total_stack_size);
    }
    while (offset < total_stack_size) {
        add_stack_variable<int64_t>(more, offset, memory_bytes, total_stack_size);
    }

    return StringInvariant(std::move(more));
}

// Helper to convert uint8_t memory to stack invariant
static StringInvariant stack_contents_invariant(const std::vector<uint8_t>& memory_bytes, const int total_stack_size) {
    std::vector<std::byte> bytes(memory_bytes.size());
    std::ranges::transform(memory_bytes, bytes.begin(), [](uint8_t b) { return static_cast<std::byte>(b); });
    return stack_contents_invariant(bytes, total_stack_size);
}

ConformanceTestResult run_conformance_test_case(const std::vector<uint8_t>& memory_bytes,
                                                std::span<const EbpfInst> instructions, bool debug) {
    VerifierOptions options{};
    ebpf_ctx_descriptor_t ctx_descriptor{64, -1, -1, -1};
    EbpfProgramType program_type = make_program_type("conformance_check", &ctx_descriptor);

    ProgramInfo info{.platform = &g_platform_test, .type = program_type};

    std::vector<EbpfInst> insts(instructions.begin(), instructions.end());

    StringInvariant pre_invariant = StringInvariant::top();

    if (!memory_bytes.empty()) {
        if (memory_bytes.size() > to_unsigned(options.runtime.total_stack_size())) {
            std::cerr << "memory size overflow\n";
            return {};
        }
        pre_invariant = pre_invariant + stack_contents_invariant(memory_bytes, options.runtime.total_stack_size());
    }
    RawProgram raw_prog{.prog = insts};
    ebpf_platform_t platform = g_ebpf_platform_linux;
    platform.supported_conformance_groups |= bpf_conformance_groups_t::callx;
    raw_prog.info.platform = &platform;

    // Convert the raw program section to a set of instructions.
    std::variant<InstructionSeq, std::string> prog_or_error = unmarshal(raw_prog, {});
    if (auto prog = std::get_if<std::string>(&prog_or_error)) {
        std::cerr << "unmarshaling error at " << *prog << "\n";
        return ConformanceTestResult{.success = false, .r0_value = Interval::top(), .error_reason = *prog};
    }

    const InstructionSeq& inst_seq = std::get<InstructionSeq>(prog_or_error);

    if (debug) {
        print(inst_seq, std::cout, {});
        options.verbosity_opts.print_failures = true;
        options.verbosity_opts.print_invariants = true;
        options.verbosity_opts.simplify = false;
    }

    try {
        Program prog = Program::from_sequence(inst_seq, info, options);
        const AnalysisContext context{std::move(prog), options};
        const EbpfDomain entry = string_invariant_to_entry_domain(pre_invariant, context);
        const AnalysisResult result = analyze(entry, context);
        return ConformanceTestResult{.success = !result.failed, .r0_value = result.exit_value};
    } catch (const std::exception& ex) {
        // Catch exceptions thrown in ebpf_domain.cpp.
        return ConformanceTestResult{.success = false, .r0_value = Interval::top(), .error_reason = ex.what()};
    }
}

void print_failure(const Failure& failure, std::ostream& os) {
    constexpr auto INDENT = "  ";
    if (!failure.invariant.unexpected.empty()) {
        os << "Unexpected properties:\n";
        for (const auto& item : failure.invariant.unexpected) {
            os << INDENT << item << "\n";
        }
    } else {
        os << "Unexpected properties: None\n";
    }
    if (!failure.invariant.unseen.empty()) {
        os << "Unseen properties:\n";
        for (const auto& item : failure.invariant.unseen) {
            os << INDENT << item << "\n";
        }
    } else {
        os << "Unseen properties: None\n";
    }

    if (!failure.messages.unexpected.empty()) {
        os << "Unexpected messages:\n";
        for (const auto& item : failure.messages.unexpected) {
            os << INDENT << item << "\n";
        }
    } else {
        os << "Unexpected messages: None\n";
    }

    if (!failure.messages.unseen.empty()) {
        os << "Unseen messages:\n";
        for (const auto& item : failure.messages.unseen) {
            os << INDENT << item << "\n";
        }
    } else {
        os << "Unseen messages: None\n";
    }
}

void foreach_suite(const string& path, const std::function<void(const TestCase&)>& f) {
    static std::map<string, vector<TestCase>> cache;
    auto [it, inserted] = cache.try_emplace(path);
    if (inserted) {
        try {
            std::ifstream input{path};
            if (!input) {
                throw RuntimeInputError("could not open YAML suite: " + path);
            }
            it->second = read_yaml_suite(input, path);
        } catch (...) {
            cache.erase(it);
            throw;
        }
    }
    for (const TestCase& test_case : it->second) {
        f(test_case);
    }
}
} // namespace prevail
