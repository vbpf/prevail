// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <cassert>
#include <limits>
#include <map>
#include <regex>
#include <sstream>
#include <string>

#include <gsl/narrow>

#include "arith/dsl_syntax.hpp"
#include "arith/linear_constraint.hpp"
#include "crab/type_encoding.hpp"
#include "crab/var_registry.hpp"
#include "platform.hpp"
#include "string_constraints.hpp"
#include "test/parse.hpp"

using std::regex;
using std::regex_match;

namespace prevail {
#define REG R"_(\s*(r\d\d?)\s*)_"
#define WREG R"_(\s*([wr]\d\d?)\s*)_"
#define IMM R"_(\s*\[?([-+]?(?:0x)?[0-9a-f]+)\]?\s*)_"
#define REG_OR_IMM R"_(\s*([+-]?(?:0x)?[0-9a-f]+|r\d\d?)\s*)_"

#define FUNC IMM
#define OPASSIGN R"_(\s*(\S*)=\s*)_"
#define ASSIGN R"_(\s*=\s*)_"
#define LONGLONG R"_(\s*(ll|)\s*)_"
#define UNOP R"_((-|be16|be32|be64|le16|le32|le64|swap16|swap32|swap64))_"
#define ATOMICOP R"_((\+|\||&|\^|x|cx)=)_"

#define PLUSMINUS R"_((\s*[+-])\s*)_"
#define LPAREN R"_(\s*\(\s*)_"
#define RPAREN R"_(\s*\)\s*)_"

#define PAREN(x) LPAREN x RPAREN
#define STAR R"_(\s*\*\s*)_"
#define DEREF STAR PAREN("([us])(\\d+)" STAR)

#define IN R"_(\s*in\s*)_"
#define TYPE_SET R"_(\s*\{\s*([^}]*)\s*\}\s*)_"

#define CMPOP R"_(\s*(&?[=!]=|s?[<>]=?)\s*)_"
#define LABEL R"_((<\w[a-zA-Z_0-9]*>))_"
#define WRAPPED_LABEL "\\s*" LABEL "\\s*"

#define SPECIAL_VAR R"_(\s*(packet_size|meta_offset)\s*)_"
#define KIND \
    R"_(\s*(svalue|uvalue|ctx_offset|packet_offset|shared_offset|stack_offset|shared_region_size|shared_access|stack_numeric_size|stack_frame_top)\s*)_"
// What a value refers to is written by the name of its type: r1.map_fd=1, r1.map_fd in {1, 3}.
#define REFERENCE R"_(\s*(map_fd|map_fd_programs|func)\s*)_"
#define INTERVAL R"_(\s*\[([-+]?\d+),\s*([-+]?\d+)\]?\s*)_"
#define ARRAY_RANGE R"_(\s*\[([-+]?\d+)\.\.\.\s*([-+]?\d+)\]?\s*)_"

#define DOT "[.]"
#define TYPE R"_(\s*(shared|number|packet|stack|ctx|map_fd|map_fd_programs|func)\s*)_"

// Match map_val(fd) + offset
#define MAP_VAL R"_(\s*map_val\((\d+)\)\s*\+\s*(\d+)\s*)_"

// Match map_fd fd
#define MAP_FD R"_(\s*map_fd\s+(\d+)\s*)_"

// Match map_fd fd
#define MAP_FD_PROGRAMS R"_(\s*map_fd_programs\s+(\d+)\s*)_"

#define RE_VARIABLE_ADDR R"_(\s*variable_addr\(([-+]?(?:0x)?[0-9a-f]+)\)\s*)_"
#define RE_CODE_ADDR R"_(\s*code_addr\(([-+]?(?:0x)?[0-9a-f]+)\)\s*)_"
#define RE_EXTERN_ADDR R"_(\s*extern_addr\s*)_"
#define RE_FUNC_ADDR R"_(\s*func_addr\s*)_"
#define RE_MAP_BY_IDX R"_(\s*map_by_idx\(([-+]?(?:0x)?[0-9a-f]+)\)\s*)_"
#define RE_MAP_VALUE_BY_IDX R"_(\s*mva\(map_by_idx\(([-+]?(?:0x)?[0-9a-f]+)\)\)\s*\+\s*([-+]?(?:0x)?[0-9a-f]+)\s*)_"

static const std::map<std::string, Bin::Op> str_to_binop = {
    {"", Bin::Op::MOV},        {"+", Bin::Op::ADD},   {"-", Bin::Op::SUB},     {"*", Bin::Op::MUL},
    {"/", Bin::Op::UDIV},      {"%", Bin::Op::UMOD},  {"|", Bin::Op::OR},      {"&", Bin::Op::AND},
    {"<<", Bin::Op::LSH},      {">>", Bin::Op::RSH},  {"s>>", Bin::Op::ARSH},  {"^", Bin::Op::XOR},
    {"s/", Bin::Op::SDIV},     {"s%", Bin::Op::SMOD}, {"s8", Bin::Op::MOVSX8}, {"s16", Bin::Op::MOVSX16},
    {"s32", Bin::Op::MOVSX32},
};

static const std::map<std::string, Un::Op> str_to_unop = {
    {"be16", Un::Op::BE16},     {"be32", Un::Op::BE32}, {"be64", Un::Op::BE64},     {"le16", Un::Op::LE16},
    {"le32", Un::Op::LE32},     {"le64", Un::Op::LE64}, {"swap16", Un::Op::SWAP16}, {"swap32", Un::Op::SWAP32},
    {"swap64", Un::Op::SWAP64}, {"-", Un::Op::NEG},
};

static const std::map<std::string, Condition::Op> str_to_cmpop = {
    {"==", Condition::Op::EQ},  {"!=", Condition::Op::NE},   {"&==", Condition::Op::SET}, {"&!=", Condition::Op::NSET},
    {"<", Condition::Op::LT},   {"<=", Condition::Op::LE},   {">", Condition::Op::GT},    {">=", Condition::Op::GE},
    {"s<", Condition::Op::SLT}, {"s<=", Condition::Op::SLE}, {"s>", Condition::Op::SGT},  {"s>=", Condition::Op::SGE},
};

static const std::map<std::string, Atomic::Op> str_to_atomicop = {{"+", Atomic::Op::ADD},  {"|", Atomic::Op::OR},
                                                                  {"&", Atomic::Op::AND},  {"^", Atomic::Op::XOR},
                                                                  {"x", Atomic::Op::XCHG}, {"cx", Atomic::Op::CMPXCHG}};

static const std::map<std::string, int> str_to_width = {
    {"8", 1},
    {"16", 2},
    {"32", 4},
    {"64", 8},
};

static bool is64_reg(const std::string& s) { return s.at(0) == 'r'; }

// Wrappers around std::stoi/stoll/stoull that translate the underlying
// std::invalid_argument / std::out_of_range into RuntimeInputError with the
// offending token. The mechanism stays "throw"; the addition is the context.
template <typename Parse>
static auto parse_with_context(const std::string& s, const char* what, Parse parse) {
    try {
        return parse(s);
    } catch (const std::invalid_argument&) {
        throw RuntimeInputError(std::string("not a valid ") + what + ": '" + s + "'");
    } catch (const std::out_of_range&) {
        throw RuntimeInputError(std::string(what) + " out of range: '" + s + "'");
    }
}

static int to_int(const std::string& s) {
    return parse_with_context(s, "integer", [](const std::string& t) { return std::stoi(t, nullptr, 0); });
}

// Lookup helpers that classify the failing kind in the error message.
template <typename V>
static V lookup_op(const std::map<std::string, V>& table, const std::string& token, const char* kind) {
    if (const auto it = table.find(token); it != table.end()) {
        return it->second;
    }
    throw RuntimeInputError(std::string("unknown ") + kind + ": '" + token + "'");
}

static Label lookup_label(const std::map<std::string, Label>& table, const std::string& name) {
    if (const auto it = table.find(name); it != table.end()) {
        return it->second;
    }
    throw RuntimeInputError("undefined label: '" + name + "'");
}

static Number signed_number(const std::string& s) {
    return parse_with_context(s, "signed integer", [](const std::string& t) { return std::stoll(t, nullptr, 0); });
}

static Number unsigned_number(const std::string& s) {
    return parse_with_context(s, "unsigned integer", [](const std::string& t) { return std::stoull(t, nullptr, 0); });
}

static Reg reg(const std::string& s) {
    assert(s.at(0) == 'r' || s.at(0) == 'w');
    const uint8_t res = static_cast<uint8_t>(to_int(s.substr(1)));
    return Reg{res};
}

static uint8_t regnum(const std::string& s) { return static_cast<uint8_t>(to_int(s.substr(1))); }

static Location location(const std::string& reg_name) { return Reg{regnum(reg_name)}; }

// The cell that covers the bytes of the stack from `lb` to `ub`, inclusive.
static Location stack_cell(const Number& lb, const Number& ub) {
    return Location::cell(lb.narrow<uint64_t>(), (ub - lb + 1).narrow<uint64_t>());
}

static Imm imm(const std::string& s, const bool lddw) {
    if (lddw) {
        if (s.at(0) == '-') {
            return Imm{static_cast<uint64_t>(parse_with_context(
                s, "signed integer", [](const std::string& t) { return std::stoll(t, nullptr, 0); }))};
        } else {
            return Imm{parse_with_context(s, "unsigned integer",
                                          [](const std::string& t) { return std::stoull(t, nullptr, 0); })};
        }
    } else {
        if (s.at(0) == '-') {
            return Imm{static_cast<uint64_t>(parse_with_context(
                s, "signed integer", [](const std::string& t) { return std::stol(t, nullptr, 0); }))};
        } else {
            return Imm{static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(parse_with_context(
                s, "unsigned integer", [](const std::string& t) { return std::stoul(t, nullptr, 0); }))))};
        }
    }
}
static Value reg_or_imm(const std::string& s) {
    if (s.at(0) == 'w' || s.at(0) == 'r') {
        return reg(s);
    } else {
        return imm(s, false);
    }
}

static Deref deref(const std::string& /*is_signed*/, const std::string& width, const std::string& basereg,
                   const std::string& sign, const std::string& _offset) {
    const int offset = to_int(_offset);
    return Deref{
        .width = lookup_op(str_to_width, width, "memory width"),
        .basereg = reg(basereg),
        .offset = (sign == "-" ? -offset : +offset),
    };
}

static Instruction parse_instruction_inner(const std::string& line,
                                           const std::map<std::string, Label>& label_name_to_label,
                                           const EbpfProgramType& program_type) {
    // treat ";" as a comment
    std::string text = line.substr(0, line.find(';'));
    const size_t end = text.find_last_not_of(' ');
    if (end != std::string::npos) {
        text = text.substr(0, end + 1);
    }
    std::smatch m;
    if (regex_match(text, m, regex("exit"))) {
        return Exit{};
    }
    if (regex_match(text, m, regex("call " FUNC))) {
        const int func = to_int(m[1]);
        return Call{.func = func, .kind = CallKind::helper};
    }
    if (regex_match(text, m, regex("call " WRAPPED_LABEL))) {
        return CallLocal{.target = lookup_label(label_name_to_label, m[1])};
    }
    if (regex_match(text, m, regex("callx " REG))) {
        return Callx{reg(m[1])};
    }
    if (regex_match(text, m, regex("call_btf " FUNC R"_(\s+module\s+)_" IMM))) {
        const auto module_val = to_int(m[2]);
        if (module_val < 0 || module_val > std::numeric_limits<int16_t>::max()) {
            throw RuntimeInputError("module value out of range in call_btf");
        }
        return CallBtf{.btf_id = to_int(m[1]), .module = gsl::narrow<int16_t>(module_val)};
    }
    if (regex_match(text, m, regex("call_btf " FUNC))) {
        return CallBtf{.btf_id = to_int(m[1])};
    }
    if (regex_match(text, m, regex(WREG OPASSIGN WREG))) {
        const std::string r = m[1];
        return Bin{.op = lookup_op(str_to_binop, m[2], "binary operator"),
                   .dst = reg(r),
                   .v = reg(m[3]),
                   .is64 = is64_reg(r),
                   .lddw = false};
    }
    if (regex_match(text, m, regex(WREG ASSIGN UNOP WREG))) {
        if (m[1] != m[3]) {
            throw RuntimeInputError(std::string("invalid unary operation: ") + text);
        }
        return Un{.op = lookup_op(str_to_unop, m[2], "unary operator"), .dst = reg(m[1]), .is64 = is64_reg(m[1])};
    }
    if (regex_match(text, m, regex(WREG ASSIGN MAP_VAL))) {
        return LoadMapAddress{.dst = reg(m[1]), .mapfd = to_int(m[2]), .offset = to_int(m[3])};
    }
    if (regex_match(text, m, regex(WREG ASSIGN MAP_FD_PROGRAMS))) {
        return LoadMapFd{.dst = reg(m[1]), .mapfd = to_int(m[2])};
    }
    if (regex_match(text, m, regex(WREG ASSIGN MAP_FD))) {
        return LoadMapFd{.dst = reg(m[1]), .mapfd = to_int(m[2])};
    }
    if (regex_match(text, m, regex(WREG ASSIGN RE_VARIABLE_ADDR))) {
        return LoadPseudo{reg(m[1]), PseudoAddress{PseudoAddress::Kind::VARIABLE_ADDR, to_int(m[2]), 0}};
    }
    if (regex_match(text, m, regex(WREG ASSIGN RE_CODE_ADDR))) {
        return LoadPseudo{reg(m[1]), PseudoAddress{PseudoAddress::Kind::CODE_ADDR, to_int(m[2]), 0}};
    }
    if (regex_match(text, m, regex(WREG ASSIGN RE_EXTERN_ADDR))) {
        return LoadPseudo{reg(m[1]), PseudoAddress{PseudoAddress::Kind::EXTERN_ADDR, 0, 0}};
    }
    if (regex_match(text, m, regex(WREG ASSIGN RE_FUNC_ADDR))) {
        return LoadPseudo{reg(m[1]), PseudoAddress{PseudoAddress::Kind::FUNC_ADDR, 0, 0}};
    }
    if (regex_match(text, m, regex(WREG ASSIGN RE_MAP_BY_IDX))) {
        return LoadPseudo{reg(m[1]), PseudoAddress{PseudoAddress::Kind::MAP_BY_IDX, to_int(m[2]), 0}};
    }
    if (regex_match(text, m, regex(WREG ASSIGN RE_MAP_VALUE_BY_IDX))) {
        return LoadPseudo{reg(m[1]), PseudoAddress{PseudoAddress::Kind::MAP_VALUE_BY_IDX, to_int(m[2]), to_int(m[3])}};
    }
    if (regex_match(text, m, regex(WREG OPASSIGN IMM LONGLONG))) {
        const std::string r = m[1];
        const bool lddw = !m[4].str().empty();
        return Bin{.op = lookup_op(str_to_binop, m[2], "binary operator"),
                   .dst = reg(r),
                   .v = imm(m[3], lddw),
                   .is64 = is64_reg(r),
                   .lddw = lddw};
    }
    if (regex_match(text, m, regex(REG ASSIGN DEREF PAREN(REG PLUSMINUS IMM)))) {
        return Mem{
            .access = deref(m[2], m[3], m[4], m[5], m[6]),
            .value = reg(m[1]),
            .is_load = true,
            .is_signed = m[2] == "s",
        };
    }
    if (regex_match(text, m, regex(DEREF PAREN(REG PLUSMINUS IMM) ASSIGN REG_OR_IMM))) {
        return Mem{
            .access = deref(m[1], m[2], m[3], m[4], m[5]),
            .value = reg_or_imm(m[6]),
            .is_load = false,
        };
    }
    if (regex_match(text, m, regex("lock " DEREF PAREN(REG PLUSMINUS IMM) " " ATOMICOP " " REG "( fetch)?"))) {
        const Atomic::Op op = lookup_op(str_to_atomicop, m[6], "atomic operator");
        return Atomic{.op = op,
                      .fetch = m[8].matched || op == Atomic::Op::XCHG || op == Atomic::Op::CMPXCHG,
                      .access = deref(m[1], m[2], m[3], m[4], m[5]),
                      .valreg = reg(m[7])};
    }
    if (regex_match(text, m, regex("r0 = " DEREF "skb\\[(.*)\\]"))) {
        const auto width = lookup_op(str_to_width, m[2], "memory width");
        const std::string access = m[3].str();
        if (regex_match(access, m, regex(REG))) {
            return Packet{.width = width, .offset = 0, .regoffset = reg(m[1])};
        }
        if (regex_match(access, m, regex(IMM))) {
            return Packet{.width = width, .offset = static_cast<int32_t>(imm(m[1], false).v), .regoffset = {}};
        }
        if (regex_match(access, m, regex(REG PLUSMINUS REG))) {
            return Packet{.width = width, .offset = 0 /* ? */, .regoffset = reg(m[2])};
        }
        if (regex_match(access, m, regex(REG PLUSMINUS IMM))) {
            return Packet{.width = width, .offset = static_cast<int32_t>(imm(m[2], false).v), .regoffset = reg(m[1])};
        }
        return Undefined{0};
    }
    if (regex_match(text, m, regex("assume " WREG CMPOP REG_OR_IMM))) {
        Assume res{
            .cond = Condition{.op = lookup_op(str_to_cmpop, m[2], "comparison operator"),
                              .left = reg(m[1]),
                              .right = reg_or_imm(m[3]),
                              .is64 = is64_reg(m[1])},
            .is_implicit = false,
        };
        return res;
    }
    if (regex_match(text, m, regex("(?:if " WREG CMPOP REG_OR_IMM " )?goto\\s+(?:" IMM ")?" WRAPPED_LABEL))) {
        // We ignore second IMM
        Jmp res{.cond = {}, .target = lookup_label(label_name_to_label, m[5])};
        if (m[1].matched) {
            res.cond = Condition{.op = lookup_op(str_to_cmpop, m[2], "comparison operator"),
                                 .left = reg(m[1]),
                                 .right = reg_or_imm(m[3]),
                                 .is64 = is64_reg(m[1])};
        }
        return res;
    }
    return Undefined{0};
}

Instruction parse_instruction(const std::string& line, const std::map<std::string, Label>& label_name_to_label,
                              const EbpfProgramType& program_type) {
    return parse_instruction_inner(line, label_name_to_label, program_type);
}

static Variable special_var(const std::string& s) {
    if (s == "packet_size") {
        return variable_registry.packet_size();
    }
    if (s == "meta_offset") {
        return variable_registry.meta_offset();
    }
    throw RuntimeInputError(std::string() + "Bad special variable: " + s);
}

ParsedConstraints parse_linear_constraints(const std::set<std::string>& constraints) {
    using namespace dsl_syntax;

    std::vector<LinearConstraint> value_csts;
    std::vector<TypeEquality> type_equalities;
    std::vector<TypeSetRestriction> type_restrictions;
    std::vector<Interval> numeric_ranges;
    std::vector<TargetRestriction> targets;
    for (const std::string& cst_text : constraints) {
        std::smatch m;
        if (regex_match(cst_text, m, regex(SPECIAL_VAR "=" IMM))) {
            value_csts.push_back(special_var(m[1]) == signed_number(m[2]));
        } else if (regex_match(cst_text, m, regex(SPECIAL_VAR "=" INTERVAL))) {
            Variable d = special_var(m[1]);
            Number lb{signed_number(m[2])};
            Number ub{signed_number(m[3])};
            value_csts.push_back(lb <= d);
            value_csts.push_back(d <= ub);
        } else if (regex_match(cst_text, m, regex(SPECIAL_VAR "=" REG DOT KIND))) {
            LinearExpression d = special_var(m[1]);
            LinearExpression s = location(m[2])[regkind(m[3])];
            value_csts.push_back(d == s);
        } else if (regex_match(cst_text, m, regex(REG DOT KIND "=" SPECIAL_VAR))) {
            LinearExpression d = location(m[1])[regkind(m[2])];
            LinearExpression s = special_var(m[3]);
            value_csts.push_back(d == s);
        } else if (regex_match(cst_text, m, regex(REG DOT KIND "=" REG DOT KIND))) {
            LinearExpression d = location(m[1])[regkind(m[2])];
            LinearExpression s = location(m[3])[regkind(m[4])];
            value_csts.push_back(d == s);
        } else if (regex_match(cst_text, m,
                               regex(REG DOT "type"
                                             "=" REG DOT "type"))) {
            const Location d = location(m[1]);
            const Location s = location(m[2]);
            type_equalities.push_back({d, s});
        } else if (regex_match(cst_text, m,
                               regex(REG DOT "type"
                                             "=" TYPE))) {
            const Location d = location(m[1]);
            type_restrictions.push_back({d, TypeSet{string_to_type_encoding(m[2])}});
        } else if (regex_match(cst_text, m, regex(REG DOT "type" IN TYPE_SET))) {
            const Location d = location(m[1]);
            const std::string inside = m[2]; // everything between the braces

            // Tokenize items inside {...} using the existing TYPE regex.
            static const regex type_tok_regex(TYPE);

            TypeSet ts{};
            bool any = false;

            for (std::sregex_iterator it(inside.begin(), inside.end(), type_tok_regex), end; it != end; ++it) {
                const auto sym = (*it)[1].str();
                const auto enc = string_to_type_encoding(sym);
                ts |= TypeSet{enc};
                any = true;
            }

            if (!any) {
                throw RuntimeInputError("Empty type set in 'in { ... }' constraint: " + cst_text);
            }

            type_restrictions.push_back({d, ts});
        } else if (regex_match(cst_text, m, regex(REG DOT REFERENCE "=" IMM))) {
            targets.push_back({location(m[1]), string_to_type_encoding(m[2]), {signed_number(m[3]).narrow<int32_t>()}});
        } else if (regex_match(cst_text, m, regex(REG DOT REFERENCE IN TYPE_SET))) {
            TargetRestriction restriction{location(m[1]), string_to_type_encoding(m[2]), {}};
            std::stringstream list{m[3].str()};
            for (std::string target; std::getline(list, target, ',');) {
                restriction.targets.push_back(signed_number(target).narrow<int32_t>());
            }
            if (restriction.targets.empty()) {
                throw RuntimeInputError("Empty set of targets: " + cst_text);
            }
            targets.push_back(std::move(restriction));
        } else if (regex_match(cst_text, m, regex(REG DOT KIND "=" IMM))) {
            Variable d = location(m[1])[regkind(m[2])];
            Number value;
            if (m[2] == "uvalue") {
                value = unsigned_number(m[3]);
            } else {
                value = signed_number(m[3]);
            }
            value_csts.push_back(d == value);
        } else if (regex_match(cst_text, m, regex(REG DOT KIND "=" INTERVAL))) {
            Variable d = location(m[1])[regkind(m[2])];
            Number lb, ub;
            if (m[2] == "uvalue") {
                lb = unsigned_number(m[3]);
                ub = unsigned_number(m[4]);
            } else {
                lb = signed_number(m[3]);
                ub = signed_number(m[4]);
            }
            value_csts.push_back(lb <= d);
            value_csts.push_back(d <= ub);
        } else if (regex_match(cst_text, m, regex(REG DOT KIND "-" REG DOT KIND "<=" IMM))) {
            Variable d = location(m[1])[regkind(m[2])];
            Variable s = location(m[3])[regkind(m[4])];
            Number diff = signed_number(m[5]);
            value_csts.push_back(d - s <= diff);
        } else if (regex_match(cst_text, m,
                               regex("s" ARRAY_RANGE DOT "type"
                                     "=" TYPE))) {
            TypeEncoding type = string_to_type_encoding(m[3]);
            if (type == T_NUM) {
                numeric_ranges.emplace_back(signed_number(m[1]), signed_number(m[2]));
            } else {
                Number lb = signed_number(m[1]);
                Number ub = signed_number(m[2]);
                const Location d = stack_cell(lb, ub);
                type_restrictions.push_back({d, TypeSet{type}});
            }
        } else if (regex_match(cst_text, m,
                               regex("s" ARRAY_RANGE DOT "svalue"
                                     "=" IMM))) {
            Number lb = signed_number(m[1]);
            Number ub = signed_number(m[2]);
            Variable d = stack_cell(lb, ub)[DataKind::svalues];
            value_csts.push_back(d == signed_number(m[3]));
        } else if (regex_match(cst_text, m,
                               regex("s" ARRAY_RANGE DOT "uvalue"
                                     "=" IMM))) {
            Number lb = signed_number(m[1]);
            Number ub = signed_number(m[2]);
            Variable d = stack_cell(lb, ub)[DataKind::uvalues];
            value_csts.push_back(d == unsigned_number(m[3]));
        } else {
            throw RuntimeInputError(std::string("Unknown constraint: ") + cst_text);
        }
    }
    return {std::move(type_equalities), std::move(type_restrictions), std::move(value_csts), std::move(numeric_ranges),
            std::move(targets)};
}

} // namespace prevail
