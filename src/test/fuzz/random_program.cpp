// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <ostream>
#include <stdexcept>

#include "ir/call_resolver.hpp"
#include "test/fuzz/random_program.hpp"
#include "test/parse.hpp"

namespace prevail::fuzz {

namespace {

/// What the registers and the stack are for:
///
///     r0          counts the iterations of the outer loops
///     r1          scratch
///     r2-r5       flags: small constants, and sometimes unknown numbers
///     r6, r7      the start and the end of the packet
///     r8          an unknown number
///     r9          the index of the inner loops
///     r10 - 8     a flag
///     r10 - 16    a flag
///     r10 - 32    a pointer to a map value, or null
///     r10 - 40    the key of that value
///     r10 - 72    an array of 32 bytes, not written at first
///
/// The parts of a line are listed in braces because that fixes the order in which the random choices are made. The
/// order of the operands of `+` would be up to the compiler, and a seed would not give the same program everywhere.
class ProgramGenerator final {
    Random& random;
    RandomProgram program;
    int names{};

    using Parts = std::initializer_list<std::string>;

    void add(const Parts parts) {
        std::string line;
        for (const std::string& part : parts) {
            line += part;
        }
        program.lines.push_back(std::move(line));
    }
    std::string pick(const Parts options) { return random.pick(options); }
    std::string number(const int first, const int last) {
        return std::to_string(first + static_cast<int>(random.below(last - first + 1)));
    }

    std::string new_target() { return "<L" + std::to_string(names++) + ">"; }
    void place(const std::string& target) { program.targets.emplace(target, static_cast<int>(program.lines.size())); }

    std::string flag() { return "r" + number(2, 5); }
    std::string flag_slot() { return pick({"*(u64 *)(r10 - 8)", "*(u64 *)(r10 - 16)", "*(u32 *)(r10 - 8)"}); }
    std::string flag_value() { return pick({"0", "0", "1", "1", "2", "3", "-22"}); }
    std::string comparison() { return pick({"==", "==", "!=", "!=", "<", ">", ">=", "s<", "s>="}); }

    /// Something that may be accessed if a check has succeeded.
    struct Resource {
        bool is_map_value;
        /// How many bytes of the packet are checked.
        int size;
    };
    Resource resource() {
        const bool is_map_value = random.one_in(3);
        return {is_map_value, random.pick({4, 8, 14})};
    }
    void check(const Resource& resource, const std::string& if_missing);
    void access(const Resource& resource);

    void branch(const std::string& target);
    void branch_on_flag(const std::string& target);
    void set_flag();
    void change_flag();
    void change_other_flag(const std::string& flag);

    void access_after_check();
    void access_after_flag(int depth);
    void loop_over_stack();
    void loop_over_packet();
    void statements(uint64_t count, bool in_loop);

  public:
    explicit ProgramGenerator(Random& random) : random{random} {}

    RandomProgram generate();
};

void ProgramGenerator::check(const Resource& resource, const std::string& if_missing) {
    if (resource.is_map_value) {
        add({"r1 = *(u64 *)(r10 - 32)"});
        add({"if r1 == 0 goto ", if_missing});
    } else {
        add({"r1 = r6"});
        add({"r1 += ", std::to_string(resource.size)});
        add({"if r1 > r7 goto ", if_missing});
    }
}

void ProgramGenerator::access(const Resource& resource) {
    // One byte too far, now and then.
    const int excess = random.one_in(20) ? 1 : 0;
    const bool is_store = random.one_in(4);
    if (resource.is_map_value) {
        add({"r1 = *(u64 *)(r10 - 32)"});
        const std::string cell = "*(u32 *)(r1 + " + std::to_string(4 + excess) + ")";
        is_store ? add({cell, " = r8"}) : add({"r1 = ", cell});
    } else {
        const std::string cell = "*(u32 *)(r6 + " + std::to_string(resource.size - 4 + excess) + ")";
        is_store ? add({cell, " = r8"}) : add({"r1 = ", cell});
    }
}

/// A jump that depends on anything.
void ProgramGenerator::branch(const std::string& target) {
    switch (random.below(6)) {
    case 0:
    case 1: check(resource(), target); break;
    case 2: branch_on_flag(target); break;
    default: add({"if r8 ", comparison(), " ", number(0, 6), " goto ", target}); break;
    }
}

void ProgramGenerator::branch_on_flag(const std::string& target) {
    const std::string tested = flag();
    if (random.one_in(4)) {
        add({tested, " = ", flag_slot()});
    }
    add({"if ", random.one_in(4) ? "w" : "r", tested.substr(1), " ", comparison(), " ", flag_value(), " goto ",
         target});
}

void ProgramGenerator::set_flag() {
    const std::string set = flag();
    const std::string end = new_target();
    add({set, " = ", flag_value()});
    // Two or three paths lead to the end.
    for (uint64_t remaining = 1 + random.below(2); remaining > 0; remaining--) {
        branch(end);
        add({set, " = ", flag_value()});
    }
    place(end);
    if (random.one_in(3)) {
        add({flag_slot(), " = ", set});
    }
}

void ProgramGenerator::change_flag() {
    const std::string changed = flag();
    switch (random.below(8)) {
    case 0: add({changed, " = ", flag()}); break;
    case 1: add({changed, pick({" += ", " -= ", " &= ", " |= ", " ^= ", " <<= "}), number(1, 3)}); break;
    case 2: add({flag_slot(), " = ", changed}); break;
    case 3: add({changed, " = ", flag_slot()}); break;
    case 4: add({"*(u", pick({"8", "16", "32"}), " *)(r10 - ", number(4, 16), ") = ", pick({"r8", "0", "1"})}); break;
    case 5: add({changed, " = r8"}); break;
    case 6: add({changed, " += ", flag()}); break;
    default: add({changed, " s32= ", flag()}); break;
    }
}

/// Mostly leaves `flag` alone.
void ProgramGenerator::change_other_flag(const std::string& flag) {
    std::string other = this->flag();
    if (other == flag && !random.one_in(4)) {
        other = flag == "r2" ? "r3" : "r2";
    }
    const std::string end = new_target();
    add({other, " = ", flag_value()});
    branch(end);
    add({other, " = ", pick({"r8", "0", "1", "5"})});
    place(end);
}

void ProgramGenerator::access_after_check() {
    const std::string end = new_target();
    const Resource checked = resource();
    check(checked, end);
    if (random.one_in(3)) {
        change_flag();
    }
    access(checked);
    place(end);
}

/// A check whose result is noted in a flag, and an access if the flag says that the check has succeeded.
void ProgramGenerator::access_after_flag(const int depth) {
    const Resource checked = resource();
    const std::string end = new_target();
    const std::string missing = new_target();
    const std::string join = new_target();
    std::string noted = flag();
    int present = std::stoi(flag_value());
    int absent = std::stoi(flag_value());
    if (present == absent && !random.one_in(8)) {
        absent = present + 1;
    }

    if (random.one_in(2)) {
        add({noted, " = ", std::to_string(absent)});
        check(checked, join);
        add({noted, " = ", std::to_string(present)});
    } else {
        check(checked, missing);
        if (random.one_in(4)) {
            branch(missing);
        }
        add({noted, " = ", std::to_string(present)});
        add({"goto ", join});
        place(missing);
        add({noted, " = ", std::to_string(absent)});
    }
    place(join);

    for (uint64_t remaining = random.below(4); remaining > 0; remaining--) {
        switch (random.below(7)) {
        case 0: {
            const std::string copy = flag();
            add({copy, " = ", noted});
            noted = copy;
            break;
        }
        case 1: {
            const std::string slot = pick({"*(u64 *)(r10 - 8)", "*(u64 *)(r10 - 16)"});
            add({slot, " = ", noted});
            if (random.one_in(2)) {
                change_other_flag(noted);
            }
            noted = flag();
            add({noted, " = ", slot});
            break;
        }
        case 2: {
            const int added = 1 + static_cast<int>(random.below(3));
            add({noted, " += ", std::to_string(added)});
            present += added;
            absent += added;
            break;
        }
        case 3:
            if (depth < 2) {
                access_after_flag(depth + 1);
            }
            break;
        case 4: change_flag(); break;
        default: change_other_flag(noted); break;
        }
    }

    const std::string tested = (random.one_in(4) ? "w" : "r") + noted.substr(1);
    if (random.one_in(12)) {
        branch_on_flag(end);
    } else if (random.one_in(2)) {
        add({"if ", tested, " != ", std::to_string(present), " goto ", end});
    } else {
        add({"if ", tested, " == ", std::to_string(absent), " goto ", end});
    }
    access(checked);
    place(end);
}

/// Writes or reads consecutive bytes, upwards from a known place. This may go over the flags, or leave the stack.
void ProgramGenerator::loop_over_stack() {
    const std::string head = new_target();
    const std::string distance = pick({"8", "16", "72", "72"});
    const std::string step = pick({"1", "1", "4"});
    const std::string stored = pick({"r8", "0", "1", "r9"});
    const bool is_load = distance != "72" && random.one_in(2);
    add({"r9 = ", number(0, 1)});
    place(head);
    add({"r1 = r10"});
    add({"r1 += r9"});
    if (is_load) {
        add({flag(), " = *(u8 *)(r1 - ", distance, ")"});
    } else {
        add({"*(u8 *)(r1 - ", distance, ") = ", stored});
    }
    add({"r9 += ", step});
    // A loop that ends on equality may miss its end, and then it goes on.
    add({"if r9 ", pick({"<", "<", "<", "<=", "s<", "!="}), " ", pick({"2", "4", "8", "8", "15", "16", "17"}), " goto ",
         head});
}

void ProgramGenerator::loop_over_packet() {
    const std::string head = new_target();
    const std::string end = new_target();
    const bool is_checked = !random.one_in(8);
    add({"r9 = 0"});
    place(head);
    add({"r1 = r6"});
    add({"r1 += r9"});
    add({"r1 += 1"});
    if (is_checked) {
        add({"if r1 > r7 goto ", end});
    }
    add({flag(), " = *(u8 *)(r1 - ", random.one_in(20) ? "0" : "1", ")"});
    if (random.one_in(3)) {
        change_flag();
    }
    add({"r9 += ", number(1, 3)});
    add({"if r9 < ", pick({"3", "8", "20", "r8"}), " goto ", head});
    place(end);
}

void ProgramGenerator::statements(uint64_t count, const bool in_loop) {
    for (; count > 0; count--) {
        switch (random.below(12)) {
        case 0: set_flag(); break;
        case 1: change_flag(); break;
        case 2:
        case 3: access_after_check(); break;
        case 4: loop_over_stack(); break;
        case 5: loop_over_packet(); break;
        case 6:
        case 7:
        case 8:
            if (!in_loop) {
                const std::string head = new_target();
                add({"r0 = 0"});
                place(head);
                statements(1 + random.below(3), true);
                add({"r0 += 1"});
                add({"if r0 < ", number(1, 4), " goto ", head});
                break;
            }
            [[fallthrough]];
        default: access_after_flag(0); break;
        }
    }
}

RandomProgram ProgramGenerator::generate() {
    program.lines = {
        "r6 = *(u32 *)(r1 + 0)",
        "r7 = *(u32 *)(r1 + 4)",
        "*(u32 *)(r10 - 40) = 0",
        "r2 = r10",
        "r2 += -40",
        "r1 = map_fd 2",
        "call 1", // bpf_map_lookup_elem
        "*(u64 *)(r10 - 32) = r0",
        "call 7", // bpf_get_prandom_u32
        "r8 = r0",
        "r2 = 0",
        "r3 = 0",
        "r4 = 0",
        "r5 = 0",
        "*(u64 *)(r10 - 8) = r2",
        "*(u64 *)(r10 - 16) = r2",
    };
    if (random.one_in(2)) {
        // So that the comparisons with small numbers go either way.
        add({"r8 &= 7"});
    }
    statements(1 + random.below(3), false);
    add({"r0 = ", pick({"0", "r2", "r8"})});
    add({"exit"});
    return std::move(program);
}

} // namespace

InstructionSeq RandomProgram::parse(const ProgramInfo& info) const {
    std::map<std::string, Label> labels;
    for (const auto& [name, index] : targets) {
        labels.emplace(name, Label{index});
    }
    InstructionSeq res;
    for (const std::string& line : lines) {
        const Instruction ins = parse_instruction(line, labels, info.type);
        const auto* call = std::get_if<Call>(&ins);
        if (std::holds_alternative<Undefined>(ins) || (call && !resolve(*call, info).is_supported)) {
            throw std::logic_error("the generator wrote something that is no instruction: " + line);
        }
        res.emplace_back(Label{static_cast<int>(res.size())}, ins, std::nullopt);
    }
    return res;
}

std::ostream& operator<<(std::ostream& os, const RandomProgram& program) {
    for (int i = 0; i < static_cast<int>(program.lines.size()); i++) {
        for (const auto& [name, index] : program.targets) {
            if (index == i) {
                os << "  " << name << ":\n";
            }
        }
        os << "    " << i << ": " << program.lines.at(i) << "\n";
    }
    return os;
}

RandomProgram random_program(Random& random) { return ProgramGenerator{random}.generate(); }

} // namespace prevail::fuzz
