// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include "ir/tested_values.hpp"

#include <type_traits>
#include <variant>
#include <vector>

namespace prevail {

namespace {

bool overlap(const TestedValues::StackSlot& a, const TestedValues::StackSlot& b) {
    return a.offset < b.offset + b.width && b.offset < a.offset + a.width;
}

/// Turns the tested values after an instruction into those before it.
class BackwardStep final {
    TestedValues& tested;

    /// `to` is a copy of `from`, or of some of its bits.
    void copy(const Reg& to, const Reg& from) {
        if (tested.registers.erase(to)) {
            tested.registers.insert(from);
        }
    }

    void forget_caller_saved() {
        for (uint8_t i = R0_RETURN_VALUE; i <= R5_ARG; i++) {
            tested.registers.erase(Reg{i});
        }
    }

  public:
    explicit BackwardStep(TestedValues& tested) : tested{tested} {}

    void operator()(const Assume& assume) {
        if (std::holds_alternative<Imm>(assume.cond.right)) {
            tested.registers.insert(assume.cond.left);
        }
    }

    void operator()(const Bin& bin) {
        const auto* src = std::get_if<Reg>(&bin.v);
        switch (bin.op) {
        case Bin::Op::MOV:
        case Bin::Op::MOVSX8:
        case Bin::Op::MOVSX16:
        case Bin::Op::MOVSX32:
            if (src) {
                copy(bin.dst, *src);
            } else {
                tested.registers.erase(bin.dst);
            }
            break;
        default:
            // A known number combined with a constant is a known number. With a register, it depends on that too.
            if (src) {
                tested.registers.erase(bin.dst);
            }
        }
    }

    void operator()(const Mem& mem) {
        const auto* reg = std::get_if<Reg>(&mem.value);
        const bool is_slot = mem.access.basereg == Reg{R10_STACK_POINTER};
        const TestedValues::StackSlot slot{mem.access.offset, mem.access.width};
        if (mem.is_load) {
            if (reg && tested.registers.erase(*reg) && is_slot) {
                tested.slots.insert(slot);
            }
        } else if (is_slot) {
            const bool is_tested = tested.slots.contains(slot);
            std::erase_if(tested.slots, [&](const auto& other) { return overlap(slot, other); });
            if (is_tested && reg) {
                tested.registers.insert(*reg);
            }
        }
    }

    void operator()(const Atomic& atomic) {
        if (atomic.op == Atomic::Op::CMPXCHG) {
            tested.registers.erase(Reg{R0_RETURN_VALUE});
        } else if (atomic.fetch) {
            tested.registers.erase(atomic.valreg);
        }
    }

    void operator()(const LoadMapFd& load) { tested.registers.erase(load.dst); }
    void operator()(const LoadMapAddress& load) { tested.registers.erase(load.dst); }
    void operator()(const LoadPseudo& load) { tested.registers.erase(load.dst); }

    void operator()(const Call&) { forget_caller_saved(); }
    void operator()(const Callx&) { forget_caller_saved(); }
    void operator()(const CallBtf&) { forget_caller_saved(); }
    void operator()(const Packet&) { forget_caller_saved(); }

    // The callee has a frame of its own, and the registers of the caller. While it runs, the saved registers and the
    // frame of the caller are left out.
    void operator()(const CallLocal&) { tested.slots.clear(); }
    void operator()(const Exit&) {
        const bool returns_tested = tested.registers.contains(Reg{R0_RETURN_VALUE});
        tested = {};
        if (returns_tested) {
            tested.registers.insert(Reg{R0_RETURN_VALUE});
        }
    }

    // The value of a negation or a byte swap is known if the operand is.
    void operator()(const Un&) {}
    void operator()(const Jmp&) {}
    void operator()(const Undefined&) {}
    void operator()(const IncrementLoopCounter&) {}
};

} // namespace

std::map<Label, TestedValues> find_tested_values(const Program& program) {
    // The least solution: a set only grows, by one of the registers or slots that the program names.
    std::map<Label, TestedValues> before;
    const Cfg& cfg = program.cfg();
    std::vector<Label> worklist;
    std::set<Label> waiting;
    for (const Label& label : cfg.labels()) {
        worklist.push_back(label);
        waiting.insert(label);
    }
    // The last labels come first: most of the edges lead to a later label.
    while (!worklist.empty()) {
        const Label label = worklist.back();
        worklist.pop_back();
        waiting.erase(label);

        TestedValues tested;
        for (const Label& child : cfg.children_of(label)) {
            if (const auto it = before.find(child); it != before.end()) {
                tested.registers.insert(it->second.registers.begin(), it->second.registers.end());
                tested.slots.insert(it->second.slots.begin(), it->second.slots.end());
            }
        }
        std::visit(BackwardStep{tested}, program.instruction_at(label));
        if (tested == TestedValues{}) {
            continue;
        }
        if (TestedValues& old = before[label]; old != tested) {
            old = std::move(tested);
            for (const Label& parent : cfg.parents_of(label)) {
                if (waiting.insert(parent).second) {
                    worklist.push_back(parent);
                }
            }
        }
    }
    return before;
}

} // namespace prevail
