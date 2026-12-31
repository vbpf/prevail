// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <bit>
#include <sstream>

#include "arith/num_big.hpp"
#include "test/fuzz/concrete_machine.hpp"

namespace prevail::fuzz {

uint64_t Random::number() {
    if (one_in(5)) {
        return bits();
    }
    return pick<uint64_t>({0,
                           1,
                           2,
                           3,
                           4,
                           7,
                           8,
                           16,
                           64,
                           0xff,
                           0x100,
                           0xffff,
                           0x10000,
                           0x7fffffff,
                           0x80000000,
                           0xffffffff,
                           0x100000000,
                           0x7fffffffffffffff,
                           0x8000000000000000,
                           0xffffffffffffffff,
                           0xfffffffffffffff8,
                           0xffffffff80000000});
}

uint64_t ConcreteValue::address() const {
    switch (type) {
    case T_STACK: return 0xffff888000100000 + bits;
    case T_CTX: return 0xffff888000200000 + bits;
    case T_PACKET: return 0xffff888000300000 + bits;
    case T_MAP: return 0xffff888000400000 + bits * 0x1000;
    case T_SHARED: return region_address + bits;
    default: return bits;
    }
}

int64_t ConcreteState::numeric_bytes_from(const int64_t offset) const {
    int64_t end = offset;
    for (auto it = stack.find(offset); it != stack.end() && it->first == end && it->second.number; ++it) {
        end++;
    }
    return end - offset;
}

std::optional<ConcreteValue> ConcreteState::cell(const int64_t offset, const int width) const {
    if (numeric_bytes_from(offset) >= width) {
        uint64_t value = 0;
        for (int i = 0; i < width; i++) {
            value |= static_cast<uint64_t>(*stack.at(offset + i).number) << (8 * i);
        }
        return ConcreteValue::number(value);
    }
    const auto first = stack.find(offset);
    if (width != 8 || first == stack.end() || first->second.number) {
        return {};
    }
    for (int i = 0; i < width; i++) {
        const auto byte = stack.find(offset + i);
        if (byte == stack.end() || byte->second.number || byte->second.index != i ||
            byte->second.store != first->second.store) {
            return {};
        }
    }
    return first->second.whole;
}

static std::string to_string(const ConcreteValue& value) {
    std::stringstream ss;
    ss << value.type;
    if (value.type != T_UNINIT) {
        ss << ":" << value.position();
    }
    return ss.str();
}

std::string to_string(const ConcreteState& state) {
    std::stringstream ss;
    for (size_t i = 0; i < state.registers.size(); i++) {
        if (state.registers[i].type != T_UNINIT) {
            ss << "r" << i << "=" << to_string(state.registers[i]) << " ";
        }
    }
    ss << "packet_size=" << state.packet_size << " meta_offset=" << state.meta_offset
       << " data_meta_offset=" << state.data_meta_offset;
    for (const auto& [name, count] : state.loop_counters) {
        ss << " " << name << "=" << count;
    }
    for (auto it = state.stack.begin(); it != state.stack.end();) {
        const auto [offset, byte] = *it;
        if (const auto value = state.cell(offset, 8); value && offset % 8 == 0) {
            if (value->type != T_UNINIT) {
                ss << " s[" << offset << "..." << offset + 7 << "]=" << to_string(*value);
            }
            it = state.stack.upper_bound(offset + 7);
            continue;
        }
        if (byte.number) {
            ss << " s[" << offset << "]=" << static_cast<int>(*byte.number);
        }
        ++it;
    }
    return ss.str();
}

/// The low `width` bytes of `n`.
static uint64_t low_bytes(const uint64_t n, const int width) {
    return width == 8 ? n : n & ((uint64_t{1} << (8 * width)) - 1);
}

static ConcreteValue value_of(const ConcreteState& state, const Value& value) {
    if (const auto* reg = std::get_if<Reg>(&value)) {
        return state.registers.at(reg->v);
    }
    return ConcreteValue::number(std::get<Imm>(value).v);
}

void ConcreteMachine::require_in_bounds(const ConcreteState& state, const ConcreteValue& base, const int64_t start,
                                        const int width) const {
    int64_t floor = 0;
    int64_t ceiling = 0;
    switch (base.type) {
    case T_STACK:
        ceiling = context.runtime().total_stack_size();
        floor = ceiling - context.runtime().subprogram_stack_size;
        break;
    case T_CTX: ceiling = context.program_info().type.ctx_descriptor->size; break;
    case T_PACKET:
        floor = state.meta_offset;
        ceiling = state.packet_size;
        break;
    case T_SHARED: ceiling = base.region_size; break;
    default: throw UnsafeOperation{"access through something that is not a pointer"};
    }
    if (start < floor || start > ceiling - width) {
        throw UnsafeOperation{"access out of bounds"};
    }
}

/// `position + n`, unless this leaves the range of the machine, whose positions do not wrap around.
static int64_t moved(const int64_t position, const Number& n) {
    const Number res = Number{position} + n;
    if (!res.fits<int64_t>()) {
        throw NotModelled{};
    }
    return res.narrow<int64_t>();
}

ConcreteValue ConcreteMachine::load(const ConcreteState& state, const ConcreteValue& base, const int64_t offset,
                                    const int width) {
    const int64_t start = moved(base.position(), offset);
    require_in_bounds(state, base, start, width);
    if (base.type == T_STACK) {
        return state.cell(start, width).value_or(ConcreteValue{});
    }
    if (base.type == T_CTX) {
        const ebpf_ctx_descriptor_t& layout = *context.program_info().type.ctx_descriptor;
        for (const auto& [field, position] : {std::pair{layout.data, int64_t{0}},
                                              {layout.end, state.packet_size},
                                              {layout.meta, state.data_meta_offset}}) {
            // These fields are 32 bits wide in struct xdp_md, whose layout this machine uses.
            if (field >= 0 && start < field + 4 && field < start + width) {
                return start == field && width == 4 ? ConcreteValue::pointer(T_PACKET, position) : ConcreteValue{};
            }
        }
    }
    return ConcreteValue::number(low_bytes(random.number(), width));
}

void ConcreteMachine::store(ConcreteState& state, const ConcreteValue& base, const int64_t offset, const int width,
                            const ConcreteValue& value) {
    const int64_t start = moved(base.position(), offset);
    require_in_bounds(state, base, start, width);
    if (base.type != T_STACK) {
        if (!value.is_number()) {
            throw UnsafeOperation{"something other than a number is stored outside of the stack"};
        }
        return;
    }
    ++stores;
    for (int i = 0; i < width; i++) {
        StackByte byte{.number = {}, .whole = value, .index = i, .store = stores};
        if (value.is_number()) {
            byte.number = static_cast<uint8_t>(value.bits >> (8 * i));
        } else if (width != 8) {
            // A part of a pointer never makes a whole one again.
            byte.whole = ConcreteValue{};
        }
        state.stack[start + i] = byte;
    }
}

void ConcreteMachine::spill(ConcreteState& state, const int64_t offset, const ConcreteValue& value) {
    store(state, ConcreteValue::pointer(T_STACK, offset), 0, 8, value);
}

static uint64_t arithmetic(const Bin::Op op, uint64_t x, uint64_t y, const bool is64) {
    using Op = Bin::Op;
    if (!is64) {
        x = static_cast<uint32_t>(x);
        y = static_cast<uint32_t>(y);
    }
    const auto as_signed = [&](const uint64_t n) {
        return is64 ? static_cast<int64_t>(n) : static_cast<int64_t>(static_cast<int32_t>(n));
    };
    const int64_t sx = as_signed(x);
    const int64_t sy = as_signed(y);
    const uint64_t shift = y & (is64 ? 63 : 31);
    switch (op) {
    case Op::ADD: return x + y;
    case Op::SUB: return x - y;
    case Op::MUL: return x * y;
    // Division by zero gives zero, and the remainder of it is the dividend.
    case Op::UDIV: return y ? x / y : 0;
    case Op::UMOD: return y ? x % y : x;
    // The one signed quotient that does not fit wraps around.
    case Op::SDIV: return sy == 0 ? 0 : sy == -1 ? 0 - static_cast<uint64_t>(sx) : static_cast<uint64_t>(sx / sy);
    case Op::SMOD: return sy == 0 ? static_cast<uint64_t>(sx) : sy == -1 ? 0 : static_cast<uint64_t>(sx % sy);
    case Op::OR: return x | y;
    case Op::AND: return x & y;
    case Op::XOR: return x ^ y;
    case Op::LSH: return x << shift;
    case Op::RSH: return x >> shift;
    case Op::ARSH: return static_cast<uint64_t>(sx >> shift);
    case Op::MOVSX8: return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(y)));
    case Op::MOVSX16: return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(y)));
    case Op::MOVSX32: return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(y)));
    default: throw NotModelled{};
    }
}

void ConcreteMachine::run(ConcreteState& state, const Bin& bin) const {
    using Op = Bin::Op;
    ConcreteValue& dst = state.registers.at(bin.dst.v);
    const ConcreteValue x = dst;
    const ConcreteValue y = value_of(state, bin.v);
    const bool sign_extends = bin.op == Op::MOVSX8 || bin.op == Op::MOVSX16 || bin.op == Op::MOVSX32;
    if (bin.op == Op::MOV) {
        dst = y;
    } else if (y.is_number() && (x.is_number() || sign_extends)) {
        dst = ConcreteValue::number(arithmetic(bin.op, x.bits, y.bits, bin.is64));
    } else if (bin.op == Op::ADD && x.is_pointer() && y.is_number()) {
        dst.bits = static_cast<uint64_t>(moved(x.position(), y.position()));
    } else if (bin.op == Op::SUB && x.is_pointer() && y.is_number()) {
        dst.bits = static_cast<uint64_t>(moved(x.position(), -Number{y.position()}));
    } else if (bin.op == Op::ADD && x.is_number() && y.is_pointer()) {
        dst = y;
        dst.bits = static_cast<uint64_t>(moved(y.position(), x.position()));
    } else if (bin.op == Op::SUB && x.is_pointer() && x.type == y.type && x.type != T_SHARED) {
        dst = ConcreteValue::number(x.bits - y.bits);
    } else {
        throw UnsafeOperation{"arithmetic on something that is not a number"};
    }
    if (!bin.is64) {
        // The low half of a pointer is neither a pointer nor a number that the program may see.
        dst = dst.is_number() ? ConcreteValue::number(static_cast<uint32_t>(dst.bits)) : ConcreteValue{};
    }
}

void ConcreteMachine::run(ConcreteState& state, const Un& un) const {
    using Op = Un::Op;
    ConcreteValue& dst = state.registers.at(un.dst.v);
    if (!dst.is_number()) {
        throw UnsafeOperation{"arithmetic on something that is not a number"};
    }
    // The machine is little-endian, as the analysis is told to assume.
    switch (un.op) {
    case Op::NEG: dst.bits = un.is64 ? 0 - dst.bits : static_cast<uint32_t>(0 - dst.bits); break;
    case Op::BE16:
    case Op::SWAP16: dst.bits = std::byteswap(static_cast<uint16_t>(dst.bits)); break;
    case Op::BE32:
    case Op::SWAP32: dst.bits = std::byteswap(static_cast<uint32_t>(dst.bits)); break;
    case Op::BE64:
    case Op::SWAP64: dst.bits = std::byteswap(dst.bits); break;
    case Op::LE16: dst.bits = static_cast<uint16_t>(dst.bits); break;
    case Op::LE32: dst.bits = static_cast<uint32_t>(dst.bits); break;
    case Op::LE64: break;
    }
}

void ConcreteMachine::run(ConcreteState& state, const Mem& mem) {
    const ConcreteValue base = state.registers.at(mem.access.basereg.v);
    if (!mem.is_load) {
        store(state, base, mem.access.offset, mem.access.width, value_of(state, mem.value));
        return;
    }
    ConcreteValue value = load(state, base, mem.access.offset, mem.access.width);
    if (mem.is_signed) {
        const int unused_bits = 64 - 8 * mem.access.width;
        value = value.is_number() ? ConcreteValue::number(static_cast<uint64_t>(
                                        static_cast<int64_t>(value.bits << unused_bits) >> unused_bits))
                                  : ConcreteValue{};
    }
    state.registers.at(std::get<Reg>(mem.value).v) = value;
}

void ConcreteMachine::run(ConcreteState& state, const Atomic& atomic) {
    using Op = Atomic::Op;
    const ConcreteValue base = state.registers.at(atomic.access.basereg.v);
    ConcreteValue& operand = state.registers.at(atomic.valreg.v);
    ConcreteValue& r0 = state.registers.at(R0_RETURN_VALUE);
    const int width = atomic.access.width;
    const ConcreteValue old = load(state, base, atomic.access.offset, width);
    if (!operand.is_number() || !old.is_number() || (atomic.op == Op::CMPXCHG && !r0.is_number())) {
        throw UnsafeOperation{"atomic operation on something that is not a number"};
    }
    uint64_t updated = old.bits;
    switch (atomic.op) {
    case Op::ADD: updated += operand.bits; break;
    case Op::OR: updated |= operand.bits; break;
    case Op::AND: updated &= operand.bits; break;
    case Op::XOR: updated ^= operand.bits; break;
    case Op::XCHG: updated = operand.bits; break;
    case Op::CMPXCHG: updated = low_bytes(r0.bits, width) == old.bits ? operand.bits : old.bits; break;
    }
    store(state, base, atomic.access.offset, width, ConcreteValue::number(low_bytes(updated, width)));
    if (atomic.op == Op::CMPXCHG) {
        r0 = old;
    } else if (atomic.fetch) {
        operand = old;
    }
}

void ConcreteMachine::run(ConcreteState& state, const Call& call) {
    const auto& arg = state.registers;
    ConcreteValue result;
    switch (call.func) {
    case 1: { // bpf_map_lookup_elem(map, key)
        if (arg[1].type != T_MAP) {
            throw UnsafeOperation{"lookup in something that is not a map"};
        }
        const EbpfMapDescriptor& map = context.map_descriptor(static_cast<int>(arg[1].position()));
        for (uint32_t i = 0; i < map.key_size; i++) {
            if (!load(state, arg[2], i, 1).is_number()) {
                throw UnsafeOperation{"the key is not made of numbers"};
            }
        }
        if (random.one_in(3)) {
            result = ConcreteValue::number(0);
        } else {
            result = ConcreteValue::pointer(T_SHARED, 0);
            result.region_size = map.value_size;
            // One of a few elements, so that two lookups may give the same one.
            result.region_address = 0xffffc90000000000 + (random.below(4) << 20);
        }
        break;
    }
    case 7: // bpf_get_prandom_u32()
        result = ConcreteValue::number(static_cast<uint32_t>(random.number()));
        break;
    case 88: { // bpf_map_pop_elem(map, value)
        if (arg[1].type != T_MAP) {
            throw UnsafeOperation{"an element is taken from something that is not a map"};
        }
        const int size = static_cast<int>(context.map_descriptor(static_cast<int>(arg[1].position())).value_size);
        require_in_bounds(state, arg[2], arg[2].position(), size);
        // The map may be empty, and then the helper writes nothing.
        const bool is_empty = random.one_in(2);
        for (int i = 0; i < size && !is_empty; i++) {
            store(state, arg[2], i, 1, ConcreteValue::number(random.below(256)));
        }
        result = is_empty ? ConcreteValue::number(static_cast<uint64_t>(-2)) : ConcreteValue::number(0);
        break;
    }
    case 189: { // bpf_xdp_load_bytes(ctx, offset, buffer, size)
        const ConcreteValue buffer = arg[3];
        const ConcreteValue size = arg[4];
        if (arg[1].type != T_CTX || !arg[2].is_number() || !size.is_number() || size.bits > 0x10000) {
            throw UnsafeOperation{"bad arguments of bpf_xdp_load_bytes"};
        }
        for (uint64_t i = 0; i < size.bits; i++) {
            store(state, buffer, static_cast<int64_t>(i), 1, ConcreteValue::number(random.below(256)));
        }
        result = ConcreteValue::number(random.number());
        break;
    }
    default: throw NotModelled{};
    }
    for (int i = 1; i <= 5; i++) {
        state.registers.at(i) = ConcreteValue{};
    }
    state.registers.at(R0_RETURN_VALUE) = result;
}

static bool holds(const ConcreteState& state, const Condition& cond) {
    using Op = Condition::Op;
    const ConcreteValue left = state.registers.at(cond.left.v);
    const ConcreteValue right = value_of(state, cond.right);
    if (left.type == T_UNINIT || right.type == T_UNINIT) {
        throw UnsafeOperation{"comparison of an uninitialized register"};
    }
    uint64_t x = left.address();
    uint64_t y = right.address();
    if (!cond.is64) {
        x = static_cast<uint32_t>(x);
        y = static_cast<uint32_t>(y);
    }
    const auto as_signed = [&](const uint64_t n) {
        return cond.is64 ? static_cast<int64_t>(n) : static_cast<int64_t>(static_cast<int32_t>(n));
    };
    const int64_t sx = as_signed(x);
    const int64_t sy = as_signed(y);
    switch (cond.op) {
    case Op::EQ: return x == y;
    case Op::NE: return x != y;
    case Op::SET: return (x & y) != 0;
    case Op::NSET: return (x & y) == 0;
    case Op::LT: return x < y;
    case Op::LE: return x <= y;
    case Op::GT: return x > y;
    case Op::GE: return x >= y;
    case Op::SLT: return sx < sy;
    case Op::SLE: return sx <= sy;
    case Op::SGT: return sx > sy;
    case Op::SGE: return sx >= sy;
    }
    throw NotModelled{};
}

bool ConcreteMachine::step(ConcreteState& state, const Instruction& ins) {
    if (const auto* assume = std::get_if<Assume>(&ins)) {
        return holds(state, assume->cond);
    }
    if (const auto* bin = std::get_if<Bin>(&ins)) {
        run(state, *bin);
    } else if (const auto* un = std::get_if<Un>(&ins)) {
        run(state, *un);
    } else if (const auto* mem = std::get_if<Mem>(&ins)) {
        run(state, *mem);
    } else if (const auto* atomic = std::get_if<Atomic>(&ins)) {
        run(state, *atomic);
    } else if (const auto* call = std::get_if<Call>(&ins)) {
        run(state, *call);
    } else if (const auto* load_map = std::get_if<LoadMapFd>(&ins)) {
        state.registers.at(load_map->dst.v) = ConcreteValue::pointer(T_MAP, load_map->mapfd);
    } else if (const auto* counter = std::get_if<IncrementLoopCounter>(&ins)) {
        state.loop_counters["pc[" + to_string(counter->name) + "]"]++;
    } else {
        throw NotModelled{};
    }
    return true;
}

} // namespace prevail::fuzz
