# Pointer and Return Type Classes in Helper ABI

The helper prototype table covers helpers 0–211, but some signatures use argument or return
type classes that are not yet modeled in verifier call semantics. Until the type system can represent
these pointer kinds and propagate them through checks/transformers, the affected helpers remain unavailable.

Each item here is a type class that needs representation in the verifier's type system
and integration into helper argument/return checking.

## Return type classes

### Implemented

Return types that are classified and propagated into register state:

- [x] `EBPF_RETURN_TYPE_INTEGER` / `INTEGER_OR_NO_RETURN_IF_SUCCEED` — scalar return
- [x] `VOID_OR_NO_RETURN_IF_SUCCEED` — `bpf_tail_call` on Linux (`RET_VOID`): a failed call does not write `r0`, which is left uninitialized
- [x] `PTR_TO_MAP_VALUE_OR_NULL` — returned by map lookup helpers; propagated as nullable map-value pointer
- [x] `PTR_TO_SOCK_COMMON_OR_NULL` / `PTR_TO_SOCKET_OR_NULL` / `PTR_TO_TCP_SOCKET_OR_NULL` — mapped to `T_SOCK_COMMON`, `T_SOCK` and `T_TCP_SOCK` (nullable), which Linux calls `PTR_TO_SOCK_COMMON`, `PTR_TO_SOCKET` and `PTR_TO_TCP_SOCK`. Each admits the loads that Linux admits for it (`check_sock_access()`), by a layout of its own (`ebpf_platform_t::sock_common_layout`, `sock_layout`, `tcp_sock_layout`), and as in Linux one instruction cannot load through two of them. There is no type for an AF_XDP socket (`PTR_TO_XDP_SOCK`), which only a lookup in an `XSKMAP` returns. Lifecycle tracking does not (see [lifetime.md](lifetime.md)).
- [x] `PTR_TO_ALLOC_MEM_OR_NULL` — mapped to `T_ALLOC_MEM` (nullable). Type propagation works; ownership tracking does not (see [lifetime.md](lifetime.md)).
- [x] `PTR_TO_BTF_ID_OR_NULL` / `PTR_TO_MEM_OR_BTF_ID_OR_NULL` — mapped to `T_BTF_ID` (nullable)
- [x] `PTR_TO_BTF_ID` / `PTR_TO_MEM_OR_BTF_ID` (non-nullable) — mapped to `T_BTF_ID`

### Not implemented

- [ ] `EBPF_RETURN_TYPE_UNSUPPORTED` — catch-all for return types with no verifier model. Helpers using this are rejected.

## Argument type classes

### Implemented

- [x] `PTR_TO_MAP_VALUE` / `PTR_TO_MAP_VALUE_OR_NULL` — map value pointers with offset/size tracking
- [x] `PTR_TO_UNINIT_MAP_VALUE` — used by `map_pop_elem`, `map_peek_elem`; checked like `PTR_TO_MAP_VALUE` (the buffer must already be numeric), and the covered `value_size` stack bytes are havoced after the call
- [x] `PTR_TO_CTX` — program context pointer. As in Linux, it may be null at entry (`BPF_PROG_RUN` starts syscall and raw tracepoint programs without a context), so code behind a null test of `r1` is verified. Context accesses are not null-checked: like Linux, PREVAIL relies on the runtime not starting a program that accesses its context without one (`ctx_size_in >= max_ctx_offset`), and reports which programs these are (`AnalysisSummary::required_context_size`)
- [x] `PTR_TO_STACK` / `PTR_TO_STACK_OR_NULL` — stack pointers with bounds checking, bounded by the call frame they were derived from (`stack_frame_top`, Linux's `frameno`): a subprogram may use a pointer into a caller's frame but cannot reach above its own `r10`, and pointers into different frames are not compared or subtracted. Unlike Linux, which refuses to return a stack pointer from a subprogram or to spill one into a caller's frame, such a pointer is forgotten when its frame returns
- [ ] `PTR_TO_FUNC` — callback function pointer. A function that takes one is rejected until callback bodies are analyzed; see [call-model.md](call-model.md).
- [x] `PTR_TO_ALLOC_MEM` — used by `ringbuf_submit`, `ringbuf_discard`; enforces `T_ALLOC_MEM` type
- [x] `CONST_ALLOC_SIZE_OR_ZERO` — used by `ringbuf_reserve`; enforces numeric type
- [x] `PTR_TO_LONG` — used by `strtol`, `strtoul`; verified as writable 8-byte stack pointer
- [x] `PTR_TO_INT` — used by `check_mtu`, which reads and writes it; verified as a pointer to 4 bytes that may be read, hold a number, and may be written
- [x] `PTR_TO_SOCK_COMMON` — used by `sk_fullsock`, `tcp_sock`, `get_listener_sock`; takes any of `T_SOCK_COMMON`, `T_SOCK` and `T_TCP_SOCK`, as in Linux
- [x] `PTR_TO_BTF_ID` — enforces `T_BTF_ID` type (argument-side check only; no BTF type-ID compatibility checking)

### Not implemented

- [ ] `PTR_TO_BTF_ID_SOCK_COMMON` — used by `sk_release`, `tcp_check_syncookie`, socket casting helpers. Currently takes what `PTR_TO_SOCK_COMMON` takes, and no BTF pointer. Requires BTF-ID-level socket type discrimination.
- [ ] `PTR_TO_SPIN_LOCK` — used by `spin_lock`, `spin_unlock`. Currently verified as a writable, non-null 4-byte range inside a map value. Requires map-value field offset validation via BTF.
- [ ] `PTR_TO_TIMER` — used by `timer_init`, `timer_set_callback`, `timer_start`, `timer_cancel`. Currently verified as a writable, non-null 16-byte range inside a map value. Requires map-value field offset validation via BTF.
- [ ] `PTR_TO_PERCPU_BTF_ID` — used by `per_cpu_ptr`, `this_cpu_ptr`. Requires per-CPU pointer semantics.
- [ ] `PTR_TO_CONST_STR` — used by `snprintf`, `strncmp`. Requires proof that pointer targets a null-terminated string in a read-only map value at a constant offset.
