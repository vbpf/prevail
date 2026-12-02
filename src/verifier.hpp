// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <exception>

#include "analysis_context.hpp"
#include "ir/program.hpp"
#include "result.hpp"

namespace prevail {

AnalysisResult analyze(const AnalysisContext& context);
AnalysisResult analyze(const EbpfDomain& entry_invariant, const AnalysisContext& context);

// Convenience overload that copies `prog` into a fresh AnalysisContext.
// For repeated analysis of the same program, build one AnalysisContext and reuse it.
AnalysisResult analyze(const Program& prog, const VerifierOptions& options);

void ebpf_verifier_clear_thread_local_state();

/// Whether `prog` passes. Only the verdict is wanted, so the analysis does not keep the invariants
/// (VerbosityOptions::keep_invariants), whatever `options` says of that.
inline bool verify(const Program& prog, VerifierOptions options) {
    options.verbosity_opts.keep_invariants = false;
    try {
        return !analyze(prog, options).failed;
    } catch (const std::exception&) {
        ebpf_verifier_clear_thread_local_state();
        return false;
    }
}

struct ThreadLocalGuard {
    ThreadLocalGuard() = default;
    ~ThreadLocalGuard() { ebpf_verifier_clear_thread_local_state(); }
    ThreadLocalGuard(const ThreadLocalGuard&) = delete;
    ThreadLocalGuard& operator=(const ThreadLocalGuard&) = delete;
    ThreadLocalGuard(ThreadLocalGuard&&) = delete;
    ThreadLocalGuard& operator=(ThreadLocalGuard&&) = delete;
};

} // namespace prevail
