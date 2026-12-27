// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <exception>

#include "analysis_context.hpp"
#include "ir/program.hpp"
#include "result.hpp"

namespace prevail {

/// Analyze the program and keep the invariants before and after every instruction. A state grows with what the program
/// has touched, so they take memory in proportion to the length of the program times the size of its states: gigabytes
/// for some programs of a few kilobytes. Use summarize() if the invariants are not needed.
AnalysisResult analyze(const AnalysisContext& context);
AnalysisResult analyze(const EbpfDomain& entry_invariant, const AnalysisContext& context);

/// The same analysis, with the same conclusions, but each state is forgotten once the analysis is done with it. How
/// many are held at a time depends on the shape of the control flow, and not on the length of the program.
AnalysisSummary summarize(const AnalysisContext& context);
AnalysisSummary summarize(const EbpfDomain& entry_invariant, const AnalysisContext& context);

// Convenience overload that copies `prog` into a fresh AnalysisContext.
// For repeated analysis of the same program, build one AnalysisContext and reuse it.
AnalysisResult analyze(const Program& prog, const VerifierOptions& options);

void ebpf_verifier_clear_thread_local_state();
inline bool verify(const Program& prog, const VerifierOptions& options) {
    try {
        return !summarize(AnalysisContext{prog, options}).failed;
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
