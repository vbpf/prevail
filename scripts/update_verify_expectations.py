#!/usr/bin/env python3
# Copyright (c) Prevail Verifier contributors.
# SPDX-License-Identifier: MIT

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
from pathlib import Path

TELEMETRY_LINE = re.compile(r"^[01],\d+(?:\.\d+)?,\d+$")
MANUAL_BCC_REASON_PREFIX = "Known verifier mismatch on BCC "


def explain(kind: str, diagnostic: str) -> str:
    if kind == "VerifierTypeTracking":
        return (
            "Known verifier limitation: register type refinement is too imprecise in this control-flow pattern. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerifierBoundsTracking":
        return (
            "Known verifier limitation: interval/bounds refinement loses precision for this memory-access proof. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerifierStackInitialization":
        return (
            "Known verifier limitation: stack initialization tracking is too coarse for this access path. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerifierPointerArithmetic":
        return (
            "Known verifier limitation: pointer-arithmetic typing is too restrictive in this pattern. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerifierMapTyping":
        return (
            "Known verifier limitation: map value/key typing and scalarization are too conservative here. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerifierNullability":
        return (
            "Known verifier limitation: nullability tracking is too conservative on this path. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerifierContextModeling":
        return (
            "Known verifier limitation: context-offset modeling is too restrictive for this access pattern. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerifierRecursionModeling":
        return (
            "Known verifier limitation: subprogram call-graph handling rejects this recursion-shaped pattern. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "VerificationTimeout":
        return (
            "Known algorithmic limitation: verification did not converge within the configured timeout. "
            f"Diagnostic: {diagnostic}"
        )
    if kind == "LegacyBccBehavior":
        return diagnostic
    raise ValueError(f"Unsupported kind: {kind}")


def classify_diagnostic(diagnostic: str) -> tuple[str, str, str] | None:
    if "illegal recursion" in diagnostic:
        kind = "VerifierRecursionModeling"
        return "expected_failure", kind, explain(kind, diagnostic)
    if "Only numbers can be added to pointers" in diagnostic:
        kind = "VerifierPointerArithmetic"
        return "expected_failure", kind, explain(kind, diagnostic)
    if "Possible null " in diagnostic or "Non-null number (" in diagnostic:
        kind = "VerifierNullability"
        return "expected_failure", kind, explain(kind, diagnostic)
    if "Nonzero context offset" in diagnostic:
        kind = "VerifierContextModeling"
        return "expected_failure", kind, explain(kind, diagnostic)
    if "Stack content is not numeric" in diagnostic:
        kind = "VerifierStackInitialization"
        return "expected_failure", kind, explain(kind, diagnostic)
    if "Illegal map update with a non-numerical value" in diagnostic or " is not singleton" in diagnostic:
        kind = "VerifierMapTyping"
        return "expected_failure", kind, explain(kind, diagnostic)
    if "Invalid size (" in diagnostic or "Upper bound must be at most" in diagnostic or "Lower bound must be at least" in diagnostic:
        kind = "VerifierBoundsTracking"
        return "expected_failure", kind, explain(kind, diagnostic)
    if "Invalid type (" in diagnostic:
        kind = "VerifierTypeTracking"
        return "expected_failure", kind, explain(kind, diagnostic)
    return None


def infer_manual_kind(reason: str | None) -> str | None:
    if not reason:
        return None
    if reason.startswith(MANUAL_BCC_REASON_PREFIX):
        return "LegacyBccBehavior"
    return None


def preserve_reason(current_reason: str | None) -> bool:
    if not current_reason:
        return False
    return current_reason.startswith(MANUAL_BCC_REASON_PREFIX)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Refresh section-level verify expectations in test-data/elf_inventory.json using bin/prevail."
    )
    parser.add_argument("--inventory", default="test-data/elf_inventory.json", help="Inventory JSON path.")
    parser.add_argument("--samples-root", default="ebpf-samples", help="Path to samples root.")
    parser.add_argument("--check-bin", default="bin/prevail", help="Path to prevail executable.")
    parser.add_argument(
        "--jobs",
        type=int,
        default=max(1, (os.cpu_count() or 1)),
        help="Number of concurrent check invocations.",
    )
    parser.add_argument("--timeout-seconds", type=int, default=20, help="Per-section check timeout.")
    parser.add_argument(
        "--fail-on-unknown",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Fail (nonzero exit) if check reports a failure whose diagnostic is not mapped to a "
        "known limitation kind. Enabled by default; pass --no-fail-on-unknown to only warn.",
    )
    return parser.parse_args()


def classify_reject_load_from_inventory(program: dict) -> tuple[str, str | None, str] | None:
    if not program.get("reject_load", False):
        return None
    return "reject_load", None, ""


def run_check(
    check_bin: Path, object_path: Path, section: str, timeout_seconds: int, function_name: str | None = None
) -> tuple[str, str]:
    cmd = [str(check_bin), "-f", str(object_path), section]
    if function_name:
        cmd.extend(["--function", function_name])
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return "timeout", f"verification timed out after {timeout_seconds}s"

    if completed.returncode == 0:
        return "pass", ""

    stdout_lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    stderr_lines = [line.strip() for line in completed.stderr.splitlines() if line.strip()]

    def normalize(line: str) -> str | None:
        if TELEMETRY_LINE.fullmatch(line):
            return None
        if line == "please specify a program" or line == "available programs:" or line.startswith("section="):
            return None
        if line.startswith("error: "):
            return line[len("error: ") :]
        return line

    for line in stderr_lines + stdout_lines:
        diagnostic = normalize(line)
        if diagnostic:
            return "fail", diagnostic
    return "fail", "verification failed"


def refresh_expectations(
    inventory: dict, samples_root: Path, check_bin: Path, jobs: int, timeout_seconds: int
) -> list[tuple[str, str, str, str, str]]:
    tasks: list[tuple[str, str, str, str | None, int, bool]] = []
    for project, pdata in inventory["projects"].items():
        for object_name, odata in pdata["objects"].items():
            for section, programs in odata["sections"].items():
                if len(programs) == 1:
                    tasks.append((project, object_name, section, None, 1, True))
                else:
                    for program in programs:
                        tasks.append((project, object_name, section, program["function"], len(programs), False))

    def classify(
        task: tuple[str, str, str, str | None, int, bool]
    ) -> tuple[str, str, str, str, int, bool, str, str | None, str]:
        project, object_name, section, function_name, section_program_count, section_scoped = task
        odata = inventory["projects"][project]["objects"][object_name]
        object_path = samples_root / project / object_name
        if section_scoped:
            program = odata["sections"][section][0]
        else:
            program = next(p for p in odata["sections"][section] if p["function"] == function_name)
        reported_function = function_name or program["function"]
        inventory_classification = classify_reject_load_from_inventory(program)
        if inventory_classification is not None:
            status, kind, reason = inventory_classification
            return (
                project,
                object_name,
                section,
                reported_function,
                section_program_count,
                section_scoped,
                status,
                kind,
                reason,
            )

        result_kind, diagnostic = run_check(
            check_bin, object_path, section, timeout_seconds, None if section_scoped else function_name
        )
        if result_kind == "pass":
            return project, object_name, section, reported_function, section_program_count, section_scoped, "pass", None, ""
        if result_kind == "timeout":
            kind = "VerificationTimeout"
            return (
                project,
                object_name,
                section,
                reported_function,
                section_program_count,
                section_scoped,
                "skip",
                kind,
                explain(kind, diagnostic),
            )
        classified = classify_diagnostic(diagnostic)
        if classified is None:
            # The verifier rejected the program but the diagnostic is not one we recognize
            # (a reworded message, a crash, or a bare "verification failed"). Treat this as an
            # error condition rather than a pass, so a curated expected_failure/skip override is
            # never silently deleted and hidden regressions surface via --fail-on-unknown.
            return (
                project,
                object_name,
                section,
                reported_function,
                section_program_count,
                section_scoped,
                "unknown",
                None,
                diagnostic,
            )
        status, kind, reason = classified
        return project, object_name, section, reported_function, section_program_count, section_scoped, status, kind, reason

    unknown_diagnostics: list[tuple[str, str, str, str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        for (
            project,
            object_name,
            section,
            function_name,
            section_program_count,
            section_scoped,
            status,
            kind,
            reason,
        ) in executor.map(classify, tasks):
            odata = inventory["projects"][project]["objects"][object_name]
            if status == "unknown":
                # Preserve any existing curated override untouched and record the program so the
                # caller is warned (and, with --fail-on-unknown, the run exits nonzero). Do this
                # before the setdefault calls below so an object with no prior overrides is not
                # given a spurious empty {"sections": {}, "programs": {}} test_overrides.
                unknown_diagnostics.append(
                    (project, object_name, section, function_name, reason or "verification failed")
                )
                continue

            test_overrides = odata.setdefault("test_overrides", {})
            section_overrides = test_overrides.setdefault("sections", {})
            program_overrides = test_overrides.setdefault("programs", {})
            if section_scoped:
                current = section_overrides.get(section)
                program_overrides.pop(section, None)
                if status == "pass":
                    section_overrides.pop(section, None)
                elif status == "reject_load":
                    section_overrides[section] = {"status": "reject_load"}
                else:
                    current_reason = current.get("reason") if current else None
                    current_kind = current.get("kind") if current else None
                    if current_kind is None:
                        current_kind = infer_manual_kind(current_reason)
                    if current and current.get("status") == status and current_kind == kind and preserve_reason(current_reason):
                        reason_to_store = current_reason
                    else:
                        reason_to_store = reason
                    section_overrides[section] = {"status": status, "kind": kind, "reason": reason_to_store}
            else:
                # Multi-program sections are read by src/test/test_verify_samples.cpp at
                # program scope only, so every override (including reject_load) must be
                # recorded per-program keyed by function name. Keying by function makes the
                # result independent of the order in which sibling programs are classified.
                section_overrides.pop(section, None)
                section_program_overrides = program_overrides.setdefault(section, {})
                current = section_program_overrides.get(function_name)
                if status == "reject_load":
                    section_program_overrides[function_name] = {"status": "reject_load"}
                elif status == "pass":
                    section_program_overrides.pop(function_name, None)
                    if not section_program_overrides:
                        program_overrides.pop(section, None)
                else:
                    current_reason = current.get("reason") if current else None
                    current_kind = current.get("kind") if current else None
                    if current_kind is None:
                        current_kind = infer_manual_kind(current_reason)
                    if current and current.get("status") == status and current_kind == kind and preserve_reason(current_reason):
                        reason_to_store = current_reason
                    else:
                        reason_to_store = reason
                    section_program_overrides[function_name] = {"status": status, "kind": kind, "reason": reason_to_store}

            if not section_overrides:
                test_overrides.pop("sections", None)
            if not program_overrides:
                test_overrides.pop("programs", None)
            if not test_overrides:
                odata.pop("test_overrides", None)

    return unknown_diagnostics


def main() -> int:
    args = parse_args()
    inventory_path = Path(args.inventory)
    samples_root = Path(args.samples_root)
    check_bin = Path(args.check_bin)

    if args.jobs < 1:
        print("error: --jobs must be >= 1", file=sys.stderr)
        return 2
    if args.timeout_seconds < 1:
        print("error: --timeout-seconds must be >= 1", file=sys.stderr)
        return 2
    if not inventory_path.exists():
        print(f"error: inventory not found: {inventory_path}", file=sys.stderr)
        return 2
    if not samples_root.exists():
        print(f"error: samples root not found: {samples_root}", file=sys.stderr)
        return 2
    if not check_bin.exists():
        print(f"error: check binary not found: {check_bin}", file=sys.stderr)
        return 2

    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    unknown_diagnostics = refresh_expectations(inventory, samples_root, check_bin, args.jobs, args.timeout_seconds)
    with open(inventory_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(inventory, indent=2, sort_keys=True) + "\n")
    print(f"Wrote {inventory_path}", file=sys.stderr)
    if unknown_diagnostics:
        print(
            f"warning: {len(unknown_diagnostics)} verifier failures have diagnostics that are not mapped "
            "to a known limitation kind; any existing curated overrides were left untouched.",
            file=sys.stderr,
        )
        for project, object_name, section, function_name, diagnostic in unknown_diagnostics[:20]:
            print(
                f"  unknown: {project}/{object_name} {section}::{function_name} -> {diagnostic}",
                file=sys.stderr,
            )
        if args.fail_on_unknown:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
