#!/usr/bin/env python3
"""Generate the isolated O1C-0210 native from the pinned O1C-0156 V2 source."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE_SOURCE = (
    ROOT / "scratch/o1c0156_explicit_mask_resident/explicit_mask_resident_v2.cpp"
)
BASE_SOURCE_SHA256 = "8d3ae527a43c61a02e8e096048528022acb5d40b9307148ba588447b3d2d8281"
DEFAULT_OUTPUT = HERE / "explicit_mask_resident_crossover.cpp"


class GenerationError(RuntimeError):
    pass


def sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def replace_once(source: str, old: str, new: str, label: str) -> str:
    count = source.count(old)
    if count != 1:
        raise GenerationError(f"{label}: expected one source anchor, observed {count}")
    return source.replace(old, new, 1)


def transform(base: str) -> str:
    source = base
    source = replace_once(
        source,
        "#include <vector>\n",
        '#include <vector>\n\n#include "assumption_feed_crossover.hpp"\n',
        "header include",
    )
    source = replace_once(
        source,
        "constexpr const char *kExplicitHeaderSchema =\n"
        '    "o1c0156-explicit-mask-resident-header-v1";\n'
        "constexpr const char *kExplicitCommandSchema =\n"
        '    "o1c0156-explicit-mask-resident-command-v1";\n'
        "constexpr const char *kExplicitReceiptSchema =\n"
        '    "o1c0156-explicit-mask-resident-receipt-v1";\n'
        "constexpr const char *kExplicitRejectionSchema =\n"
        '    "o1c0156-explicit-mask-resident-rejection-v1";\n'
        "constexpr const char *kExplicitFooterSchema =\n"
        '    "o1c0156-explicit-mask-resident-footer-v1";',
        "constexpr const char *kExplicitHeaderSchema =\n"
        '    "o1c0210-assumption-feed-crossover-header-v1";\n'
        "constexpr const char *kExplicitCommandSchema =\n"
        '    "o1c0210-assumption-feed-crossover-command-v1";\n'
        "constexpr const char *kExplicitReceiptSchema =\n"
        '    "o1c0210-assumption-feed-crossover-receipt-v1";\n'
        "constexpr const char *kExplicitRejectionSchema =\n"
        '    "o1c0210-assumption-feed-crossover-rejection-v1";\n'
        "constexpr const char *kExplicitFooterSchema =\n"
        '    "o1c0210-assumption-feed-crossover-footer-v1";',
        "wire schemas",
    )
    source = replace_once(
        source,
        "  int seed = -1;\n  int command_fd = STDIN_FILENO;\n};",
        "  int seed = -1;\n"
        "  int command_fd = STDIN_FILENO;\n"
        "  o1c0210::AssumptionFeedPolicy assumption_feed_policy{};\n"
        "};",
        "argument policy",
    )
    source = replace_once(
        source,
        '"usage: explicit-mask-resident --cnf PATH --candidate-hex HEX64 "',
        '"usage: explicit-mask-resident-crossover --cnf PATH "\n'
        '      "--candidate-hex HEX64 "',
        "help binary name",
    )
    source = replace_once(
        source,
        '      "--conflict-limit 4096 --query-limit 512 --seed 0 "\n'
        '      "[--command-fd FD]\\n");',
        '      "--conflict-limit 4096 --query-limit 512 --seed 0 "\n'
        '      "[--command-fd FD] [--assumption-feed-mode natural|selector-"\n'
        '      "crossover] [--assumption-crossover-sequence SEQUENCE]\\n");',
        "help",
    )
    source = replace_once(
        source,
        '    else if (option == "--command-fd")\n'
        '      result.command_fd = parse_integer(value, "command-fd", 0, 1000000);\n'
        "    else\n"
        '      throw std::runtime_error("unknown argument " + option);',
        '    else if (option == "--command-fd")\n'
        '      result.command_fd = parse_integer(value, "command-fd", 0, 1000000);\n'
        '    else if (option == "--assumption-feed-mode")\n'
        "      result.assumption_feed_policy.mode = o1c0210::parse_mode(value);\n"
        '    else if (option == "--assumption-crossover-sequence")\n'
        "      result.assumption_feed_policy.crossover_sequence =\n"
        "          static_cast<uint64_t>(parse_integer(\n"
        '              value, "assumption-crossover-sequence", 0,\n'
        "              kFrozenQueryLimit));\n"
        "    else\n"
        '      throw std::runtime_error("unknown argument " + option);',
        "argument parsing",
    )
    source = replace_once(
        source,
        "  if (result.command_fd == STDOUT_FILENO || result.command_fd == STDERR_FILENO)\n"
        '    throw std::runtime_error("command-fd must be stdin or a dedicated descriptor");\n'
        "  return result;",
        "  if (result.command_fd == STDOUT_FILENO || result.command_fd == STDERR_FILENO)\n"
        '    throw std::runtime_error("command-fd must be stdin or a dedicated descriptor");\n'
        "  o1c0210::validate_policy(result.assumption_feed_policy);\n"
        "  return result;",
        "policy validation",
    )
    source = replace_once(
        source,
        '      << ",\\"key_variables\\":256,\\"conflict_limit_per_query\\":"\n'
        '      << arguments.conflict_limit << ",\\"query_limit\\":"\n'
        '      << arguments.query_limit << ",\\"seed\\":" << arguments.seed\n'
        '      << ",\\"candidate_hex\\":" << json_string(arguments.candidate_hex)',
        '      << ",\\"key_variables\\":256,\\"conflict_limit_per_query\\":"\n'
        '      << arguments.conflict_limit << ",\\"query_limit\\":"\n'
        '      << arguments.query_limit << ",\\"seed\\":" << arguments.seed\n'
        '      << ",\\"assumption_feed_mode\\":"\n'
        "      << json_string(o1c0210::mode_name(\n"
        "             arguments.assumption_feed_policy.mode))\n"
        '      << ",\\"assumption_crossover_sequence\\":";\n'
        "  if (arguments.assumption_feed_policy.crossover_sequence)\n"
        "    out << *arguments.assumption_feed_policy.crossover_sequence;\n"
        "  else\n"
        '    out << "null";\n'
        '  out << ",\\"candidate_hex\\":" << json_string(arguments.candidate_hex)',
        "header policy receipt",
    )
    source = replace_once(
        source,
        "std::string render_receipt(const ExplicitCommand &command,\n"
        "                           const OrderSnapshot &selector,\n"
        "                           uint64_t active_generation_before,",
        "std::string render_receipt(\n"
        "    const ExplicitCommand &command, const OrderSnapshot &selector,\n"
        "    const o1c0210::AssumptionFeedResult &assumption_feed,\n"
        "    const std::string &assumption_order_sha256,\n"
        "    uint64_t active_generation_before,",
        "receipt signature",
    )
    source = replace_once(
        source,
        '      << ",\\"selector_reload_status\\":"\n'
        "      << json_string(selector.reload_status)\n"
        '      << ",\\"active_generation_before\\":" << active_generation_before',
        '      << ",\\"selector_reload_status\\":"\n'
        "      << json_string(selector.reload_status)\n"
        '      << ",\\"assumption_order_source\\":"\n'
        "      << json_string(o1c0210::source_name(assumption_feed.source))\n"
        '      << ",\\"assumption_order_sha256\\":"\n'
        "      << json_string(assumption_order_sha256)\n"
        '      << ",\\"assumption_count\\":" << assumption_feed.assumptions.size()\n'
        '      << ",\\"active_generation_before\\":" << active_generation_before',
        "receipt actuator evidence",
    )
    source = replace_once(
        source,
        "    std::vector<std::pair<int, int>> assumptions;\n"
        "    assumptions.reserve(static_cast<size_t>(mask_width(query)));\n"
        "    for (const int variable : feed_order_.variables) {\n"
        "      if (mask_test(query, variable)) {\n"
        "        const int literal =\n"
        "            candidate_literal_[static_cast<size_t>(variable - 1)];\n"
        "        solver_.assume(literal);\n"
        "        assumptions.emplace_back(variable, literal);\n"
        "      }\n"
        "    }\n"
        "    if (assumptions.size() != static_cast<size_t>(mask_width(query)))\n"
        '      throw std::runtime_error("ordered explicit query width differs");',
        "    const o1c0210::AssumptionFeedResult assumption_feed =\n"
        "        o1c0210::feed_solver_assumptions(\n"
        "            solver_, arguments_.assumption_feed_policy, command.sequence,\n"
        "            std::span<const int>(feed_order_.variables),\n"
        "            std::span<const int>(selector.variables),\n"
        "            static_cast<size_t>(mask_width(query)),\n"
        "            [&](int variable) { return mask_test(query, variable); },\n"
        "            [&](int variable) {\n"
        "              return candidate_literal_[static_cast<size_t>(variable - 1)];\n"
        "            });\n"
        "    const auto &assumptions = assumption_feed.assumptions;\n"
        "    const std::string &assumption_order_sha256 =\n"
        "        assumption_feed.source == o1c0210::AssumptionOrderSource::Selector\n"
        "            ? selector.sha256\n"
        "            : feed_order_.sha256;",
        "solver assumption actuator",
    )
    source = replace_once(
        source,
        "              render_receipt(command, selector, active_generation_before,\n"
        "                             active_generation, active_before, query,",
        "              render_receipt(command, selector, assumption_feed,\n"
        "                             assumption_order_sha256,\n"
        "                             active_generation_before, active_generation,\n"
        "                             active_before, query,",
        "receipt call",
    )
    source = replace_once(
        source,
        "    LiveOrder live_order(arguments.live_order_path,\n"
        "                         arguments.order_metadata_path);\n"
        "    const auto literals = candidate_literals(arguments.candidate_hex);",
        "    LiveOrder live_order(arguments.live_order_path,\n"
        "                         arguments.order_metadata_path);\n"
        "    o1c0210::validate_same_variable_set(\n"
        "        std::span<const int>(feed_order.variables),\n"
        "        std::span<const int>(live_order.initial().variables));\n"
        "    const auto literals = candidate_literals(arguments.candidate_hex);",
        "initial order equivalence",
    )
    source = replace_once(
        source,
        "    std::cerr << \"explicit_mask_resident_v2: \" << error.what() << '\\n';",
        '    std::cerr << "explicit_mask_resident_crossover: " << error.what()\n'
        "              << '\\n';",
        "error label",
    )
    return (
        "// Generated deterministically by O1C-0210 generate_native.py from "
        f"O1C-0156 V2 source {BASE_SOURCE_SHA256}.\n"
        "// Do not edit this generated file; edit the generator or actuator "
        "header.\n" + source
    )


def atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def generate(output: Path, check: bool) -> str:
    if not BASE_SOURCE.is_file() or BASE_SOURCE.is_symlink():
        raise GenerationError("pinned O1C-0156 V2 source is absent or not regular")
    base_payload = BASE_SOURCE.read_bytes()
    observed = sha256(base_payload)
    if observed != BASE_SOURCE_SHA256:
        raise GenerationError(
            f"pinned O1C-0156 V2 source differs: {observed} != {BASE_SOURCE_SHA256}"
        )
    try:
        base = base_payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GenerationError("pinned source is not UTF-8") from exc
    generated = transform(base).encode("utf-8")
    if check:
        if not output.is_file() or output.is_symlink():
            raise GenerationError("generated native source is absent or not regular")
        if output.read_bytes() != generated:
            raise GenerationError("generated native source is stale")
    else:
        atomic_write(output, generated)
    return sha256(generated)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    output = arguments.output.resolve()
    try:
        output.relative_to(HERE)
    except ValueError as exc:
        raise GenerationError("generated output must remain inside O1C-0210") from exc
    digest = generate(output, arguments.check)
    print(f"{output.name} sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
