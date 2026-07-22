#include <cadical.hpp>

#include <sys/resource.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr const char *kRequiredVersion = "3.0.0";
constexpr const char *kSchema = "o1c0157-m244-p009-p010-query-v1";
constexpr const char *kCandidateHex =
    "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592";
constexpr const char *kM244MaskHex =
    "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f";
constexpr const char *kM242MaskHex =
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f";
constexpr const char *kM244ClauseSha256 =
    "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047";
constexpr const char *kM242ClauseSha256 =
    "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f";
constexpr int kKeyBits = 256;
constexpr int kKeyBytes = 32;
constexpr int kMaximumVariables = 1000000;
constexpr int kFrozenConflictLimit = 4096;
constexpr int kFrozenSeed = 0;

using Bytes = std::array<unsigned char, kKeyBytes>;

struct Arguments {
  std::string cnf_path;
  std::string candidate_hex;
  std::string m244_mask_hex;
  std::string query_mask_hex;
  std::string injected_clause_sha256;
  int conflict_limit = -1;
  int seed = -1;
};

struct Snapshot {
  int64_t conflicts = -1;
  int64_t decisions = -1;
  int64_t propagations = -1;
};

int parse_integer(std::string_view value, const char *field, int minimum,
                  int maximum) {
  if (value.empty())
    throw std::runtime_error(std::string(field) + " is empty");
  if (value.size() > 1U && value.front() == '0')
    throw std::runtime_error(std::string(field) + " is not canonical");
  int parsed = 0;
  for (const char character : value) {
    if (character < '0' || character > '9')
      throw std::runtime_error(std::string(field) + " is invalid");
    const int digit = character - '0';
    if (parsed > (maximum - digit) / 10)
      throw std::runtime_error(std::string(field) + " is invalid");
    parsed = 10 * parsed + digit;
  }
  if (parsed < minimum || parsed > maximum)
    throw std::runtime_error(std::string(field) + " is invalid");
  return parsed;
}

void print_help() {
  std::cout
      << "usage: cadical-o1c0157-m244-p009-p010 --cnf PATH "
         "--candidate-hex HEX64 --m244-mask-hex MASK64 "
         "--query-mask-hex MASK64 --inject-proven-clause-sha256 SHA256 "
         "--conflict-limit 4096 --seed 0\n\n"
         "Reads one DIMACS formula, injects the sealed M244 blocking clause "
         "before root propagation, and issues exactly one M242 assumption "
         "query obtained by removing variables 9 and 10. Emits one JSONL row.\n";
}

Arguments parse_arguments(int argc, char **argv) {
  Arguments result;
  bool cnf_seen = false;
  bool candidate_seen = false;
  bool m244_seen = false;
  bool query_seen = false;
  bool injection_seen = false;
  bool conflict_seen = false;
  bool seed_seen = false;
  for (int index = 1; index < argc; ++index) {
    const std::string argument = argv[index];
    if (argument == "--help") {
      print_help();
      std::exit(0);
    }
    if (index + 1 >= argc)
      throw std::runtime_error("missing value for " + argument);
    const std::string value = argv[++index];
    if (argument == "--cnf") {
      if (cnf_seen)
        throw std::runtime_error("duplicate --cnf");
      cnf_seen = true;
      result.cnf_path = value;
    } else if (argument == "--candidate-hex") {
      if (candidate_seen)
        throw std::runtime_error("duplicate --candidate-hex");
      candidate_seen = true;
      result.candidate_hex = value;
    } else if (argument == "--m244-mask-hex") {
      if (m244_seen)
        throw std::runtime_error("duplicate --m244-mask-hex");
      m244_seen = true;
      result.m244_mask_hex = value;
    } else if (argument == "--query-mask-hex") {
      if (query_seen)
        throw std::runtime_error("duplicate --query-mask-hex");
      query_seen = true;
      result.query_mask_hex = value;
    } else if (argument == "--inject-proven-clause-sha256") {
      if (injection_seen)
        throw std::runtime_error(
            "duplicate --inject-proven-clause-sha256");
      injection_seen = true;
      result.injected_clause_sha256 = value;
    } else if (argument == "--conflict-limit") {
      if (conflict_seen)
        throw std::runtime_error("duplicate --conflict-limit");
      conflict_seen = true;
      result.conflict_limit =
          parse_integer(value, "conflict-limit", 1, 1000000000);
    } else if (argument == "--seed") {
      if (seed_seen)
        throw std::runtime_error("duplicate --seed");
      seed_seen = true;
      result.seed = parse_integer(value, "seed", 0, 2000000000);
    } else {
      throw std::runtime_error("unknown argument " + argument);
    }
  }
  if (!cnf_seen || result.cnf_path.empty() || !candidate_seen || !m244_seen ||
      !query_seen || !injection_seen || !conflict_seen || !seed_seen)
    throw std::runtime_error("required arguments are missing");
  if (result.candidate_hex != kCandidateHex ||
      result.m244_mask_hex != kM244MaskHex ||
      result.query_mask_hex != kM242MaskHex ||
      result.injected_clause_sha256 != kM244ClauseSha256 ||
      result.conflict_limit != kFrozenConflictLimit ||
      result.seed != kFrozenSeed)
    throw std::runtime_error("frozen O1C-0157 query arguments differ");
  return result;
}

int hex_nibble(char value) {
  if (value >= '0' && value <= '9')
    return value - '0';
  if (value >= 'a' && value <= 'f')
    return value - 'a' + 10;
  throw std::runtime_error("hex input is not lowercase hexadecimal");
}

Bytes parse_hex(const std::string &value, const char *label) {
  if (value.size() != 2U * kKeyBytes)
    throw std::runtime_error(std::string(label) + " length differs");
  Bytes result{};
  for (int index = 0; index < kKeyBytes; ++index) {
    result[static_cast<size_t>(index)] = static_cast<unsigned char>(
        16 * hex_nibble(value[2U * static_cast<size_t>(index)]) +
        hex_nibble(value[2U * static_cast<size_t>(index) + 1U]));
  }
  return result;
}

int mask_width(const Bytes &mask) {
  int result = 0;
  for (const unsigned char byte : mask)
    result += __builtin_popcount(static_cast<unsigned>(byte));
  return result;
}

bool mask_test(const Bytes &mask, int variable) {
  const int bit = variable - 1;
  return mask[static_cast<size_t>(bit / 8)] & (1U << (bit % 8));
}

bool key_test(const Bytes &key, int variable) {
  const int bit = variable - 1;
  return key[static_cast<size_t>(bit / 8)] & (1U << (bit % 8));
}

std::string bytes_hex(const Bytes &value) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (const unsigned char byte : value)
    out << std::setw(2) << static_cast<unsigned>(byte);
  return out.str();
}

std::vector<int> blocking_clause(const Bytes &candidate, const Bytes &mask) {
  std::vector<int> result;
  result.reserve(static_cast<size_t>(mask_width(mask)));
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    if (mask_test(mask, variable))
      result.push_back(key_test(candidate, variable) ? -variable : variable);
  }
  return result;
}

std::vector<int> assumptions(const Bytes &candidate, const Bytes &mask) {
  std::vector<int> result;
  result.reserve(static_cast<size_t>(mask_width(mask)));
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    if (mask_test(mask, variable))
      result.push_back(key_test(candidate, variable) ? variable : -variable);
  }
  return result;
}

void validate_semantics(const Bytes &m244, const Bytes &query) {
  if (mask_width(m244) != 244 || mask_width(query) != 242)
    throw std::runtime_error("frozen mask widths differ");
  std::vector<int> removed;
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    if (mask_test(query, variable) && !mask_test(m244, variable))
      throw std::runtime_error("query mask is not a subset of M244");
    if (mask_test(m244, variable) && !mask_test(query, variable))
      removed.push_back(variable);
  }
  if (removed != std::vector<int>({9, 10}))
    throw std::runtime_error("query does not remove exactly variables 9 and 10");
}

void write_all(int descriptor, const std::string &value) {
  size_t offset = 0;
  while (offset < value.size()) {
    const ssize_t written =
        ::write(descriptor, value.data() + offset, value.size() - offset);
    if (written < 0) {
      if (errno == EINTR)
        continue;
      throw std::runtime_error(std::string("write failed: ") +
                               std::strerror(errno));
    }
    if (!written)
      throw std::runtime_error("write made no progress");
    offset += static_cast<size_t>(written);
  }
}

Snapshot snapshot(CaDiCaL::Solver &solver) {
  const Snapshot result{solver.get_statistic_value("conflicts"),
                        solver.get_statistic_value("decisions"),
                        solver.get_statistic_value("propagations")};
  if (result.conflicts < 0 || result.decisions < 0 ||
      result.propagations < 0)
    throw std::runtime_error("solver statistics are unavailable");
  return result;
}

Snapshot subtract_snapshot(const Snapshot &after, const Snapshot &before) {
  const Snapshot result{after.conflicts - before.conflicts,
                        after.decisions - before.decisions,
                        after.propagations - before.propagations};
  if (result.conflicts < 0 || result.decisions < 0 ||
      result.propagations < 0)
    throw std::runtime_error("solver statistics moved backwards");
  return result;
}

int64_t peak_rss_bytes() {
  struct rusage usage {};
  if (getrusage(RUSAGE_SELF, &usage))
    throw std::runtime_error("getrusage failed");
#ifdef __APPLE__
  return static_cast<int64_t>(usage.ru_maxrss);
#else
  return static_cast<int64_t>(usage.ru_maxrss) * 1024;
#endif
}

void configure_solver(CaDiCaL::Solver &solver, const Arguments &arguments) {
  if (!solver.configure("plain") || !solver.set("seed", arguments.seed) ||
      !solver.set("quiet", 1) || !solver.set("factor", 0) ||
      !solver.set("lucky", 0) || !solver.set("walk", 0) ||
      !solver.set("rephase", 0) || !solver.set("forcephase", 1))
    throw std::runtime_error("CaDiCaL rejected deterministic search options");
}

std::string full_key_model(CaDiCaL::Solver &solver) {
  Bytes key{};
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    const int literal = solver.val(variable);
    if (!literal)
      throw std::runtime_error("SAT key model is incomplete");
    if (literal > 0) {
      const int bit = variable - 1;
      key[static_cast<size_t>(bit / 8)] = static_cast<unsigned char>(
          key[static_cast<size_t>(bit / 8)] | (1U << (bit % 8)));
    }
  }
  return bytes_hex(key);
}

std::string render_record(int variables, int status, const Bytes &core_mask,
                          int core_width, const Snapshot &delta,
                          int64_t wall_microseconds,
                          const std::string &model) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kSchema << "\",\"cadical_version\":\""
      << CaDiCaL::Solver::version() << "\",\"formula_variables\":"
      << variables << ",\"key_variables\":256,\"candidate_hex\":\""
      << kCandidateHex << "\",\"injected_clause_mask_hex\":\""
      << kM244MaskHex
      << "\",\"injected_clause_width\":244,\"injected_clause_sha256\":\""
      << kM244ClauseSha256
      << "\",\"injection_before_root_propagation\":true"
      << ",\"attempted_drop_mask_hex\":\""
         "0003000000000000000000000000000000000000000000000000000000000000\""
      << ",\"query_mask_hex\":\"" << kM242MaskHex
      << "\",\"query_width\":242,\"query_clause_sha256\":\""
      << kM242ClauseSha256
      << "\",\"removed_variables\":[9,10],\"conflict_limit\":4096"
      << ",\"seed\":0,\"status\":" << status
      << ",\"failed_core_mask_hex\":\"" << bytes_hex(core_mask)
      << "\",\"failed_core_width\":" << core_width
      << ",\"delta_conflicts\":" << delta.conflicts
      << ",\"delta_decisions\":" << delta.decisions
      << ",\"delta_propagations\":" << delta.propagations
      << ",\"wall_microseconds\":" << wall_microseconds
      << ",\"peak_rss_bytes\":" << peak_rss_bytes()
      << ",\"key_model_hex\":";
  if (status == 10)
    out << '"' << model << '"';
  else
    out << "null";
  out << "}\n";
  return out.str();
}

} // namespace

int main(int argc, char **argv) {
  try {
    const Arguments arguments = parse_arguments(argc, argv);
    if (std::string(CaDiCaL::Solver::version()) != kRequiredVersion)
      throw std::runtime_error("CaDiCaL runtime must be exactly 3.0.0");
    const Bytes candidate = parse_hex(arguments.candidate_hex, "candidate");
    const Bytes m244 = parse_hex(arguments.m244_mask_hex, "M244 mask");
    const Bytes query = parse_hex(arguments.query_mask_hex, "query mask");
    validate_semantics(m244, query);

    CaDiCaL::Solver solver;
    configure_solver(solver, arguments);
    int variables = 0;
    if (const char *error =
            solver.read_dimacs(arguments.cnf_path.c_str(), variables, 2))
      throw std::runtime_error(std::string("DIMACS read failed: ") + error);
    if (variables < kKeyBits || variables > kMaximumVariables)
      throw std::runtime_error("DIMACS variable count differs");

    // This is the scientifically material ordering invariant: the sealed M244
    // clause is added to the same solver after DIMACS ingestion and before any
    // root propagation or M242 assumption is submitted.
    const std::vector<int> injected = blocking_clause(candidate, m244);
    if (injected.size() != 244U)
      throw std::runtime_error("injected clause width differs");
    for (const int literal : injected)
      solver.add(literal);
    solver.add(0);
    if (solver.propagate() != 0)
      throw std::runtime_error("root propagation reached terminal status");

    const Snapshot before = snapshot(solver);
    const std::vector<int> query_assumptions = assumptions(candidate, query);
    if (query_assumptions.size() != 242U)
      throw std::runtime_error("query assumption width differs");
    for (const int literal : query_assumptions)
      solver.assume(literal);
    if (!solver.limit("conflicts", arguments.conflict_limit))
      throw std::runtime_error("CaDiCaL rejected conflict limit");

    const auto started = std::chrono::steady_clock::now();
    const int status = solver.solve();
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - started);
    if (status != 0 && status != 10 && status != 20)
      throw std::runtime_error("CaDiCaL returned an invalid status");
    const Snapshot delta = subtract_snapshot(snapshot(solver), before);
    if (status == 0 && delta.conflicts < arguments.conflict_limit)
      throw std::runtime_error("CaDiCaL stopped before the conflict limit");

    Bytes core_mask{};
    int core_width = 0;
    std::string model;
    if (status == 20) {
      for (size_t index = 0; index < query_assumptions.size(); ++index) {
        if (!solver.failed(query_assumptions[index]))
          continue;
        const int variable = std::abs(query_assumptions[index]);
        const int bit = variable - 1;
        core_mask[static_cast<size_t>(bit / 8)] = static_cast<unsigned char>(
            core_mask[static_cast<size_t>(bit / 8)] | (1U << (bit % 8)));
        ++core_width;
      }
      if (core_width <= 0 || core_width > 242)
        throw std::runtime_error("UNSAT failed core is empty or too wide");
    } else if (status == 10) {
      model = full_key_model(solver);
      const Bytes model_bytes = parse_hex(model, "SAT model");
      for (int variable = 1; variable <= kKeyBits; ++variable) {
        if (mask_test(query, variable) &&
            key_test(model_bytes, variable) != key_test(candidate, variable))
          throw std::runtime_error("SAT model violates M242 assumptions");
      }
    }
    write_all(STDOUT_FILENO,
              render_record(variables, status, core_mask, core_width, delta,
                            elapsed.count(), model));
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "cadical_o1c0157_m244_p009_p010: " << error.what() << '\n';
    return 1;
  }
}
