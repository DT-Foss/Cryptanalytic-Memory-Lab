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
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr const char *kRequiredVersion = "3.0.0";
constexpr const char *kHeaderSchema =
    "o1-256-cadical-assumption-core-header-v1";
constexpr const char *kCandidateSchema =
    "o1-256-cadical-assumption-core-candidate-v1";
constexpr const char *kFooterSchema =
    "o1-256-cadical-assumption-core-footer-v1";
constexpr int kKeyBits = 256;
constexpr int kKeyBytes = 32;
constexpr int kMaximumVariables = 1000000;
constexpr int kFrozenSeed = 0;
constexpr int kFrozenConflictLimit = 4096;
constexpr int kMaximumCandidates = 4096;

struct Arguments {
  std::string cnf_path;
  std::string candidate_path;
  int seed = -1;
  int conflict_limit = -1;
};

struct Candidate {
  std::string family;
  int ordinal = -1;
  std::string key_hex;
  std::array<unsigned char, kKeyBytes> key{};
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
  const std::string owned(value);
  char *end = nullptr;
  errno = 0;
  const long parsed = std::strtol(owned.c_str(), &end, 10);
  if (errno || !end || *end || parsed < minimum || parsed > maximum)
    throw std::runtime_error(std::string(field) + " is invalid");
  return static_cast<int>(parsed);
}

void print_help() {
  std::cout
      << "usage: cadical_full256_assumption_core --cnf PATH "
         "--candidates PATH --conflict-limit 4096 --seed 0\n\n"
         "Candidate rows are FAMILY<TAB>ORDINAL<TAB>64-lowercase-hex. "
         "One solver persists across the ordered candidate stream.\n";
}

Arguments parse_arguments(int argc, char **argv) {
  Arguments result;
  bool cnf_seen = false;
  bool candidates_seen = false;
  bool seed_seen = false;
  bool conflicts_seen = false;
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
    } else if (argument == "--candidates") {
      if (candidates_seen)
        throw std::runtime_error("duplicate --candidates");
      candidates_seen = true;
      result.candidate_path = value;
    } else if (argument == "--seed") {
      if (seed_seen)
        throw std::runtime_error("duplicate --seed");
      seed_seen = true;
      result.seed = parse_integer(value, "seed", 0, 2000000000);
    } else if (argument == "--conflict-limit") {
      if (conflicts_seen)
        throw std::runtime_error("duplicate --conflict-limit");
      conflicts_seen = true;
      result.conflict_limit =
          parse_integer(value, "conflict-limit", 1, 1000000000);
    } else {
      throw std::runtime_error("unknown argument " + argument);
    }
  }
  if (!cnf_seen || result.cnf_path.empty() || !candidates_seen ||
      result.candidate_path.empty() || !seed_seen || !conflicts_seen)
    throw std::runtime_error("required arguments are missing");
  if (result.seed != kFrozenSeed ||
      result.conflict_limit != kFrozenConflictLimit)
    throw std::runtime_error("frozen seed or conflict limit differs");
  return result;
}

int hex_nibble(char value) {
  if (value >= '0' && value <= '9')
    return value - '0';
  if (value >= 'a' && value <= 'f')
    return value - 'a' + 10;
  throw std::runtime_error("candidate key is not lowercase hexadecimal");
}

bool valid_family(const std::string &value) {
  return !value.empty() && value.size() <= 48 &&
         std::all_of(value.begin(), value.end(), [](char character) {
           return (character >= 'a' && character <= 'z') ||
                  (character >= '0' && character <= '9') || character == '_' ||
                  character == '-';
         });
}

Candidate parse_candidate_line(const std::string &line, int expected_ordinal) {
  const size_t first = line.find('\t');
  const size_t second =
      first == std::string::npos ? std::string::npos : line.find('\t', first + 1);
  if (first == std::string::npos || second == std::string::npos ||
      line.find('\t', second + 1) != std::string::npos)
    throw std::runtime_error("candidate row must contain exactly three fields");
  Candidate result;
  result.family = line.substr(0, first);
  result.ordinal = parse_integer(
      std::string_view(line).substr(first + 1, second - first - 1),
      "candidate ordinal", 0, kMaximumCandidates - 1);
  result.key_hex = line.substr(second + 1);
  if (!valid_family(result.family) || result.ordinal != expected_ordinal ||
      result.key_hex.size() != 2 * kKeyBytes)
    throw std::runtime_error("candidate row identity differs");
  for (int index = 0; index < kKeyBytes; ++index) {
    result.key[static_cast<size_t>(index)] = static_cast<unsigned char>(
        16 * hex_nibble(result.key_hex[static_cast<size_t>(2 * index)]) +
        hex_nibble(result.key_hex[static_cast<size_t>(2 * index + 1)]));
  }
  return result;
}

std::vector<Candidate> read_candidates(const std::string &path) {
  std::ifstream input(path);
  if (!input)
    throw std::runtime_error("cannot open candidate stream");
  std::vector<Candidate> result;
  std::set<std::string> unique;
  std::string line;
  while (std::getline(input, line)) {
    if (!line.empty() && line.back() == '\r')
      throw std::runtime_error("candidate stream must use LF endings");
    if (line.empty())
      throw std::runtime_error("candidate stream contains an empty row");
    if (result.size() >= kMaximumCandidates)
      throw std::runtime_error("candidate stream is too large");
    Candidate candidate =
        parse_candidate_line(line, static_cast<int>(result.size()));
    if (!unique.insert(candidate.key_hex).second)
      throw std::runtime_error("candidate stream contains a duplicate key");
    result.push_back(std::move(candidate));
  }
  if (!input.eof() || result.empty())
    throw std::runtime_error("candidate stream is empty or malformed");
  return result;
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

int64_t statistic(CaDiCaL::Solver &solver, const char *name) {
  return solver.get_statistic_value(name);
}

Snapshot snapshot(CaDiCaL::Solver &solver) {
  return {statistic(solver, "conflicts"), statistic(solver, "decisions"),
          statistic(solver, "propagations")};
}

Snapshot subtract_snapshot(const Snapshot &value, const Snapshot &baseline) {
  const Snapshot result{value.conflicts - baseline.conflicts,
                        value.decisions - baseline.decisions,
                        value.propagations - baseline.propagations};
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

std::string bytes_hex(const std::array<unsigned char, kKeyBytes> &value) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (unsigned char byte : value)
    out << std::setw(2) << static_cast<unsigned>(byte);
  return out.str();
}

std::vector<int> assumptions_for(const Candidate &candidate) {
  std::vector<int> result;
  result.reserve(kKeyBits);
  for (int byte_index = 0; byte_index < kKeyBytes; ++byte_index) {
    const unsigned char byte = candidate.key[static_cast<size_t>(byte_index)];
    for (int bit = 0; bit < 8; ++bit) {
      const int variable = byte_index * 8 + bit + 1;
      result.push_back((byte >> bit) & 1U ? variable : -variable);
    }
  }
  return result;
}

std::string key_hex(CaDiCaL::Solver &solver) {
  std::array<unsigned char, kKeyBytes> key{};
  for (int byte_index = 0; byte_index < kKeyBytes; ++byte_index) {
    unsigned char value = 0;
    for (int bit = 0; bit < 8; ++bit) {
      const int variable = byte_index * 8 + bit + 1;
      const int literal = solver.val(variable);
      if (!literal)
        throw std::runtime_error("SAT key model is incomplete");
      if (literal > 0)
        value = static_cast<unsigned char>(value | (1U << bit));
    }
    key[static_cast<size_t>(byte_index)] = value;
  }
  return bytes_hex(key);
}

void configure_solver(CaDiCaL::Solver &solver, const Arguments &arguments) {
  if (!solver.configure("plain") || !solver.set("seed", arguments.seed) ||
      !solver.set("quiet", 1) || !solver.set("factor", 0) ||
      !solver.set("lucky", 0) || !solver.set("walk", 0) ||
      !solver.set("rephase", 0) || !solver.set("forcephase", 1))
    throw std::runtime_error("CaDiCaL rejected deterministic search options");
}

std::string render_header(const Arguments &arguments, int variables,
                          size_t candidate_count) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kHeaderSchema
      << "\",\"cadical_version\":\"" << CaDiCaL::Solver::version()
      << "\",\"variables\":" << variables
      << ",\"key_variables\":256,\"candidate_count\":" << candidate_count
      << ",\"conflict_limit_per_candidate\":" << arguments.conflict_limit
      << ",\"seed\":" << arguments.seed
      << ",\"state_lifecycle\":\"persistent-learned-clauses-across-candidates\""
      << ",\"core_semantics\":\"negated-failed-assumptions-form-key-only-implicate\""
      << ",\"peak_rss_bytes\":" << peak_rss_bytes() << "}\n";
  return out.str();
}

std::string render_candidate(const Candidate &candidate, int status,
                             const Snapshot &delta,
                             const Snapshot &cumulative,
                             int64_t wall_microseconds,
                             const std::array<unsigned char, kKeyBytes> &mask,
                             int core_width, const std::string &model) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kCandidateSchema
      << "\",\"ordinal\":" << candidate.ordinal << ",\"family\":\""
      << candidate.family << "\",\"key_hex\":\"" << candidate.key_hex
      << "\",\"status\":" << status
      << ",\"core_width\":" << core_width << ",\"core_mask_hex\":\""
      << bytes_hex(mask) << "\",\"delta_conflicts\":" << delta.conflicts
      << ",\"delta_decisions\":" << delta.decisions
      << ",\"delta_propagations\":" << delta.propagations
      << ",\"cumulative_conflicts\":" << cumulative.conflicts
      << ",\"cumulative_decisions\":" << cumulative.decisions
      << ",\"cumulative_propagations\":" << cumulative.propagations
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

std::string render_footer(const Snapshot &cumulative, int sat, int unsat,
                          int unknown, int minimum_core_width) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kFooterSchema << "\",\"sat_count\":" << sat
      << ",\"unsat_count\":" << unsat << ",\"unknown_count\":" << unknown
      << ",\"minimum_core_width\":";
  if (minimum_core_width <= kKeyBits)
    out << minimum_core_width;
  else
    out << "null";
  out << ",\"total_conflicts\":" << cumulative.conflicts
      << ",\"total_decisions\":" << cumulative.decisions
      << ",\"total_propagations\":" << cumulative.propagations
      << ",\"peak_rss_bytes\":" << peak_rss_bytes() << "}\n";
  return out.str();
}

} // namespace

int main(int argc, char **argv) {
  try {
    const Arguments arguments = parse_arguments(argc, argv);
    if (std::string(CaDiCaL::Solver::version()) != kRequiredVersion)
      throw std::runtime_error("CaDiCaL runtime must be exactly 3.0.0");
    const std::vector<Candidate> candidates =
        read_candidates(arguments.candidate_path);

    CaDiCaL::Solver solver;
    configure_solver(solver, arguments);
    int variables = 0;
    if (const char *error =
            solver.read_dimacs(arguments.cnf_path.c_str(), variables, 2))
      throw std::runtime_error(std::string("DIMACS read failed: ") + error);
    if (variables < kKeyBits || variables > kMaximumVariables)
      throw std::runtime_error("DIMACS variable count differs");
    if (solver.propagate() != 0)
      throw std::runtime_error("root propagation reached terminal status");
    const Snapshot baseline = snapshot(solver);
    write_all(STDOUT_FILENO,
              render_header(arguments, variables, candidates.size()));

    int sat = 0;
    int unsat = 0;
    int unknown = 0;
    int minimum_core_width = kKeyBits + 1;
    for (const Candidate &candidate : candidates) {
      const auto started = std::chrono::steady_clock::now();
      const Snapshot before = snapshot(solver);
      const std::vector<int> assumptions = assumptions_for(candidate);
      for (int literal : assumptions)
        solver.assume(literal);
      if (!solver.limit("conflicts", arguments.conflict_limit))
        throw std::runtime_error("CaDiCaL rejected conflict limit");
      const int status = solver.solve();
      if (status != 0 && status != 10 && status != 20)
        throw std::runtime_error("CaDiCaL returned an invalid status");
      const Snapshot after = snapshot(solver);
      const Snapshot delta = subtract_snapshot(after, before);
      const Snapshot cumulative = subtract_snapshot(after, baseline);
      if (status == 0 && delta.conflicts < arguments.conflict_limit)
        throw std::runtime_error("CaDiCaL stopped before the conflict limit");

      std::array<unsigned char, kKeyBytes> core_mask{};
      int core_width = 0;
      std::string model;
      if (status == 20) {
        ++unsat;
        for (int bit = 0; bit < kKeyBits; ++bit) {
          if (solver.failed(assumptions[static_cast<size_t>(bit)])) {
            core_mask[static_cast<size_t>(bit / 8)] = static_cast<unsigned char>(
                core_mask[static_cast<size_t>(bit / 8)] | (1U << (bit % 8)));
            ++core_width;
          }
        }
        if (!core_width)
          throw std::runtime_error(
              "base formula proved UNSAT independently of assumptions");
        minimum_core_width = std::min(minimum_core_width, core_width);
      } else if (status == 10) {
        ++sat;
        model = key_hex(solver);
        if (model != candidate.key_hex)
          throw std::runtime_error("SAT model violates the complete key assumptions");
      } else {
        ++unknown;
      }
      const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - started);
      write_all(STDOUT_FILENO,
                render_candidate(candidate, status, delta, cumulative,
                                 elapsed.count(), core_mask, core_width, model));
    }
    const Snapshot cumulative = subtract_snapshot(snapshot(solver), baseline);
    write_all(STDOUT_FILENO,
              render_footer(cumulative, sat, unsat, unknown,
                            minimum_core_width));
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "cadical_full256_assumption_core: " << error.what() << '\n';
    return 1;
  }
}
