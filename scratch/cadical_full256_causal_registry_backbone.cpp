#include <cadical.hpp>

#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

constexpr const char *kHeaderSchema =
    "o1-256-causal-registry-backbone-header-v1";
constexpr const char *kProbeSchema =
    "o1-256-causal-registry-backbone-probe-v1";
constexpr const char *kVerifySchema =
    "o1-256-causal-registry-target-survival-v1";
constexpr const char *kFooterSchema =
    "o1-256-causal-registry-resource-footer-v1";
constexpr const char *kRequiredVersion = "3.0.0";
constexpr int kKeyBits = 256;
constexpr int kConflictLimit = 2048;
constexpr int kSeed = 0;
constexpr int kMaximumVariables = 1000000;
constexpr unsigned kChildTimeoutSeconds = 30;

enum class Mode { SWEEP, VERIFY };

struct Arguments {
  std::string cnf_path;
  Mode mode = Mode::SWEEP;
  bool mode_seen = false;
  int first_bit = -1;
  int last_bit = -1;
  int conflict_limit = -1;
  int seed = kSeed;
  std::string key_hex;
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

int hex_nibble(char value) {
  if (value >= '0' && value <= '9')
    return value - '0';
  if (value >= 'a' && value <= 'f')
    return value - 'a' + 10;
  throw std::runtime_error("key hex must be lowercase hexadecimal");
}

void validate_key_hex(const std::string &value) {
  if (value.size() != 64)
    throw std::runtime_error("key hex must contain exactly 64 characters");
  for (const char character : value)
    static_cast<void>(hex_nibble(character));
}

void print_help() {
  std::cout
      << "usage: cadical_full256_causal_registry_backbone --cnf PATH "
         "--mode sweep --first-bit 0 --last-bit 255 "
         "--conflict-limit 2048 --seed 0\n"
         "   or: cadical_full256_causal_registry_backbone --cnf PATH "
         "--mode verify --key-hex HEX64 --conflict-limit 2048 --seed 0\n";
}

Arguments parse_arguments(int argc, char **argv) {
  Arguments result;
  bool cnf_seen = false;
  bool first_seen = false;
  bool last_seen = false;
  bool conflict_seen = false;
  bool seed_seen = false;
  bool key_seen = false;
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
    } else if (argument == "--mode") {
      if (result.mode_seen)
        throw std::runtime_error("duplicate --mode");
      result.mode_seen = true;
      if (value == "sweep")
        result.mode = Mode::SWEEP;
      else if (value == "verify")
        result.mode = Mode::VERIFY;
      else
        throw std::runtime_error("mode must be sweep or verify");
    } else if (argument == "--first-bit") {
      if (first_seen)
        throw std::runtime_error("duplicate --first-bit");
      first_seen = true;
      result.first_bit = parse_integer(value, "first-bit", 0, kKeyBits - 1);
    } else if (argument == "--last-bit") {
      if (last_seen)
        throw std::runtime_error("duplicate --last-bit");
      last_seen = true;
      result.last_bit = parse_integer(value, "last-bit", 0, kKeyBits - 1);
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
    } else if (argument == "--key-hex") {
      if (key_seen)
        throw std::runtime_error("duplicate --key-hex");
      key_seen = true;
      result.key_hex = value;
    } else {
      throw std::runtime_error("unknown argument " + argument);
    }
  }
  if (!cnf_seen || result.cnf_path.empty() || !result.mode_seen ||
      !conflict_seen || !seed_seen)
    throw std::runtime_error("required arguments are missing");
  if (result.conflict_limit != kConflictLimit || result.seed != kSeed)
    throw std::runtime_error("frozen conflict limit or seed differs");
  if (result.mode == Mode::SWEEP) {
    if (!first_seen || !last_seen || result.first_bit > result.last_bit || key_seen)
      throw std::runtime_error("sweep arguments differ");
  } else {
    if (first_seen || last_seen || !key_seen)
      throw std::runtime_error("verification arguments differ");
    validate_key_hex(result.key_hex);
  }
  return result;
}

int64_t statistic(CaDiCaL::Solver &solver, const char *name) {
  return solver.get_statistic_value(name);
}

Snapshot snapshot(CaDiCaL::Solver &solver) {
  const Snapshot result{statistic(solver, "conflicts"),
                        statistic(solver, "decisions"),
                        statistic(solver, "propagations")};
  if (result.conflicts < 0 || result.decisions < 0 ||
      result.propagations < 0)
    throw std::runtime_error("solver statistics are unavailable");
  return result;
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

int64_t cpu_microseconds() {
  struct rusage usage {};
  if (getrusage(RUSAGE_SELF, &usage))
    throw std::runtime_error("getrusage failed");
  return static_cast<int64_t>(usage.ru_utime.tv_sec) * 1000000 +
         usage.ru_utime.tv_usec +
         static_cast<int64_t>(usage.ru_stime.tv_sec) * 1000000 +
         usage.ru_stime.tv_usec;
}

std::string key_hex(CaDiCaL::Solver &solver) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (int byte_index = 0; byte_index < 32; ++byte_index) {
    unsigned value = 0;
    for (int bit = 0; bit < 8; ++bit) {
      const int variable = byte_index * 8 + bit + 1;
      const int literal = solver.val(variable);
      if (!literal || std::abs(literal) != variable)
        throw std::runtime_error("SAT key model is incomplete");
      if (literal > 0)
        value |= 1U << static_cast<unsigned>(bit);
    }
    out << std::setw(2) << value;
  }
  return out.str();
}

void validate_literal(CaDiCaL::Solver &solver, int literal) {
  const int value = solver.val(std::abs(literal));
  if (!value || (value > 0) != (literal > 0))
    throw std::runtime_error("SAT model violates an assumption");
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

const char *mode_name(Mode mode) {
  return mode == Mode::SWEEP ? "sweep" : "verify";
}

std::string render_header(const Arguments &arguments, int variables) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kHeaderSchema << "\",\"mode\":\""
      << mode_name(arguments.mode) << "\",\"cadical_version\":\""
      << CaDiCaL::Solver::version() << "\",\"variables\":" << variables
      << ",\"conflict_limit\":" << arguments.conflict_limit
      << ",\"seed\":" << arguments.seed;
  if (arguments.mode == Mode::SWEEP)
    out << ",\"first_bit\":" << arguments.first_bit
        << ",\"last_bit\":" << arguments.last_bit
        << ",\"probe_count\":"
        << 2 * (arguments.last_bit - arguments.first_bit + 1);
  else
    out << ",\"assumption_count\":" << kKeyBits;
  out << ",\"child_timeout_seconds\":" << kChildTimeoutSeconds
      << ",\"parent_peak_rss_bytes\":" << peak_rss_bytes()
      << ",\"branch_isolation\":\"single-threaded-posix-fork-cow\"}\n";
  return out.str();
}

std::string render_probe(int bit, int value, int status, const Snapshot &work,
                         int64_t wall_microseconds, int64_t cpu_usecs,
                         int64_t peak_rss, const std::string &model) {
  const int variable = bit + 1;
  const int literal = value ? variable : -variable;
  std::ostringstream out;
  out << "{\"schema\":\"" << kProbeSchema << "\",\"bit\":" << bit
      << ",\"value\":" << value << ",\"literal\":" << literal
      << ",\"status\":" << status << ",\"conflicts\":" << work.conflicts
      << ",\"decisions\":" << work.decisions
      << ",\"propagations\":" << work.propagations
      << ",\"wall_microseconds\":" << wall_microseconds
      << ",\"cpu_microseconds\":" << cpu_usecs
      << ",\"peak_rss_bytes\":" << peak_rss << ",\"key_model_hex\":";
  if (status == 10)
    out << '\"' << model << '\"';
  else
    out << "null";
  out << "}\n";
  return out.str();
}

std::string render_verification(int status, const Snapshot &work,
                                int64_t wall_microseconds, int64_t cpu_usecs,
                                int64_t peak_rss, const std::string &model) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kVerifySchema << "\",\"status\":" << status
      << ",\"assumption_count\":" << kKeyBits
      << ",\"conflicts\":" << work.conflicts
      << ",\"decisions\":" << work.decisions
      << ",\"propagations\":" << work.propagations
      << ",\"wall_microseconds\":" << wall_microseconds
      << ",\"cpu_microseconds\":" << cpu_usecs
      << ",\"peak_rss_bytes\":" << peak_rss << ",\"key_model_hex\":";
  if (status == 10)
    out << '\"' << model << '\"';
  else
    out << "null";
  out << "}\n";
  return out.str();
}

std::string render_footer(const Arguments &arguments) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kFooterSchema << "\",\"mode\":\""
      << mode_name(arguments.mode) << "\",\"parent_peak_rss_bytes\":"
      << peak_rss_bytes() << "}\n";
  return out.str();
}

void configure_solver(CaDiCaL::Solver &solver, const Arguments &arguments) {
  if (!solver.configure("plain") || !solver.set("seed", arguments.seed) ||
      !solver.set("quiet", 1) || !solver.set("factor", 0) ||
      !solver.set("lucky", 0) || !solver.set("walk", 0) ||
      !solver.set("rephase", 0) || !solver.set("forcephase", 1))
    throw std::runtime_error("CaDiCaL rejected deterministic search options");
}

int solve_child(CaDiCaL::Solver &solver, const Arguments &arguments,
                const Snapshot &baseline, int bit, int value) {
  const auto started = std::chrono::steady_clock::now();
  const int variable = bit + 1;
  const int literal = value ? variable : -variable;
  ::alarm(kChildTimeoutSeconds);
  solver.assume(literal);
  if (!solver.limit("conflicts", arguments.conflict_limit))
    throw std::runtime_error("CaDiCaL rejected conflict limit");
  const int status = solver.solve();
  if (status != 0 && status != 10 && status != 20)
    throw std::runtime_error("CaDiCaL returned an invalid status");
  const Snapshot work = subtract_snapshot(snapshot(solver), baseline);
  if (status == 0 && work.conflicts < arguments.conflict_limit)
    throw std::runtime_error("CaDiCaL stopped before the conflict limit");
  if (status == 20 && !solver.failed(literal))
    throw std::runtime_error("UNSAT result lacks a failed assumption");
  std::string model;
  if (status == 10) {
    validate_literal(solver, literal);
    model = key_hex(solver);
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now() - started);
  ::alarm(0);
  write_all(STDOUT_FILENO,
            render_probe(bit, value, status, work, elapsed.count(),
                         cpu_microseconds(), peak_rss_bytes(), model));
  return 0;
}

int verify_child(CaDiCaL::Solver &solver, const Arguments &arguments,
                 const Snapshot &baseline) {
  const auto started = std::chrono::steady_clock::now();
  ::alarm(kChildTimeoutSeconds);
  for (int byte_index = 0; byte_index < 32; ++byte_index) {
    const int byte = hex_nibble(arguments.key_hex[2 * byte_index]) * 16 +
                     hex_nibble(arguments.key_hex[2 * byte_index + 1]);
    for (int bit = 0; bit < 8; ++bit) {
      const int variable = byte_index * 8 + bit + 1;
      solver.assume((byte >> bit) & 1 ? variable : -variable);
    }
  }
  if (!solver.limit("conflicts", arguments.conflict_limit))
    throw std::runtime_error("CaDiCaL rejected conflict limit");
  const int status = solver.solve();
  if (status != 0 && status != 10 && status != 20)
    throw std::runtime_error("CaDiCaL returned an invalid status");
  const Snapshot work = subtract_snapshot(snapshot(solver), baseline);
  if (status == 0 && work.conflicts < arguments.conflict_limit)
    throw std::runtime_error("CaDiCaL stopped before the conflict limit");
  std::string model;
  if (status == 10) {
    model = key_hex(solver);
    if (model != arguments.key_hex)
      throw std::runtime_error("verification model differs from assumed key");
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now() - started);
  ::alarm(0);
  write_all(STDOUT_FILENO,
            render_verification(status, work, elapsed.count(),
                                cpu_microseconds(), peak_rss_bytes(), model));
  return 0;
}

template <typename Function>
void fork_and_wait(const std::string &label, Function function) {
  const pid_t child = ::fork();
  if (child < 0)
    throw std::runtime_error(std::string("fork failed: ") +
                             std::strerror(errno));
  if (!child) {
    try {
      _exit(function());
    } catch (const std::exception &error) {
      try {
        write_all(STDERR_FILENO, label + ": " + error.what() + "\n");
      } catch (...) {
      }
      _exit(2);
    }
  }
  int child_status = 0;
  while (::waitpid(child, &child_status, 0) < 0) {
    if (errno != EINTR)
      throw std::runtime_error(std::string("waitpid failed: ") +
                               std::strerror(errno));
  }
  if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
    throw std::runtime_error(label + " failed");
}

} // namespace

int main(int argc, char **argv) {
  try {
    const Arguments arguments = parse_arguments(argc, argv);
    if (std::string(CaDiCaL::Solver::version()) != kRequiredVersion)
      throw std::runtime_error("CaDiCaL runtime must be exactly 3.0.0");
    CaDiCaL::Solver solver;
    configure_solver(solver, arguments);
    int variables = 0;
    if (const char *error =
            solver.read_dimacs(arguments.cnf_path.c_str(), variables, 2))
      throw std::runtime_error(std::string("DIMACS read failed: ") + error);
    if (variables < kKeyBits || variables > kMaximumVariables)
      throw std::runtime_error("DIMACS variable count differs");
    for (int variable = 1; variable <= kKeyBits; ++variable)
      solver.freeze(variable);
    if (solver.propagate() != 0)
      throw std::runtime_error("root propagation reached terminal status");
    const Snapshot baseline = snapshot(solver);
    write_all(STDOUT_FILENO, render_header(arguments, variables));
    if (arguments.mode == Mode::SWEEP) {
      for (int bit = arguments.first_bit; bit <= arguments.last_bit; ++bit) {
        for (int value = 0; value <= 1; ++value) {
          fork_and_wait("probe child bit " + std::to_string(bit) + " value " +
                            std::to_string(value),
                        [&solver, &arguments, &baseline, bit, value]() {
                          return solve_child(solver, arguments, baseline, bit,
                                             value);
                        });
        }
      }
    } else {
      fork_and_wait("target-survival child",
                    [&solver, &arguments, &baseline]() {
                      return verify_child(solver, arguments, baseline);
                    });
    }
    write_all(STDOUT_FILENO, render_footer(arguments));
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "cadical_full256_causal_registry_backbone: " << error.what()
              << '\n';
    return 1;
  }
}
