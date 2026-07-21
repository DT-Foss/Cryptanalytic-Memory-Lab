#include <cadical.hpp>

#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr const char *kHeaderSchema =
    "o1-256-cadical-p8-domain-batch-header-v1";
constexpr const char *kCellSchema = "o1-256-cadical-p8-domain-cell-v1";
constexpr const char *kPotentialSchema = "O1CRIT-POT-V1";
constexpr const char *kRequiredVersion = "3.0.0";
constexpr int kKeyBits = 256;
constexpr int kCoordinates = 8;
constexpr int kCells = 1 << kCoordinates;
constexpr int kConflictLimit = 512;
constexpr int kSeed = 0;
constexpr int kMaximumVariables = 1000000;
constexpr int kMaximumFactorVariables = 8;

enum class Mode { INTERNAL, POTENTIAL };

struct Arguments {
  std::string cnf_path;
  Mode mode = Mode::INTERNAL;
  bool mode_seen = false;
  std::string potential_path;
  std::string decision_variables_path;
  std::array<int, kCoordinates> coordinates{};
  bool coordinates_seen = false;
  int conflict_limit = -1;
  int seed = kSeed;
};

struct PotentialFactor {
  std::vector<int> variables;
  std::vector<double> energies;
};

struct PotentialField {
  double offset = 0.0;
  std::string source_sha256;
  std::vector<PotentialFactor> factors;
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

std::array<int, kCoordinates> parse_coordinates(const std::string &value) {
  std::array<int, kCoordinates> result{};
  std::set<int> unique;
  std::istringstream input(value);
  std::string token;
  size_t count = 0;
  while (std::getline(input, token, ',')) {
    if (count >= result.size())
      throw std::runtime_error("coordinates must contain exactly eight values");
    const int variable = parse_integer(token, "coordinate", 1, kKeyBits);
    if (!unique.insert(variable).second)
      throw std::runtime_error("coordinates must be unique");
    result[count++] = variable;
  }
  if (count != result.size() || value.empty() || value.back() == ',')
    throw std::runtime_error("coordinates must contain exactly eight values");
  return result;
}

void print_help() {
  std::cout
      << "usage: cadical_o1_p8_domain_batch --cnf PATH "
         "--mode internal|potential "
         "[--potential PATH --decision-variables PATH] "
         "--coordinates V1,V2,V3,V4,V5,V6,V7,V8 "
         "--conflict-limit 512 [--seed 0]\n\n"
         "Potential and decision-variable inputs are required in potential "
         "mode and forbidden in internal mode. Coordinates are eight unique "
         "key variables in 1..256; their listed order defines mask bits 0..7.\n";
}

Arguments parse_arguments(int argc, char **argv) {
  Arguments result;
  bool cnf_seen = false;
  bool potential_seen = false;
  bool decisions_seen = false;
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
    } else if (argument == "--mode") {
      if (result.mode_seen)
        throw std::runtime_error("duplicate --mode");
      result.mode_seen = true;
      if (value == "internal")
        result.mode = Mode::INTERNAL;
      else if (value == "potential")
        result.mode = Mode::POTENTIAL;
      else
        throw std::runtime_error("mode must be internal or potential");
    } else if (argument == "--potential") {
      if (potential_seen)
        throw std::runtime_error("duplicate --potential");
      potential_seen = true;
      result.potential_path = value;
    } else if (argument == "--decision-variables") {
      if (decisions_seen)
        throw std::runtime_error("duplicate --decision-variables");
      decisions_seen = true;
      result.decision_variables_path = value;
    } else if (argument == "--coordinates") {
      if (result.coordinates_seen)
        throw std::runtime_error("duplicate --coordinates");
      result.coordinates_seen = true;
      result.coordinates = parse_coordinates(value);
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
  if (!cnf_seen || result.cnf_path.empty() || !result.mode_seen ||
      !result.coordinates_seen || !conflict_seen)
    throw std::runtime_error("required arguments are missing");
  if (result.conflict_limit != kConflictLimit || result.seed != kSeed)
    throw std::runtime_error("frozen conflict limit or seed differs");
  if (result.mode == Mode::POTENTIAL) {
    if (!potential_seen || result.potential_path.empty() || !decisions_seen ||
        result.decision_variables_path.empty())
      throw std::runtime_error(
          "potential mode requires potential and decision variables");
  } else if (potential_seen || decisions_seen) {
    throw std::runtime_error(
        "internal mode forbids potential and decision variables");
  }
  return result;
}

bool is_lower_sha256(const std::string &value) {
  return value.size() == 64 &&
         std::all_of(value.begin(), value.end(), [](const char character) {
           return (character >= '0' && character <= '9') ||
                  (character >= 'a' && character <= 'f');
         });
}

std::vector<int> read_decision_variables(const std::string &path,
                                         int variable_count) {
  std::ifstream input(path);
  if (!input)
    throw std::runtime_error("cannot open decision-variable file");
  std::vector<int> result;
  int variable = 0;
  while (input >> variable) {
    if (variable < 1 || variable > kKeyBits || variable > variable_count ||
        (!result.empty() && variable <= result.back()))
      throw std::runtime_error("decision variables differ");
    result.push_back(variable);
  }
  if (!input.eof() || result.empty())
    throw std::runtime_error("decision variables are empty or malformed");
  return result;
}

PotentialField read_potential(const std::string &path, int variable_count) {
  std::ifstream input(path);
  if (!input)
    throw std::runtime_error("cannot open potential file");
  std::string schema;
  size_t factor_count = 0;
  PotentialField result;
  if (!(input >> schema >> factor_count >> result.offset >> result.source_sha256) ||
      schema != kPotentialSchema || !factor_count || factor_count > 65535 ||
      !std::isfinite(result.offset) || !is_lower_sha256(result.source_sha256))
    throw std::runtime_error("potential header differs");
  std::vector<int> previous;
  result.factors.reserve(factor_count);
  for (size_t index = 0; index < factor_count; ++index) {
    int width = 0;
    if (!(input >> width) || width < 1 || width > kMaximumFactorVariables)
      throw std::runtime_error("potential factor width differs");
    PotentialFactor factor;
    factor.variables.resize(static_cast<size_t>(width));
    for (int &variable : factor.variables)
      if (!(input >> variable) || variable < 1 || variable > variable_count)
        throw std::runtime_error("potential variable differs");
    if (!std::is_sorted(factor.variables.begin(), factor.variables.end()) ||
        std::adjacent_find(factor.variables.begin(), factor.variables.end()) !=
            factor.variables.end() ||
        (!previous.empty() && !(previous < factor.variables)))
      throw std::runtime_error("potential variable order differs");
    previous = factor.variables;
    factor.energies.resize(size_t{1} << static_cast<unsigned>(width));
    for (double &energy : factor.energies)
      if (!(input >> energy) || !std::isfinite(energy))
        throw std::runtime_error("potential energy differs");
    result.factors.push_back(std::move(factor));
  }
  std::string trailing;
  if (input >> trailing)
    throw std::runtime_error("potential contains trailing fields");
  return result;
}

class CriticalityDecisionPropagator final
    : public CaDiCaL::ExternalPropagator {
public:
  CriticalityDecisionPropagator(PotentialField field, int variable_count,
                                const std::vector<int> &decision_variables)
      : field_(std::move(field)), assigned_(variable_count + 1, 0),
        support_(variable_count + 1, 0.0), touched_(variable_count + 1, false),
        eligible_(variable_count + 1, false), levels_(1) {
    if (decision_variables.empty())
      throw std::runtime_error("key-only decision scope is empty");
    for (const PotentialFactor &factor : field_.factors)
      for (const int variable : factor.variables)
        touched_[variable] = true;
    for (int variable = 1; variable <= variable_count; ++variable)
      if (touched_[variable])
        observed_.push_back(variable);
    for (const int variable : decision_variables) {
      if (variable > kKeyBits || !touched_[variable])
        throw std::runtime_error("decision variable is absent from potential");
      eligible_[variable] = true;
      eligible_variables_.push_back(variable);
    }
  }

  void notify_assignment(const std::vector<int> &literals) override {
    for (const int literal : literals) {
      const int variable = std::abs(literal);
      if (variable < 1 || variable >= static_cast<int>(assigned_.size()) ||
          !touched_[variable])
        throw std::runtime_error("unexpected criticality assignment");
      const int value = literal > 0 ? 1 : -1;
      if (!assigned_[variable]) {
        assigned_[variable] = static_cast<int8_t>(value);
        levels_.at(current_level_).push_back(variable);
      } else if (assigned_[variable] != value) {
        throw std::runtime_error(
            "criticality assignment changed without backtrack");
      }
    }
  }

  void notify_new_decision_level() override {
    current_level_ = levels_.size();
    levels_.emplace_back();
  }

  void notify_backtrack(size_t new_level) override {
    if (new_level >= levels_.size())
      throw std::runtime_error("invalid criticality backtrack level");
    for (size_t level = new_level + 1; level < levels_.size(); ++level)
      for (const int variable : levels_[level]) {
        if (!assigned_[variable])
          throw std::runtime_error(
              "criticality backtrack found unassigned variable");
        assigned_[variable] = 0;
      }
    levels_.resize(new_level + 1);
    current_level_ = new_level;
  }

  bool cb_check_found_model(const std::vector<int> &) override { return true; }

  int cb_decide() override {
    for (const int variable : observed_)
      support_[variable] = 0.0;
    for (const PotentialFactor &factor : field_.factors) {
      for (size_t target = 0; target < factor.variables.size(); ++target) {
        const int target_variable = factor.variables[target];
        if (assigned_[target_variable] || !eligible_[target_variable])
          continue;
        long double negative_sum = 0.0;
        long double positive_sum = 0.0;
        int64_t negative_count = 0;
        int64_t positive_count = 0;
        for (size_t mask = 0; mask < factor.energies.size(); ++mask) {
          bool consistent = true;
          for (size_t local = 0; local < factor.variables.size(); ++local) {
            if (local == target)
              continue;
            const int spin = assigned_[factor.variables[local]];
            if (spin && ((mask >> local) & 1U) !=
                            static_cast<unsigned>(spin > 0)) {
              consistent = false;
              break;
            }
          }
          if (!consistent)
            continue;
          if ((mask >> target) & 1U) {
            positive_sum += factor.energies[mask];
            ++positive_count;
          } else {
            negative_sum += factor.energies[mask];
            ++negative_count;
          }
        }
        if (!negative_count || !positive_count)
          throw std::runtime_error("criticality conditional table is empty");
        support_[target_variable] +=
            static_cast<double>(positive_sum / positive_count -
                                negative_sum / negative_count);
      }
    }
    int best_variable = 0;
    double best_magnitude = 0.0;
    for (const int variable : eligible_variables_) {
      const double magnitude = std::abs(support_[variable]);
      if (!assigned_[variable] && magnitude > best_magnitude) {
        best_variable = variable;
        best_magnitude = magnitude;
      }
    }
    if (!best_variable || !std::isfinite(best_magnitude) ||
        best_magnitude == 0.0)
      return 0;
    return support_[best_variable] > 0.0 ? best_variable : -best_variable;
  }

  int cb_propagate() override { return 0; }
  int cb_add_reason_clause_lit(int) override { return 0; }
  bool cb_has_external_clause(bool &forgettable) override {
    forgettable = false;
    return false;
  }
  int cb_add_external_clause_lit() override { return 0; }

  const std::vector<int> &observed() const { return observed_; }

private:
  PotentialField field_;
  std::vector<int8_t> assigned_;
  std::vector<double> support_;
  std::vector<bool> touched_;
  std::vector<bool> eligible_;
  std::vector<int> observed_;
  std::vector<int> eligible_variables_;
  std::vector<std::vector<int>> levels_;
  size_t current_level_ = 0;
};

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

std::string key_hex(CaDiCaL::Solver &solver) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (int byte_index = 0; byte_index < 32; ++byte_index) {
    unsigned value = 0;
    for (int bit = 0; bit < 8; ++bit) {
      const int variable = byte_index * 8 + bit + 1;
      const int literal = solver.val(variable);
      if (!literal)
        throw std::runtime_error("SAT key model is incomplete");
      if (literal > 0)
        value |= 1U << static_cast<unsigned>(bit);
    }
    out << std::setw(2) << value;
  }
  return out.str();
}

void validate_assumptions(CaDiCaL::Solver &solver,
                          const std::array<int, kCoordinates> &coordinates,
                          int mask) {
  for (size_t offset = 0; offset < coordinates.size(); ++offset) {
    const bool expected = (mask >> offset) & 1;
    const int value = solver.val(coordinates[offset]);
    if (!value || (value > 0) != expected)
      throw std::runtime_error("SAT model violates P8 assumptions");
  }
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
  return mode == Mode::INTERNAL ? "internal" : "potential";
}

std::string render_header(const Arguments &arguments, int variables) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kHeaderSchema << "\",\"mode\":\""
      << mode_name(arguments.mode) << "\",\"cadical_version\":\""
      << CaDiCaL::Solver::version() << "\",\"variables\":" << variables
      << ",\"coordinates\":[";
  for (size_t index = 0; index < arguments.coordinates.size(); ++index) {
    if (index)
      out << ',';
    out << arguments.coordinates[index];
  }
  out << "],\"conflict_limit\":" << arguments.conflict_limit
      << ",\"seed\":" << arguments.seed << ",\"cell_count\":" << kCells
      << ",\"branch_isolation\":\"single-threaded-posix-fork-cow\"}\n";
  return out.str();
}

std::string render_cell(int mask, int status, const Snapshot &work,
                        int64_t wall_microseconds, int64_t peak_rss,
                        const std::string &model) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kCellSchema << "\",\"mask\":" << mask
      << ",\"status\":" << status << ",\"conflicts\":" << work.conflicts
      << ",\"decisions\":" << work.decisions
      << ",\"propagations\":" << work.propagations
      << ",\"wall_microseconds\":" << wall_microseconds
      << ",\"peak_rss_bytes\":" << peak_rss << ",\"key_model_hex\":";
  if (status == 10)
    out << '\"' << model << '\"';
  else
    out << "null";
  out << "}\n";
  return out.str();
}

int run_cell_child(CaDiCaL::Solver &solver, const Arguments &arguments,
                   const Snapshot &baseline, int mask) {
  const auto started = std::chrono::steady_clock::now();
  for (size_t offset = 0; offset < arguments.coordinates.size(); ++offset) {
    const int variable = arguments.coordinates[offset];
    const int literal = ((mask >> offset) & 1) ? variable : -variable;
    solver.assume(literal);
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
    validate_assumptions(solver, arguments.coordinates, mask);
    model = key_hex(solver);
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now() - started);
  write_all(STDOUT_FILENO,
            render_cell(mask, status, work, elapsed.count(), peak_rss_bytes(),
                        model));
  return 0;
}

void configure_solver(CaDiCaL::Solver &solver, const Arguments &arguments) {
  if (!solver.configure("plain") || !solver.set("seed", arguments.seed) ||
      !solver.set("quiet", 1) || !solver.set("factor", 0) ||
      !solver.set("lucky", 0) || !solver.set("walk", 0) ||
      !solver.set("rephase", 0) || !solver.set("forcephase", 1))
    throw std::runtime_error("CaDiCaL rejected deterministic search options");
}

} // namespace

int main(int argc, char **argv) {
  try {
    const Arguments arguments = parse_arguments(argc, argv);
    if (std::string(CaDiCaL::Solver::version()) != kRequiredVersion)
      throw std::runtime_error("CaDiCaL runtime must be exactly 3.0.0");

    // Declaring the propagator first keeps it alive through solver destruction
    // on exceptional parent paths. Forked children terminate with _exit.
    std::unique_ptr<CriticalityDecisionPropagator> propagator;
    CaDiCaL::Solver solver;
    configure_solver(solver, arguments);
    int variables = 0;
    if (const char *error =
            solver.read_dimacs(arguments.cnf_path.c_str(), variables, 2))
      throw std::runtime_error(std::string("DIMACS read failed: ") + error);
    if (variables < kKeyBits || variables > kMaximumVariables)
      throw std::runtime_error("DIMACS variable count differs");

    if (arguments.mode == Mode::POTENTIAL) {
      PotentialField field =
          read_potential(arguments.potential_path, variables);
      const std::vector<int> decision_variables = read_decision_variables(
          arguments.decision_variables_path, variables);
      propagator = std::make_unique<CriticalityDecisionPropagator>(
          std::move(field), variables, decision_variables);
      solver.connect_external_propagator(propagator.get());
      for (const int variable : propagator->observed())
        solver.add_observed_var(variable);
    }

    const int propagation_status = solver.propagate();
    if (propagation_status != 0)
      throw std::runtime_error("root propagation reached terminal status");
    const Snapshot baseline = snapshot(solver);

    write_all(STDOUT_FILENO, render_header(arguments, variables));
    for (int mask = 0; mask < kCells; ++mask) {
      const pid_t child = ::fork();
      if (child < 0)
        throw std::runtime_error(std::string("fork failed: ") +
                                 std::strerror(errno));
      if (!child) {
        try {
          _exit(run_cell_child(solver, arguments, baseline, mask));
        } catch (const std::exception &error) {
          try {
            write_all(STDERR_FILENO,
                      std::string("P8 child mask ") + std::to_string(mask) +
                          ": " + error.what() + "\n");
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
        throw std::runtime_error("P8 child failed at mask " +
                                 std::to_string(mask));
    }
    if (propagator)
      solver.disconnect_external_propagator();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "cadical_o1_p8_domain_batch: " << error.what() << '\n';
    return 1;
  }
}
