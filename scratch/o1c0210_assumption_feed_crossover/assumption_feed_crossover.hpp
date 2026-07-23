#ifndef O1C0210_ASSUMPTION_FEED_CROSSOVER_HPP
#define O1C0210_ASSUMPTION_FEED_CROSSOVER_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace o1c0210 {

constexpr int kKeyVariables = 256;
constexpr uint64_t kFrozenCrossoverSequence = 192U;

enum class AssumptionOrderMode {
  Natural,
  SelectorCrossover,
};

enum class AssumptionOrderSource {
  NaturalFeed,
  Selector,
};

struct AssumptionFeedPolicy {
  AssumptionOrderMode mode = AssumptionOrderMode::Natural;
  std::optional<uint64_t> crossover_sequence;
};

struct AssumptionOrderSelection {
  std::span<const int> variables;
  AssumptionOrderSource source = AssumptionOrderSource::NaturalFeed;
};

struct AssumptionFeedResult {
  std::vector<std::pair<int, int>> assumptions;
  AssumptionOrderSource source = AssumptionOrderSource::NaturalFeed;
};

inline const char *mode_name(AssumptionOrderMode mode) {
  switch (mode) {
  case AssumptionOrderMode::Natural:
    return "natural";
  case AssumptionOrderMode::SelectorCrossover:
    return "selector-crossover";
  }
  throw std::runtime_error("assumption order mode is invalid");
}

inline const char *source_name(AssumptionOrderSource source) {
  switch (source) {
  case AssumptionOrderSource::NaturalFeed:
    return "natural-feed";
  case AssumptionOrderSource::Selector:
    return "selector";
  }
  throw std::runtime_error("assumption order source is invalid");
}

inline AssumptionOrderMode parse_mode(const std::string &value) {
  if (value == "natural")
    return AssumptionOrderMode::Natural;
  if (value == "selector-crossover")
    return AssumptionOrderMode::SelectorCrossover;
  throw std::runtime_error(
      "assumption-feed-mode must be natural or selector-crossover");
}

inline void validate_policy(const AssumptionFeedPolicy &policy) {
  if (policy.mode == AssumptionOrderMode::Natural) {
    if (policy.crossover_sequence)
      throw std::runtime_error(
          "natural assumption-feed-mode forbids a crossover sequence");
    return;
  }
  if (!policy.crossover_sequence)
    throw std::runtime_error(
        "selector-crossover assumption-feed-mode requires a crossover "
        "sequence");
  if (*policy.crossover_sequence != kFrozenCrossoverSequence)
    throw std::runtime_error(
        "assumption crossover sequence must equal frozen sequence 192");
}

inline std::array<bool, kKeyVariables + 1>
validate_full_order(std::span<const int> order, const char *label) {
  if (order.size() != static_cast<size_t>(kKeyVariables))
    throw std::runtime_error(std::string(label) +
                             " must contain exactly 256 variables");
  std::array<bool, kKeyVariables + 1> seen{};
  for (const int variable : order) {
    if (variable < 1 || variable > kKeyVariables)
      throw std::runtime_error(std::string(label) +
                               " contains an out-of-range variable");
    if (seen[static_cast<size_t>(variable)])
      throw std::runtime_error(std::string(label) +
                               " contains a duplicate variable");
    seen[static_cast<size_t>(variable)] = true;
  }
  for (int variable = 1; variable <= kKeyVariables; ++variable) {
    if (!seen[static_cast<size_t>(variable)])
      throw std::runtime_error(std::string(label) + " omits a variable");
  }
  return seen;
}

inline void validate_same_variable_set(std::span<const int> natural,
                                       std::span<const int> selector) {
  const auto natural_set = validate_full_order(natural, "natural feed order");
  const auto selector_set = validate_full_order(selector, "selector order");
  if (natural_set != selector_set)
    throw std::runtime_error(
        "natural feed and selector orders contain different variable sets");
}

inline AssumptionOrderSelection
select_assumption_order(const AssumptionFeedPolicy &policy, uint64_t sequence,
                        std::span<const int> natural,
                        std::span<const int> selector) {
  validate_policy(policy);
  validate_same_variable_set(natural, selector);
  if (policy.mode == AssumptionOrderMode::SelectorCrossover &&
      sequence >= *policy.crossover_sequence)
    return {selector, AssumptionOrderSource::Selector};
  return {natural, AssumptionOrderSource::NaturalFeed};
}

template <typename Solver, typename MaskPredicate, typename LiteralLookup>
AssumptionFeedResult
feed_solver_assumptions(Solver &solver, const AssumptionFeedPolicy &policy,
                        uint64_t sequence, std::span<const int> natural,
                        std::span<const int> selector,
                        size_t expected_selected_count,
                        MaskPredicate &&mask_predicate,
                        LiteralLookup &&literal_lookup) {
  const AssumptionOrderSelection selection =
      select_assumption_order(policy, sequence, natural, selector);
  AssumptionFeedResult result;
  result.source = selection.source;
  result.assumptions.reserve(expected_selected_count);
  for (const int variable : selection.variables) {
    if (!mask_predicate(variable))
      continue;
    const int literal = literal_lookup(variable);
    result.assumptions.emplace_back(variable, literal);
  }
  if (result.assumptions.size() != expected_selected_count)
    throw std::runtime_error(
        "selected assumption order and query mask width differ");
  for (const auto &[variable, literal] : result.assumptions) {
    static_cast<void>(variable);
    solver.assume(literal);
  }
  return result;
}

} // namespace o1c0210

#endif
