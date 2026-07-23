#include "assumption_feed_crossover.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

struct RecordingSolver {
  void assume(int literal) { calls.push_back(literal); }
  std::vector<int> calls;
};

void require(bool condition, const char *message) {
  if (!condition)
    throw std::runtime_error(message);
}

template <typename Function>
void require_throws_with(Function &&function, const std::string &needle) {
  try {
    function();
  } catch (const std::runtime_error &error) {
    if (std::string(error.what()).find(needle) != std::string::npos)
      return;
    throw std::runtime_error("unexpected rejection reason: " +
                             std::string(error.what()));
  }
  throw std::runtime_error("expected rejection did not occur");
}

std::vector<int>
variables(const std::vector<std::pair<int, int>> &assumptions) {
  std::vector<int> result;
  result.reserve(assumptions.size());
  for (const auto &[variable, literal] : assumptions) {
    static_cast<void>(literal);
    result.push_back(variable);
  }
  return result;
}

} // namespace

int main() {
  try {
    std::array<int, o1c0210::kKeyVariables> natural{};
    std::array<int, o1c0210::kKeyVariables> selector{};
    for (int index = 0; index < o1c0210::kKeyVariables; ++index) {
      natural[static_cast<size_t>(index)] = index + 1;
      selector[static_cast<size_t>(index)] =
          o1c0210::kKeyVariables - index;
    }
    std::array<bool, o1c0210::kKeyVariables + 1> mask{};
    for (const int variable : {1, 2, 17, 128, 255, 256})
      mask[static_cast<size_t>(variable)] = true;

    const auto selected = [&](int variable) {
      return mask[static_cast<size_t>(variable)];
    };
    const auto literal = [](int variable) {
      return variable % 2 == 0 ? variable : -variable;
    };
    const o1c0210::AssumptionFeedPolicy crossover{
        o1c0210::AssumptionOrderMode::SelectorCrossover, 192U};

    RecordingSolver pre_solver;
    const auto pre = o1c0210::feed_solver_assumptions(
        pre_solver, crossover, 191U, natural, selector, 6U, selected, literal);
    const std::vector<int> expected_pre_variables = {1, 2, 17, 128, 255, 256};
    const std::vector<int> expected_pre_literals = {-1, 2, -17, 128, -255, 256};
    require(pre.source == o1c0210::AssumptionOrderSource::NaturalFeed,
            "pre-crossover source is not natural");
    require(variables(pre.assumptions) == expected_pre_variables,
            "pre-crossover variable order differs");
    require(pre_solver.calls == expected_pre_literals,
            "pre-crossover solver.assume order differs");

    RecordingSolver post_solver;
    const auto post = o1c0210::feed_solver_assumptions(
        post_solver, crossover, 192U, natural, selector, 6U, selected, literal);
    const std::vector<int> expected_post_variables = {256, 255, 128, 17, 2, 1};
    const std::vector<int> expected_post_literals = {256, -255, 128, -17, 2, -1};
    require(post.source == o1c0210::AssumptionOrderSource::Selector,
            "post-crossover source is not selector");
    require(variables(post.assumptions) == expected_post_variables,
            "post-crossover variable order differs");
    require(post_solver.calls == expected_post_literals,
            "selector order did not reach solver.assume");

    auto pre_set = variables(pre.assumptions);
    auto post_set = variables(post.assumptions);
    std::sort(pre_set.begin(), pre_set.end());
    std::sort(post_set.begin(), post_set.end());
    require(pre_set == post_set,
            "crossover changed the selected variable set or query mask");

    RecordingSolver default_solver;
    const o1c0210::AssumptionFeedPolicy natural_default{};
    const auto default_result = o1c0210::feed_solver_assumptions(
        default_solver, natural_default, 500U, natural, selector, 6U, selected,
        literal);
    require(default_result.source ==
                o1c0210::AssumptionOrderSource::NaturalFeed &&
                default_solver.calls == expected_pre_literals,
            "default mode does not preserve natural assumption order");

    RecordingSolver width_mismatch_solver;
    require_throws_with(
        [&] {
          static_cast<void>(o1c0210::feed_solver_assumptions(
              width_mismatch_solver, crossover, 192U, natural, selector, 7U,
              selected, literal));
        },
        "mask width");
    require(width_mismatch_solver.calls.empty(),
            "invalid query width partially reached solver.assume");

    auto duplicate = selector;
    duplicate[0] = duplicate[1];
    require_throws_with(
        [&] {
          static_cast<void>(
              o1c0210::select_assumption_order(crossover, 192U, natural,
                                               duplicate));
        },
        "duplicate");

    require_throws_with(
        [&] {
          static_cast<void>(o1c0210::select_assumption_order(
              crossover, 192U, natural,
              std::span<const int>(selector.data(), selector.size() - 1U)));
        },
        "exactly 256");

    auto out_of_range = selector;
    out_of_range[0] = 257;
    require_throws_with(
        [&] {
          static_cast<void>(o1c0210::select_assumption_order(
              crossover, 192U, natural, out_of_range));
        },
        "out-of-range");

    require_throws_with(
        [&] {
          o1c0210::validate_policy(
              {o1c0210::AssumptionOrderMode::Natural, 192U});
        },
        "forbids");
    require_throws_with(
        [&] {
          o1c0210::validate_policy(
              {o1c0210::AssumptionOrderMode::SelectorCrossover, std::nullopt});
        },
        "requires");
    require_throws_with(
        [&] {
          o1c0210::validate_policy(
              {o1c0210::AssumptionOrderMode::SelectorCrossover, 191U});
        },
        "frozen sequence 192");

    std::cout
        << "PASS: natural r0..191, selector r192+, identical mask/set, "
           "solver.assume actuator, fail-closed order validation\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "test_assumption_feed_crossover: " << error.what() << '\n';
    return 1;
  }
}
