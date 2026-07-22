#include <cadical.hpp>

#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace o1c0149_injection {

std::vector<int> clause;
std::string expected_sha256;
std::string actual_sha256;
bool injected = false;

} // namespace o1c0149_injection

namespace CaDiCaL {

// The inherited O1C-0132 CLI has no clause-injection API.  This minimal
// subclass changes exactly one transition: after the original DIMACS has been
// read, but before root propagation or any query, add the sealed redundant
// blocking clause to the same persistent Solver instance.
class O1C0149InjectingSolver final : public Solver {
public:
  const char *read_dimacs(const char *path, int &variables, int strict = 1) {
    const char *error = Solver::read_dimacs(path, variables, strict);
    if (error)
      return error;
    if (o1c0149_injection::clause.empty())
      throw std::runtime_error("sealed injected clause is empty");
    for (const int literal : o1c0149_injection::clause)
      add(literal);
    add(0);
    o1c0149_injection::injected = true;
    return nullptr;
  }
};

} // namespace CaDiCaL

#define Solver O1C0149InjectingSolver
#define main o1c0132_embedded_main
#include "../o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
#undef main
#undef Solver

namespace {

constexpr const char *kInjectionOption = "--inject-proven-clause-sha256";

std::string canonical_clause(const std::vector<int> &clause) {
  std::string result = "[";
  for (size_t index = 0; index < clause.size(); ++index) {
    if (index)
      result += ',';
    result += std::to_string(clause[index]);
  }
  result += ']';
  return result;
}

std::vector<int> clause_from_candidate_mask(const std::string &candidate_hex,
                                            const std::string &mask_hex) {
  validate_candidate_hex(candidate_hex);
  const Mask mask = parse_initial_mask_hex(mask_hex);
  std::vector<int> result;
  result.reserve(static_cast<size_t>(mask_width(mask)));
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    if (!mask_test(mask, variable))
      continue;
    const int bit = variable - 1;
    const unsigned byte = static_cast<unsigned>(
        16 * hex_nibble(candidate_hex[2U * static_cast<size_t>(bit / 8)]) +
        hex_nibble(candidate_hex[2U * static_cast<size_t>(bit / 8) + 1U]));
    const bool value = (byte >> (bit % 8)) & 1U;
    result.push_back(value ? -variable : variable);
  }
  return result;
}

} // namespace

int main(int argc, char **argv) {
  try {
    std::string candidate_hex;
    std::string mask_hex;
    std::string expected_sha256;
    std::vector<std::string> forwarded;
    forwarded.reserve(static_cast<size_t>(argc));
    forwarded.emplace_back(argv[0]);
    bool injection_seen = false;
    for (int index = 1; index < argc; ++index) {
      const std::string argument = argv[index];
      if (index + 1 >= argc)
        throw std::runtime_error("missing value for " + argument);
      const std::string value = argv[++index];
      if (argument == kInjectionOption) {
        if (injection_seen)
          throw std::runtime_error("duplicate injected-clause seal");
        injection_seen = true;
        expected_sha256 = value;
      } else {
        forwarded.push_back(argument);
        forwarded.push_back(value);
        if (argument == "--candidate-hex")
          candidate_hex = value;
        else if (argument == "--initial-mask-hex")
          mask_hex = value;
      }
    }
    if (!injection_seen || expected_sha256.size() != 64U ||
        candidate_hex.empty() || mask_hex.empty())
      throw std::runtime_error("injected clause arguments are incomplete");
    for (const char character : expected_sha256)
      static_cast<void>(hex_nibble(character));

    o1c0149_injection::clause =
        clause_from_candidate_mask(candidate_hex, mask_hex);
    o1c0149_injection::expected_sha256 = expected_sha256;
    o1c0149_injection::actual_sha256 =
        sha256(canonical_clause(o1c0149_injection::clause));
    if (o1c0149_injection::actual_sha256 != expected_sha256)
      throw std::runtime_error("injected clause SHA-256 differs");

    std::vector<char *> forwarded_argv;
    forwarded_argv.reserve(forwarded.size());
    for (std::string &argument : forwarded)
      forwarded_argv.push_back(argument.data());
    const int result = o1c0132_embedded_main(
        static_cast<int>(forwarded_argv.size()), forwarded_argv.data());
    if (!result && !o1c0149_injection::injected)
      throw std::runtime_error("sealed clause was not injected");
    return result;
  } catch (const std::exception &error) {
    std::cerr << "persistent_m244_clause_reuse: " << error.what() << '\n';
    return 1;
  }
}
