// Generated deterministically by O1C-0210 generate_native.py from O1C-0156 V2 source 8d3ae527a43c61a02e8e096048528022acb5d40b9307148ba588447b3d2d8281.
// Do not edit this generated file; edit the generator or actuator header.
#include <cadical.hpp>

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "assumption_feed_crossover.hpp"

namespace o1c0156_injection {

std::vector<int> clause;
std::string expected_sha256;
std::string actual_sha256;
bool injected = false;

} // namespace o1c0156_injection

namespace CaDiCaL {

// Keep the proven O1C-0149 clause transition while replacing only the fixed
// O1C-0132 deletion scheduler.  Every command still reaches this one solver.
class O1C0156InjectingSolver final : public Solver {
public:
  const char *read_dimacs(const char *path, int &variables, int strict = 1) {
    const char *error = Solver::read_dimacs(path, variables, strict);
    if (error)
      return error;
    if (o1c0156_injection::clause.empty())
      throw std::runtime_error("sealed injected clause is empty");
    for (const int literal : o1c0156_injection::clause)
      add(literal);
    add(0);
    o1c0156_injection::injected = true;
    return nullptr;
  }
};

} // namespace CaDiCaL

#define Solver O1C0156InjectingSolver
#define main o1c0132_embedded_main
#include "../o1c0132_live_adaptive_core/cadical_live_adaptive_core_shrinker.cpp"
#undef main
#undef Solver

namespace {

constexpr const char *kExplicitHeaderSchema =
    "o1c0210-assumption-feed-crossover-header-v1";
constexpr const char *kExplicitCommandSchema =
    "o1c0210-assumption-feed-crossover-command-v1";
constexpr const char *kExplicitReceiptSchema =
    "o1c0210-assumption-feed-crossover-receipt-v1";
constexpr const char *kExplicitRejectionSchema =
    "o1c0210-assumption-feed-crossover-rejection-v1";
constexpr const char *kExplicitFooterSchema =
    "o1c0210-assumption-feed-crossover-footer-v1";
constexpr size_t kMaximumCommandBytes = 1U << 20U;

struct ExplicitArguments {
  std::string cnf_path;
  std::string candidate_hex;
  std::string initial_mask_hex;
  std::string injection_sha256;
  std::string feed_order_path;
  std::string live_order_path;
  std::string order_metadata_path;
  int conflict_limit = -1;
  int query_limit = -1;
  int seed = -1;
  int command_fd = STDIN_FILENO;
  o1c0210::AssumptionFeedPolicy assumption_feed_policy{};
};

struct ExplicitCommand {
  bool query = false;
  uint64_t sequence = 0;
  uint64_t expected_active_generation = 0;
  std::string expected_active_mask_hex;
  uint64_t expected_selector_generation = 0;
  std::string expected_selector_order_sha256;
  Mask attempted_drop{};
  std::string attempted_drop_mask_hex;
  std::string command_id;
  std::string policy_label;
  std::string context_label;
  std::string phase;
  uint64_t attempted_count = 0;
  uint64_t mask_attempt_ordinal = 0;
  std::optional<std::string> parent_id;
  std::optional<uint64_t> child_index;
  uint64_t depth = 0;
  std::optional<uint64_t> previous_receipt_sequence;
  std::optional<uint64_t> retry_of_sequence;
  std::string stop_reason;
};

struct MaskAttempt {
  uint64_t sequence = 0;
  uint64_t ordinal = 0;
  int status = -1;
  uint64_t active_generation = 0;
  Mask active_mask{};
  Mask query_mask{};
};

struct ExplicitCounts {
  uint64_t sat = 0;
  uint64_t unsat = 0;
  uint64_t unknown = 0;
  uint64_t adopted_core = 0;
};

std::string json_string(std::string_view value) {
  std::ostringstream out;
  out << '"';
  for (const unsigned char character : value) {
    switch (character) {
    case '"':
      out << "\\\"";
      break;
    case '\\':
      out << "\\\\";
      break;
    case '\b':
      out << "\\b";
      break;
    case '\f':
      out << "\\f";
      break;
    case '\n':
      out << "\\n";
      break;
    case '\r':
      out << "\\r";
      break;
    case '\t':
      out << "\\t";
      break;
    default:
      if (character < 0x20U)
        out << "\\u00" << std::hex << std::setfill('0') << std::setw(2)
            << static_cast<unsigned>(character) << std::dec;
      else
        out << static_cast<char>(character);
    }
  }
  out << '"';
  return out.str();
}

void require_safe_label(const std::string &value, const char *field) {
  if (value.empty() || value.size() > 128U)
    throw std::runtime_error(std::string(field) + " length differs");
  for (const unsigned char character : value) {
    const bool safe = (character >= 'a' && character <= 'z') ||
                      (character >= 'A' && character <= 'Z') ||
                      (character >= '0' && character <= '9') ||
                      character == '.' || character == '_' || character == ':' ||
                      character == '/' || character == '-';
    if (!safe)
      throw std::runtime_error(std::string(field) + " is not a safe label");
  }
}

void validate_sha256_hex(const std::string &value, const char *field) {
  if (value.size() != 64U)
    throw std::runtime_error(std::string(field) + " length differs");
  for (const char character : value)
    static_cast<void>(hex_nibble(character));
}

Mask parse_mask_hex(const std::string &value, const char *field,
                    bool require_nonempty) {
  if (value.size() != 2U * kKeyBytes)
    throw std::runtime_error(std::string(field) + " length differs");
  Mask result{};
  for (int index = 0; index < kKeyBytes; ++index) {
    result[static_cast<size_t>(index)] = static_cast<unsigned char>(
        16 * hex_nibble(value[2U * static_cast<size_t>(index)]) +
        hex_nibble(value[2U * static_cast<size_t>(index) + 1U]));
  }
  if (require_nonempty && !mask_width(result))
    throw std::runtime_error(std::string(field) + " must be nonempty");
  return result;
}

std::vector<int> injected_clause(const std::string &candidate_hex,
                                 const Mask &mask) {
  const auto literals = candidate_literals(candidate_hex);
  std::vector<int> result;
  result.reserve(static_cast<size_t>(mask_width(mask)));
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    if (mask_test(mask, variable))
      result.push_back(-literals[static_cast<size_t>(variable - 1)]);
  }
  return result;
}

std::string canonical_clause(const std::vector<int> &clause) {
  std::ostringstream out;
  out << '[';
  for (size_t index = 0; index < clause.size(); ++index) {
    if (index)
      out << ',';
    out << clause[index];
  }
  out << ']';
  return out.str();
}

void print_explicit_help() {
  write_all(
      STDOUT_FILENO,
      "usage: explicit-mask-resident-crossover --cnf PATH "
      "--candidate-hex HEX64 "
      "--initial-mask-hex MASK64 --inject-proven-clause-sha256 SHA256 "
      "--feed-order PATH --live-order PATH --order-metadata PATH "
      "--conflict-limit 4096 --query-limit 512 --seed 0 "
      "[--command-fd FD] [--assumption-feed-mode natural|selector-"
      "crossover] [--assumption-crossover-sequence SEQUENCE]\n");
}

ExplicitArguments parse_explicit_arguments(int argc, char **argv) {
  ExplicitArguments result;
  std::set<std::string> seen;
  for (int index = 1; index < argc; ++index) {
    const std::string option = argv[index];
    if (option == "--help") {
      print_explicit_help();
      std::exit(0);
    }
    if (!seen.insert(option).second)
      throw std::runtime_error("duplicate " + option);
    if (index + 1 >= argc)
      throw std::runtime_error("missing value for " + option);
    const std::string value = argv[++index];
    if (option == "--cnf")
      result.cnf_path = value;
    else if (option == "--candidate-hex")
      result.candidate_hex = value;
    else if (option == "--initial-mask-hex")
      result.initial_mask_hex = value;
    else if (option == "--inject-proven-clause-sha256")
      result.injection_sha256 = value;
    else if (option == "--feed-order")
      result.feed_order_path = value;
    else if (option == "--live-order")
      result.live_order_path = value;
    else if (option == "--order-metadata")
      result.order_metadata_path = value;
    else if (option == "--conflict-limit")
      result.conflict_limit =
          parse_integer(value, "conflict-limit", 1, 1000000000);
    else if (option == "--query-limit")
      result.query_limit =
          parse_integer(value, "query-limit", 1, kFrozenQueryLimit);
    else if (option == "--seed")
      result.seed = parse_integer(value, "seed", 0, 2000000000);
    else if (option == "--command-fd")
      result.command_fd = parse_integer(value, "command-fd", 0, 1000000);
    else if (option == "--assumption-feed-mode")
      result.assumption_feed_policy.mode = o1c0210::parse_mode(value);
    else if (option == "--assumption-crossover-sequence")
      result.assumption_feed_policy.crossover_sequence =
          static_cast<uint64_t>(parse_integer(
              value, "assumption-crossover-sequence", 0,
              kFrozenQueryLimit));
    else
      throw std::runtime_error("unknown argument " + option);
  }
  const std::array<std::pair<const char *, const std::string *>, 7> required = {{
      {"cnf", &result.cnf_path},
      {"candidate-hex", &result.candidate_hex},
      {"initial-mask-hex", &result.initial_mask_hex},
      {"inject-proven-clause-sha256", &result.injection_sha256},
      {"feed-order", &result.feed_order_path},
      {"live-order", &result.live_order_path},
      {"order-metadata", &result.order_metadata_path},
  }};
  for (const auto &field : required) {
    if (field.second->empty())
      throw std::runtime_error(std::string("required ") + field.first +
                               " is missing");
  }
  validate_candidate_hex(result.candidate_hex);
  static_cast<void>(parse_initial_mask_hex(result.initial_mask_hex));
  validate_sha256_hex(result.injection_sha256, "injected clause SHA-256");
  if (result.conflict_limit != kFrozenConflictLimit ||
      result.query_limit != kFrozenQueryLimit || result.seed != kFrozenSeed)
    throw std::runtime_error(
        "frozen conflict limit, query limit, or seed differs");
  if (result.command_fd == STDOUT_FILENO || result.command_fd == STDERR_FILENO)
    throw std::runtime_error("command-fd must be stdin or a dedicated descriptor");
  o1c0210::validate_policy(result.assumption_feed_policy);
  return result;
}

struct JsonAtom {
  enum class Kind { STRING, UNSIGNED, NIL } kind = Kind::NIL;
  std::string string;
  uint64_t unsigned_value = 0;
};

class FlatCanonicalJson final {
public:
  explicit FlatCanonicalJson(std::string_view input) : input_(input) {}

  std::map<std::string, JsonAtom> parse() {
    require('{');
    std::map<std::string, JsonAtom> result;
    if (consume('}')) {
      require_end();
      return result;
    }
    for (;;) {
      const std::string key = parse_string();
      if (!result.emplace(key, JsonAtom{}).second)
        throw std::runtime_error("command contains a duplicate key");
      require(':');
      result.at(key) = parse_atom();
      if (consume('}'))
        break;
      require(',');
    }
    require_end();
    return result;
  }

private:
  bool consume(char expected) {
    if (position_ < input_.size() && input_[position_] == expected) {
      ++position_;
      return true;
    }
    return false;
  }

  void require(char expected) {
    if (!consume(expected))
      throw std::runtime_error("command JSON punctuation differs");
  }

  void require_end() {
    if (position_ != input_.size())
      throw std::runtime_error("command JSON has trailing bytes or whitespace");
  }

  std::string parse_string() {
    require('"');
    std::string result;
    while (position_ < input_.size()) {
      const unsigned char character = input_[position_++];
      if (character == '"')
        return result;
      if (character < 0x20U || character >= 0x7fU || character == '\\')
        throw std::runtime_error(
            "command strings must use unescaped printable ASCII");
      result.push_back(static_cast<char>(character));
    }
    throw std::runtime_error("command string is incomplete");
  }

  JsonAtom parse_atom() {
    JsonAtom result;
    if (position_ < input_.size() && input_[position_] == '"') {
      result.kind = JsonAtom::Kind::STRING;
      result.string = parse_string();
      return result;
    }
    if (input_.substr(position_, 4U) == "null") {
      position_ += 4U;
      result.kind = JsonAtom::Kind::NIL;
      return result;
    }
    const size_t begin = position_;
    if (position_ >= input_.size() || input_[position_] < '0' ||
        input_[position_] > '9')
      throw std::runtime_error("command value type differs");
    if (input_[position_] == '0') {
      ++position_;
      if (position_ < input_.size() && input_[position_] >= '0' &&
          input_[position_] <= '9')
        throw std::runtime_error("command integer has a leading zero");
    } else {
      while (position_ < input_.size() && input_[position_] >= '0' &&
             input_[position_] <= '9')
        ++position_;
    }
    uint64_t value = 0;
    for (size_t index = begin; index < position_; ++index) {
      const unsigned digit = static_cast<unsigned>(input_[index] - '0');
      if (value > (std::numeric_limits<uint64_t>::max() - digit) / 10U)
        throw std::runtime_error("command integer overflows");
      value = 10U * value + digit;
    }
    result.kind = JsonAtom::Kind::UNSIGNED;
    result.unsigned_value = value;
    return result;
  }

  std::string_view input_;
  size_t position_ = 0;
};

const JsonAtom &atom(const std::map<std::string, JsonAtom> &object,
                     const char *key, JsonAtom::Kind kind) {
  const auto iterator = object.find(key);
  if (iterator == object.end() || iterator->second.kind != kind)
    throw std::runtime_error(std::string("command field differs: ") + key);
  return iterator->second;
}

std::optional<std::string>
nullable_string(const std::map<std::string, JsonAtom> &object,
                const char *key) {
  const auto iterator = object.find(key);
  if (iterator == object.end())
    throw std::runtime_error(std::string("command field is missing: ") + key);
  if (iterator->second.kind == JsonAtom::Kind::NIL)
    return std::nullopt;
  if (iterator->second.kind != JsonAtom::Kind::STRING)
    throw std::runtime_error(std::string("command field differs: ") + key);
  return iterator->second.string;
}

std::optional<uint64_t>
nullable_unsigned(const std::map<std::string, JsonAtom> &object,
                  const char *key) {
  const auto iterator = object.find(key);
  if (iterator == object.end())
    throw std::runtime_error(std::string("command field is missing: ") + key);
  if (iterator->second.kind == JsonAtom::Kind::NIL)
    return std::nullopt;
  if (iterator->second.kind != JsonAtom::Kind::UNSIGNED)
    throw std::runtime_error(std::string("command field differs: ") + key);
  return iterator->second.unsigned_value;
}

std::string render_query_command(const ExplicitCommand &command) {
  std::ostringstream out;
  out << "{\"attempted_count\":" << command.attempted_count
      << ",\"attempted_drop_mask_hex\":"
      << json_string(command.attempted_drop_mask_hex)
      << ",\"child_index\":";
  if (command.child_index)
    out << *command.child_index;
  else
    out << "null";
  out << ",\"command\":\"query\",\"command_id\":"
      << json_string(command.command_id) << ",\"context_label\":"
      << json_string(command.context_label) << ",\"depth\":" << command.depth
      << ",\"expected_active_generation\":"
      << command.expected_active_generation
      << ",\"expected_active_mask_hex\":"
      << json_string(command.expected_active_mask_hex)
      << ",\"expected_selector_generation\":"
      << command.expected_selector_generation
      << ",\"expected_selector_order_sha256\":"
      << json_string(command.expected_selector_order_sha256)
      << ",\"mask_attempt_ordinal\":" << command.mask_attempt_ordinal
      << ",\"parent_id\":";
  if (command.parent_id)
    out << json_string(*command.parent_id);
  else
    out << "null";
  out << ",\"phase\":" << json_string(command.phase)
      << ",\"policy_label\":" << json_string(command.policy_label)
      << ",\"previous_receipt_sequence\":";
  if (command.previous_receipt_sequence)
    out << *command.previous_receipt_sequence;
  else
    out << "null";
  out << ",\"retry_of_sequence\":";
  if (command.retry_of_sequence)
    out << *command.retry_of_sequence;
  else
    out << "null";
  out << ",\"schema\":" << json_string(kExplicitCommandSchema)
      << ",\"sequence\":" << command.sequence << '}';
  return out.str();
}

std::string render_stop_command(const ExplicitCommand &command) {
  std::ostringstream out;
  out << "{\"command\":\"stop\",\"reason\":"
      << json_string(command.stop_reason) << ",\"schema\":"
      << json_string(kExplicitCommandSchema) << ",\"sequence\":"
      << command.sequence << '}';
  return out.str();
}

ExplicitCommand parse_command(const std::string &line) {
  const auto object = FlatCanonicalJson(line).parse();
  const std::string &schema =
      atom(object, "schema", JsonAtom::Kind::STRING).string;
  if (schema != kExplicitCommandSchema)
    throw std::runtime_error("command schema differs");
  const std::string &kind =
      atom(object, "command", JsonAtom::Kind::STRING).string;
  ExplicitCommand result;
  result.sequence =
      atom(object, "sequence", JsonAtom::Kind::UNSIGNED).unsigned_value;
  if (kind == "stop") {
    if (object.size() != 4U)
      throw std::runtime_error("stop command fields differ");
    result.stop_reason = atom(object, "reason", JsonAtom::Kind::STRING).string;
    require_safe_label(result.stop_reason, "stop reason");
    if (render_stop_command(result) != line)
      throw std::runtime_error("stop command is not canonical JSON");
    return result;
  }
  if (kind != "query" || object.size() != 19U)
    throw std::runtime_error("query command fields differ");
  result.query = true;
  result.attempted_count =
      atom(object, "attempted_count", JsonAtom::Kind::UNSIGNED).unsigned_value;
  result.attempted_drop_mask_hex =
      atom(object, "attempted_drop_mask_hex", JsonAtom::Kind::STRING).string;
  result.attempted_drop = parse_mask_hex(result.attempted_drop_mask_hex,
                                         "attempted drop mask", true);
  result.child_index = nullable_unsigned(object, "child_index");
  result.command_id =
      atom(object, "command_id", JsonAtom::Kind::STRING).string;
  result.context_label =
      atom(object, "context_label", JsonAtom::Kind::STRING).string;
  result.depth = atom(object, "depth", JsonAtom::Kind::UNSIGNED).unsigned_value;
  result.expected_active_generation =
      atom(object, "expected_active_generation", JsonAtom::Kind::UNSIGNED)
          .unsigned_value;
  result.expected_active_mask_hex =
      atom(object, "expected_active_mask_hex", JsonAtom::Kind::STRING).string;
  static_cast<void>(parse_mask_hex(result.expected_active_mask_hex,
                                   "expected active mask", false));
  result.expected_selector_generation =
      atom(object, "expected_selector_generation", JsonAtom::Kind::UNSIGNED)
          .unsigned_value;
  result.expected_selector_order_sha256 =
      atom(object, "expected_selector_order_sha256", JsonAtom::Kind::STRING)
          .string;
  validate_sha256_hex(result.expected_selector_order_sha256,
                      "expected selector order SHA-256");
  result.mask_attempt_ordinal =
      atom(object, "mask_attempt_ordinal", JsonAtom::Kind::UNSIGNED)
          .unsigned_value;
  result.parent_id = nullable_string(object, "parent_id");
  result.phase = atom(object, "phase", JsonAtom::Kind::STRING).string;
  result.policy_label =
      atom(object, "policy_label", JsonAtom::Kind::STRING).string;
  result.previous_receipt_sequence =
      nullable_unsigned(object, "previous_receipt_sequence");
  result.retry_of_sequence = nullable_unsigned(object, "retry_of_sequence");
  require_safe_label(result.command_id, "command id");
  require_safe_label(result.context_label, "context label");
  require_safe_label(result.phase, "phase");
  require_safe_label(result.policy_label, "policy label");
  if (result.parent_id)
    require_safe_label(*result.parent_id, "parent id");
  if (result.child_index && *result.child_index > 1U)
    throw std::runtime_error("child index differs");
  if ((result.parent_id.has_value() != result.child_index.has_value()) ||
      (result.parent_id && result.depth == 0U))
    throw std::runtime_error("parent/child/depth metadata differs");
  if (render_query_command(result) != line)
    throw std::runtime_error("query command is not canonical JSON");
  return result;
}

std::optional<std::string> read_command_line(int descriptor) {
  std::string result;
  result.reserve(1024U);
  for (;;) {
    char character = 0;
    const ssize_t count = ::read(descriptor, &character, 1U);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0)
      throw std::runtime_error(std::string("command read failed: ") +
                               std::strerror(errno));
    if (!count) {
      if (result.empty())
        return std::nullopt;
      throw std::runtime_error("command stream ended inside a JSON line");
    }
    if (character == '\n')
      return result;
    if (character == '\r' || result.size() >= kMaximumCommandBytes)
      throw std::runtime_error("command line is invalid or oversized");
    result.push_back(character);
  }
}

std::string render_explicit_header(const ExplicitArguments &arguments,
                                   const OrderFile &feed_order,
                                   const OrderSnapshot &selector, int variables,
                                   int initial_width) {
  std::ostringstream out;
  out << "{\"schema\":" << json_string(kExplicitHeaderSchema)
      << ",\"cadical_version\":"
      << json_string(CaDiCaL::O1C0156InjectingSolver::version())
      << ",\"native_pid\":" << static_cast<long long>(::getpid())
      << ",\"variables\":" << variables
      << ",\"key_variables\":256,\"conflict_limit_per_query\":"
      << arguments.conflict_limit << ",\"query_limit\":"
      << arguments.query_limit << ",\"seed\":" << arguments.seed
      << ",\"assumption_feed_mode\":"
      << json_string(o1c0210::mode_name(
             arguments.assumption_feed_policy.mode))
      << ",\"assumption_crossover_sequence\":";
  if (arguments.assumption_feed_policy.crossover_sequence)
    out << *arguments.assumption_feed_policy.crossover_sequence;
  else
    out << "null";
  out << ",\"candidate_hex\":" << json_string(arguments.candidate_hex)
      << ",\"initial_mask_hex\":"
      << json_string(arguments.initial_mask_hex)
      << ",\"initial_width\":" << initial_width
      << ",\"active_generation\":0,\"feed_order_sha256\":"
      << json_string(feed_order.sha256)
      << ",\"initial_selector_generation\":"
      << selector.selector_generation
      << ",\"initial_selector_order_sha256\":"
      << json_string(selector.sha256)
      << ",\"injected_clause_sha256\":"
      << json_string(o1c0156_injection::actual_sha256)
      << ",\"command_schema\":" << json_string(kExplicitCommandSchema)
      << ",\"receipt_schema\":" << json_string(kExplicitReceiptSchema)
      << ",\"command_contract\":\"newline-delimited-canonical-json-at-safe-"
         "boundaries\",\"mask_policy\":\"controller-explicit-overlap-allowed-"
         "exact-duplicate-rejected\",\"state_lifecycle\":\"single-process-"
         "persistent-core-and-learned-clauses\",\"status0_contract\":\"active-"
         "unchanged-and-command-loop-continues\",\"status20_contract\":\"adopt-"
         "exact-failed-assumption-core\",\"sat_contract\":\"emit-model-for-"
         "later-public-verification\",\"target_or_reveal_consumed\":false,"
         "\"scientific_timeout\":null}\n";
  return out.str();
}

std::string render_receipt(
    const ExplicitCommand &command, const OrderSnapshot &selector,
    const o1c0210::AssumptionFeedResult &assumption_feed,
    const std::string &assumption_order_sha256,
    uint64_t active_generation_before,
                           uint64_t active_generation_after,
                           const Mask &active_before, const Mask &query,
                           const Mask &result_core, const Mask &active_after,
                           int status, const Snapshot &delta,
                           const Snapshot &cumulative, int64_t wall_microseconds,
                           const std::string &model) {
  std::ostringstream out;
  out << "{\"schema\":" << json_string(kExplicitReceiptSchema)
      << ",\"native_pid\":" << static_cast<long long>(::getpid())
      << ",\"command_sequence\":" << command.sequence
      << ",\"command_id\":" << json_string(command.command_id)
      << ",\"previous_receipt_sequence\":";
  if (command.previous_receipt_sequence)
    out << *command.previous_receipt_sequence;
  else
    out << "null";
  out << ",\"policy_label\":" << json_string(command.policy_label)
      << ",\"context_label\":" << json_string(command.context_label)
      << ",\"phase\":" << json_string(command.phase)
      << ",\"attempted_count\":" << command.attempted_count
      << ",\"mask_attempt_ordinal\":" << command.mask_attempt_ordinal
      << ",\"retry_of_sequence\":";
  if (command.retry_of_sequence)
    out << *command.retry_of_sequence;
  else
    out << "null";
  out
      << ",\"parent_id\":";
  if (command.parent_id)
    out << json_string(*command.parent_id);
  else
    out << "null";
  out << ",\"child_index\":";
  if (command.child_index)
    out << *command.child_index;
  else
    out << "null";
  out << ",\"depth\":" << command.depth
      << ",\"expected_selector_generation\":"
      << command.expected_selector_generation
      << ",\"expected_selector_order_sha256\":"
      << json_string(command.expected_selector_order_sha256)
      << ",\"observed_selector_generation\":"
      << selector.selector_generation
      << ",\"observed_selector_order_sha256\":"
      << json_string(selector.sha256)
      << ",\"selector_reload_status\":"
      << json_string(selector.reload_status)
      << ",\"assumption_order_source\":"
      << json_string(o1c0210::source_name(assumption_feed.source))
      << ",\"assumption_order_sha256\":"
      << json_string(assumption_order_sha256)
      << ",\"assumption_count\":" << assumption_feed.assumptions.size()
      << ",\"active_generation_before\":" << active_generation_before
      << ",\"active_generation_after\":" << active_generation_after
      << ",\"active_mask_before_hex\":" << json_string(mask_hex(active_before))
      << ",\"attempted_drop_mask_hex\":"
      << json_string(command.attempted_drop_mask_hex)
      << ",\"query_mask_hex\":" << json_string(mask_hex(query))
      << ",\"query_width\":" << mask_width(query)
      << ",\"status\":" << status
      << ",\"result_core_mask_hex\":" << json_string(mask_hex(result_core))
      << ",\"result_core_width\":" << mask_width(result_core)
      << ",\"active_mask_after_hex\":" << json_string(mask_hex(active_after))
      << ",\"active_width_after\":" << mask_width(active_after)
      << ",\"adopted_core\":"
      << (status == 20 ? "true" : "false")
      << ",\"delta_conflicts\":" << delta.conflicts
      << ",\"delta_decisions\":" << delta.decisions
      << ",\"delta_propagations\":" << delta.propagations
      << ",\"cumulative_conflicts\":" << cumulative.conflicts
      << ",\"cumulative_decisions\":" << cumulative.decisions
      << ",\"cumulative_propagations\":" << cumulative.propagations
      << ",\"wall_microseconds\":" << wall_microseconds
      << ",\"key_model_hex\":";
  if (status == 10)
    out << json_string(model);
  else
    out << "null";
  out << ",\"public_verification_required\":"
      << (status == 10 ? "true" : "false") << "}\n";
  return out.str();
}

std::string render_rejection(std::optional<uint64_t> sequence,
                             const std::string &reason) {
  std::ostringstream out;
  out << "{\"schema\":" << json_string(kExplicitRejectionSchema)
      << ",\"native_pid\":" << static_cast<long long>(::getpid())
      << ",\"command_sequence\":";
  if (sequence)
    out << *sequence;
  else
    out << "null";
  out << ",\"accepted\":false,\"terminal\":true,\"reason\":"
      << json_string(reason) << "}\n";
  return out.str();
}

std::string render_explicit_footer(const Snapshot &cumulative,
                                   int initial_width, const Mask &active,
                                   uint64_t query_count,
                                   const ExplicitCounts &counts,
                                   uint64_t next_sequence,
                                   uint64_t active_generation,
                                   const std::string &reason,
                                   const std::optional<std::string> &detail) {
  std::ostringstream out;
  out << "{\"schema\":" << json_string(kExplicitFooterSchema)
      << ",\"native_pid\":" << static_cast<long long>(::getpid())
      << ",\"append_only\":true,\"explicit_terminal\":true"
      << ",\"terminal_reason\":" << json_string(reason)
      << ",\"terminal_detail\":";
  if (detail)
    out << json_string(*detail);
  else
    out << "null";
  out << ",\"initial_width\":" << initial_width
      << ",\"final_active_mask_hex\":" << json_string(mask_hex(active))
      << ",\"final_width\":" << mask_width(active)
      << ",\"query_count\":" << query_count
      << ",\"next_sequence\":" << next_sequence
      << ",\"active_generation\":" << active_generation
      << ",\"sat_count\":" << counts.sat
      << ",\"unsat_count\":" << counts.unsat
      << ",\"unknown_count\":" << counts.unknown
      << ",\"adopted_core_count\":" << counts.adopted_core
      << ",\"total_conflicts\":" << cumulative.conflicts
      << ",\"total_decisions\":" << cumulative.decisions
      << ",\"total_propagations\":" << cumulative.propagations
      << ",\"injected_clause_sha256\":"
      << json_string(o1c0156_injection::actual_sha256) << "}\n";
  return out.str();
}

class ExplicitEngine final {
public:
  ExplicitEngine(CaDiCaL::O1C0156InjectingSolver &solver,
                 const ExplicitArguments &arguments,
                 const OrderFile &feed_order,
                 const std::array<int, kKeyBits> &candidate_literal,
                 const Snapshot &baseline)
      : solver_(solver), arguments_(arguments), feed_order_(feed_order),
        candidate_literal_(candidate_literal), baseline_(baseline),
        last_(baseline) {}

  void run(LiveOrder &live_order, Mask &active, int initial_width) {
    std::map<Mask, MaskAttempt> mask_attempts;
    uint64_t next_sequence = 0;
    uint64_t active_generation = 0;
    for (;;) {
      std::optional<std::string> line;
      try {
        line = read_command_line(arguments_.command_fd);
        if (!line) {
          emit_footer(active, initial_width, next_sequence, active_generation,
                      "command_eof", std::nullopt);
          return;
        }
        const ExplicitCommand command = parse_command(*line);
        if (command.sequence != next_sequence)
          throw std::runtime_error("command sequence is stale or noncontiguous");
        if (!command.query) {
          ++next_sequence;
          emit_footer(active, initial_width, next_sequence, active_generation,
                      "controller_stop", command.stop_reason);
          return;
        }
        if (query_count_ >= static_cast<uint64_t>(arguments_.query_limit))
          throw std::runtime_error("query limit would be exceeded");
        if ((command.sequence == 0U && command.previous_receipt_sequence) ||
            (command.sequence > 0U &&
             command.previous_receipt_sequence != command.sequence - 1U))
          throw std::runtime_error("previous receipt sequence differs");
        if (command.attempted_count != query_count_)
          throw std::runtime_error("attempted count differs");
        if (command.expected_active_generation != active_generation ||
            command.expected_active_mask_hex != mask_hex(active))
          throw std::runtime_error("expected active state is stale");
        if (!mask_is_subset(command.attempted_drop, active))
          throw std::runtime_error("attempted drop is not a subset of active");
        const uint64_t attempted_active_generation = active_generation;
        const Mask attempted_active = active;
        const Mask attempted_query =
            mask_difference(attempted_active, command.attempted_drop);
        const auto prior = mask_attempts.find(command.attempted_drop);
        if (prior == mask_attempts.end()) {
          if (command.mask_attempt_ordinal != 0U || command.retry_of_sequence)
            throw std::runtime_error("first mask attempt authorization differs");
        } else if (prior->second.status != 0 ||
                   command.mask_attempt_ordinal != prior->second.ordinal + 1U ||
                   command.retry_of_sequence != prior->second.sequence ||
                   prior->second.active_generation !=
                       attempted_active_generation ||
                   prior->second.active_mask != attempted_active ||
                   prior->second.query_mask != attempted_query) {
          throw std::runtime_error(
              "duplicate mask lacks exact prior-status0 active/query identity");
        }
        const OrderSnapshot selector = live_order.refresh();
        if (command.expected_selector_generation !=
                selector.selector_generation ||
            command.expected_selector_order_sha256 != selector.sha256)
          throw std::runtime_error(
              "expected selector generation or order SHA-256 differs");
        const int status =
            solve_and_emit(command, selector, active, active_generation);
        mask_attempts[command.attempted_drop] = {
            command.sequence,
            command.mask_attempt_ordinal,
            status,
            attempted_active_generation,
            attempted_active,
            attempted_query};
        ++query_count_;
        ++next_sequence;
      } catch (const std::exception &error) {
        std::optional<uint64_t> sequence;
        try {
          if (line)
            sequence = atom(FlatCanonicalJson(*line).parse(), "sequence",
                            JsonAtom::Kind::UNSIGNED)
                           .unsigned_value;
        } catch (const std::exception &) {
        }
        write_all(STDOUT_FILENO, render_rejection(sequence, error.what()));
        emit_footer(active, initial_width, next_sequence, active_generation,
                    "protocol_rejection", std::string(error.what()));
        return;
      }
    }
  }

private:
  int solve_and_emit(const ExplicitCommand &command,
                     const OrderSnapshot &selector, Mask &active,
                     uint64_t &active_generation) {
    const Mask active_before = active;
    const Mask query = mask_difference(active_before, command.attempted_drop);
    const Snapshot before = snapshot(solver_);
    if (!same_snapshot(before, last_))
      throw std::runtime_error("solver statistics changed between commands");
    const o1c0210::AssumptionFeedResult assumption_feed =
        o1c0210::feed_solver_assumptions(
            solver_, arguments_.assumption_feed_policy, command.sequence,
            std::span<const int>(feed_order_.variables),
            std::span<const int>(selector.variables),
            static_cast<size_t>(mask_width(query)),
            [&](int variable) { return mask_test(query, variable); },
            [&](int variable) {
              return candidate_literal_[static_cast<size_t>(variable - 1)];
            });
    const auto &assumptions = assumption_feed.assumptions;
    const std::string &assumption_order_sha256 =
        assumption_feed.source == o1c0210::AssumptionOrderSource::Selector
            ? selector.sha256
            : feed_order_.sha256;
    if (!solver_.limit("conflicts", arguments_.conflict_limit))
      throw std::runtime_error("CaDiCaL rejected the frozen conflict limit");
    const auto started = std::chrono::steady_clock::now();
    const int status = solver_.solve();
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - started);
    if (status != 0 && status != 10 && status != 20)
      throw std::runtime_error("CaDiCaL returned an invalid status");
    const Snapshot after = snapshot(solver_);
    const Snapshot delta = subtract_snapshot(after, before);
    const Snapshot cumulative = subtract_snapshot(after, baseline_);
    if (status == 0 && delta.conflicts < arguments_.conflict_limit)
      throw std::runtime_error("CaDiCaL stopped before the conflict boundary");
    Mask result_core{};
    std::string model;
    const uint64_t active_generation_before = active_generation;
    if (status == 20) {
      for (const auto &assumption : assumptions) {
        if (solver_.failed(assumption.second))
          mask_set(result_core, assumption.first);
      }
      if (!mask_is_subset(result_core, query))
        throw std::runtime_error("failed-assumption core mask differs");
      active = result_core;
      ++active_generation;
      ++counts_.unsat;
      ++counts_.adopted_core;
    } else if (status == 10) {
      model = key_model_hex(solver_, query, candidate_literal_);
      ++counts_.sat;
    } else {
      ++counts_.unknown;
    }
    write_all(STDOUT_FILENO,
              render_receipt(command, selector, assumption_feed,
                             assumption_order_sha256,
                             active_generation_before, active_generation,
                             active_before, query,
                             result_core, active, status, delta, cumulative,
                             elapsed.count(), model));
    last_ = after;
    return status;
  }

  void emit_footer(const Mask &active, int initial_width,
                   uint64_t next_sequence, uint64_t active_generation,
                   const std::string &reason,
                   const std::optional<std::string> &detail) {
    const Snapshot current = snapshot(solver_);
    write_all(STDOUT_FILENO,
              render_explicit_footer(subtract_snapshot(current, baseline_),
                                     initial_width, active, query_count_, counts_,
                                     next_sequence, active_generation, reason,
                                     detail));
  }

  CaDiCaL::O1C0156InjectingSolver &solver_;
  const ExplicitArguments &arguments_;
  const OrderFile &feed_order_;
  const std::array<int, kKeyBits> &candidate_literal_;
  Snapshot baseline_{};
  Snapshot last_{};
  uint64_t query_count_ = 0;
  ExplicitCounts counts_{};
};

} // namespace

int main(int argc, char **argv) {
  try {
    if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR)
      throw std::runtime_error("cannot ignore SIGPIPE");
    const ExplicitArguments arguments = parse_explicit_arguments(argc, argv);
    verify_sha256();
    if (std::string(CaDiCaL::O1C0156InjectingSolver::version()) !=
        kRequiredVersion)
      throw std::runtime_error("CaDiCaL runtime must be exactly 3.0.0");
    const OrderFile feed_order = read_static_order(arguments.feed_order_path);
    LiveOrder live_order(arguments.live_order_path,
                         arguments.order_metadata_path);
    o1c0210::validate_same_variable_set(
        std::span<const int>(feed_order.variables),
        std::span<const int>(live_order.initial().variables));
    const auto literals = candidate_literals(arguments.candidate_hex);
    Mask active = parse_initial_mask_hex(arguments.initial_mask_hex);
    const int initial_width = mask_width(active);
    o1c0156_injection::clause = injected_clause(arguments.candidate_hex, active);
    o1c0156_injection::expected_sha256 = arguments.injection_sha256;
    o1c0156_injection::actual_sha256 =
        sha256(canonical_clause(o1c0156_injection::clause));
    if (o1c0156_injection::actual_sha256 !=
        o1c0156_injection::expected_sha256)
      throw std::runtime_error("injected clause SHA-256 differs");

    CaDiCaL::O1C0156InjectingSolver solver;
    Arguments base_arguments;
    base_arguments.seed = arguments.seed;
    configure_solver(solver, base_arguments);
    int variables = 0;
    if (const char *error =
            solver.read_dimacs(arguments.cnf_path.c_str(), variables, 2))
      throw std::runtime_error(std::string("DIMACS read failed: ") + error);
    if (!o1c0156_injection::injected)
      throw std::runtime_error("sealed clause was not injected");
    if (variables < kKeyBits || variables > kMaximumVariables)
      throw std::runtime_error("DIMACS variable count differs");
    if (solver.propagate() != 0)
      throw std::runtime_error("root propagation reached terminal status");
    const Snapshot baseline = snapshot(solver);
    write_all(STDOUT_FILENO,
              render_explicit_header(arguments, feed_order,
                                     live_order.initial(), variables,
                                     initial_width));
    ExplicitEngine engine(solver, arguments, feed_order, literals, baseline);
    engine.run(live_order, active, initial_width);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "explicit_mask_resident_crossover: " << error.what()
              << '\n';
    return 1;
  }
}
