#include <cadical.hpp>

#include <sys/resource.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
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
    "o1-256-cadical-live-adaptive-core-shrinker-header-v1";
constexpr const char *kQuerySchema =
    "o1-256-cadical-core-shrinker-query-v1";
constexpr const char *kFooterSchema =
    "o1-256-cadical-core-shrinker-footer-v1";
constexpr const char *kSelectorSchema =
    "o1-256-living-core-selector-order-v1";
constexpr int kKeyBits = 256;
constexpr int kKeyBytes = 32;
constexpr int kMaximumVariables = 1000000;
constexpr int kFrozenConflictLimit = 4096;
constexpr int kFrozenQueryLimit = 512;
constexpr int kFrozenSeed = 0;
constexpr size_t kMaximumOrderBytes = 4096U;
constexpr size_t kMaximumMetadataBytes = 1U << 20U;
constexpr std::array<int, 8> kBlockSchedule = {128, 64, 32, 16,
                                                8,   4,  2,  1};

using Mask = std::array<unsigned char, kKeyBytes>;

struct Arguments {
  std::string cnf_path;
  std::string candidate_hex;
  std::string initial_mask_hex;
  std::string feed_order_path;
  std::string live_order_path;
  std::string order_metadata_path;
  int conflict_limit = -1;
  int query_limit = -1;
  int seed = -1;
  int boundary_control_fd = -1;
};

struct OrderFile {
  std::array<int, kKeyBits> variables{};
  std::string sha256;
};

struct OrderPair {
  OrderFile order;
  uint64_t selector_generation = 0;
};

struct SelectorMetadata {
  std::string schema;
  std::string order_sha256;
  uint64_t generation = 0;
};

struct OrderSnapshot {
  std::array<int, kKeyBits> variables{};
  std::string sha256;
  uint64_t selector_generation = 0;
  uint64_t local_epoch = 0;
  std::string reload_status;
};

struct Snapshot {
  int64_t conflicts = -1;
  int64_t decisions = -1;
  int64_t propagations = -1;
};

struct QueryRecord {
  int ordinal = -1;
  std::string phase;
  int block_size = -1;
  Mask attempted_drop{};
  Mask active_before{};
  Mask query{};
  int query_width = -1;
  int status = -1;
  Mask result_core{};
  int result_core_width = -1;
  Snapshot delta{};
  Snapshot cumulative{};
  int64_t wall_microseconds = -1;
  std::string key_model_hex;
  std::string scheduler_order_sha256;
  uint64_t scheduler_generation = 0;
  uint64_t scheduler_local_epoch = 0;
  std::string scheduler_reload_status;
};

struct Counts {
  int sat = 0;
  int unsat = 0;
  int unknown = 0;
  int accepted_shrink = 0;
};

class Sha256 final {
public:
  void update(const void *raw, size_t size) {
    if (!raw && size)
      throw std::runtime_error("SHA-256 input pointer differs");
    if (size > std::numeric_limits<uint64_t>::max() / 8U - total_bytes_)
      throw std::runtime_error("SHA-256 input is too large");
    total_bytes_ += static_cast<uint64_t>(size);
    const auto *input = static_cast<const uint8_t *>(raw);
    while (size) {
      const size_t take = std::min(size, buffer_.size() - buffered_);
      std::copy(input, input + take,
                buffer_.begin() + static_cast<std::ptrdiff_t>(buffered_));
      input += take;
      size -= take;
      buffered_ += take;
      if (buffered_ == buffer_.size()) {
        transform(buffer_.data());
        buffered_ = 0;
      }
    }
  }

  void update(std::string_view value) { update(value.data(), value.size()); }

  std::string hex_digest() const {
    Sha256 copy = *this;
    const uint64_t bit_length = copy.total_bytes_ * 8U;
    std::array<uint8_t, 128> padding{};
    padding[0] = 0x80U;
    const size_t marker_and_zeroes =
        copy.buffered_ < 56U ? 56U - copy.buffered_
                             : 120U - copy.buffered_;
    for (int shift = 56; shift >= 0; shift -= 8) {
      const size_t offset =
          marker_and_zeroes + static_cast<size_t>((56 - shift) / 8);
      padding[offset] = static_cast<uint8_t>(bit_length >> shift);
    }
    copy.update(padding.data(), marker_and_zeroes + 8U);
    if (copy.buffered_)
      throw std::runtime_error("SHA-256 finalization differs");
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (const uint32_t word : copy.state_)
      out << std::setw(8) << word;
    return out.str();
  }

private:
  static uint32_t rotate_right(uint32_t value, unsigned count) {
    return (value >> count) | (value << (32U - count));
  }

  void transform(const uint8_t *block) {
    static constexpr std::array<uint32_t, 64> constants = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };
    std::array<uint32_t, 64> words{};
    for (size_t index = 0; index < 16U; ++index) {
      const size_t position = 4U * index;
      words[index] = static_cast<uint32_t>(block[position]) << 24U |
                     static_cast<uint32_t>(block[position + 1U]) << 16U |
                     static_cast<uint32_t>(block[position + 2U]) << 8U |
                     static_cast<uint32_t>(block[position + 3U]);
    }
    for (size_t index = 16U; index < words.size(); ++index) {
      const uint32_t x = words[index - 15U];
      const uint32_t y = words[index - 2U];
      const uint32_t sigma0 =
          rotate_right(x, 7U) ^ rotate_right(x, 18U) ^ (x >> 3U);
      const uint32_t sigma1 =
          rotate_right(y, 17U) ^ rotate_right(y, 19U) ^ (y >> 10U);
      words[index] = words[index - 16U] + sigma0 + words[index - 7U] + sigma1;
    }
    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];
    for (size_t index = 0; index < words.size(); ++index) {
      const uint32_t sum1 = rotate_right(e, 6U) ^ rotate_right(e, 11U) ^
                            rotate_right(e, 25U);
      const uint32_t choose = (e & f) ^ (~e & g);
      const uint32_t temporary1 =
          h + sum1 + choose + constants[index] + words[index];
      const uint32_t sum0 = rotate_right(a, 2U) ^ rotate_right(a, 13U) ^
                            rotate_right(a, 22U);
      const uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temporary2 = sum0 + majority;
      h = g;
      g = f;
      f = e;
      e = d + temporary1;
      d = c;
      c = b;
      b = a;
      a = temporary1 + temporary2;
    }
    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
  }

  std::array<uint32_t, 8> state_ = {
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
  };
  std::array<uint8_t, 64> buffer_{};
  size_t buffered_ = 0;
  uint64_t total_bytes_ = 0;
};

std::string sha256(std::string_view value) {
  Sha256 digest;
  digest.update(value);
  return digest.hex_digest();
}

void verify_sha256() {
  if (sha256("") !=
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ||
      sha256("abc") !=
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    throw std::runtime_error("SHA-256 self-test failed");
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

int hex_nibble(char value) {
  if (value >= '0' && value <= '9')
    return value - '0';
  if (value >= 'a' && value <= 'f')
    return value - 'a' + 10;
  throw std::runtime_error("hex input is not lowercase hexadecimal");
}

void validate_candidate_hex(const std::string &value) {
  if (value.size() != 2U * kKeyBytes)
    throw std::runtime_error(
        "candidate hex must contain exactly 64 lowercase characters");
  for (const char character : value)
    static_cast<void>(hex_nibble(character));
}

Mask parse_initial_mask_hex(const std::string &value) {
  if (value.size() != 2U * kKeyBytes)
    throw std::runtime_error(
        "initial mask hex must contain exactly 64 lowercase characters");
  Mask result{};
  for (int index = 0; index < kKeyBytes; ++index) {
    result[static_cast<size_t>(index)] = static_cast<unsigned char>(
        16 * hex_nibble(value[2U * static_cast<size_t>(index)]) +
        hex_nibble(value[2U * static_cast<size_t>(index) + 1U]));
  }
  if (std::all_of(result.begin(), result.end(),
                  [](unsigned char byte) { return byte == 0U; }))
    throw std::runtime_error("initial mask must be nonempty");
  return result;
}

void print_help() {
  write_all(
      STDOUT_FILENO,
      "usage: cadical-live-adaptive-core-shrinker --cnf PATH "
      "--candidate-hex HEX64 --initial-mask-hex MASK64 "
      "--feed-order PATH --live-order PATH --order-metadata PATH "
      "--conflict-limit 4096 --query-limit 512 --seed 0 "
      "[--boundary-control-fd FD]\n\n"
      "The feed order is immutable. The live deletion order contains exactly "
      "one unique 1-based variable from 1 through 256 per line and is accepted "
      "only when its SHA-256 matches the atomic selector metadata generation. "
      "Invalid or partial updates retain the last-good order. The optional "
      "control FD is a deterministic toy-test/query-boundary handshake only.\n");
}

Arguments parse_arguments(int argc, char **argv) {
  Arguments result;
  bool cnf_seen = false;
  bool candidate_seen = false;
  bool initial_mask_seen = false;
  bool feed_order_seen = false;
  bool live_order_seen = false;
  bool metadata_seen = false;
  bool conflict_seen = false;
  bool query_seen = false;
  bool seed_seen = false;
  bool boundary_seen = false;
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
    } else if (argument == "--initial-mask-hex") {
      if (initial_mask_seen)
        throw std::runtime_error("duplicate --initial-mask-hex");
      initial_mask_seen = true;
      result.initial_mask_hex = value;
    } else if (argument == "--feed-order") {
      if (feed_order_seen)
        throw std::runtime_error("duplicate --feed-order");
      feed_order_seen = true;
      result.feed_order_path = value;
    } else if (argument == "--live-order") {
      if (live_order_seen)
        throw std::runtime_error("duplicate --live-order");
      live_order_seen = true;
      result.live_order_path = value;
    } else if (argument == "--order-metadata") {
      if (metadata_seen)
        throw std::runtime_error("duplicate --order-metadata");
      metadata_seen = true;
      result.order_metadata_path = value;
    } else if (argument == "--conflict-limit") {
      if (conflict_seen)
        throw std::runtime_error("duplicate --conflict-limit");
      conflict_seen = true;
      result.conflict_limit =
          parse_integer(value, "conflict-limit", 1, 1000000000);
    } else if (argument == "--query-limit") {
      if (query_seen)
        throw std::runtime_error("duplicate --query-limit");
      query_seen = true;
      result.query_limit =
          parse_integer(value, "query-limit", 1, kFrozenQueryLimit);
    } else if (argument == "--seed") {
      if (seed_seen)
        throw std::runtime_error("duplicate --seed");
      seed_seen = true;
      result.seed = parse_integer(value, "seed", 0, 2000000000);
    } else if (argument == "--boundary-control-fd") {
      if (boundary_seen)
        throw std::runtime_error("duplicate --boundary-control-fd");
      boundary_seen = true;
      result.boundary_control_fd =
          parse_integer(value, "boundary-control-fd", 3, 1000000);
    } else {
      throw std::runtime_error("unknown argument " + argument);
    }
  }
  if (!cnf_seen || result.cnf_path.empty() || !candidate_seen ||
      !initial_mask_seen || !feed_order_seen || result.feed_order_path.empty() ||
      !live_order_seen || result.live_order_path.empty() || !metadata_seen ||
      result.order_metadata_path.empty() || !conflict_seen || !query_seen ||
      !seed_seen)
    throw std::runtime_error("required arguments are missing");
  validate_candidate_hex(result.candidate_hex);
  static_cast<void>(parse_initial_mask_hex(result.initial_mask_hex));
  if (result.conflict_limit != kFrozenConflictLimit ||
      result.query_limit != kFrozenQueryLimit || result.seed != kFrozenSeed)
    throw std::runtime_error(
        "frozen conflict limit, query limit, or seed differs");
  return result;
}

std::string read_bounded_file(const std::string &path, size_t maximum,
                              const char *label) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input)
    throw std::runtime_error(std::string("cannot open ") + label);
  const std::streampos end = input.tellg();
  if (end <= std::streampos(0) ||
      end > static_cast<std::streamoff>(maximum))
    throw std::runtime_error(std::string(label) + " size differs");
  const size_t size = static_cast<size_t>(end);
  std::string payload(size, '\0');
  input.seekg(0, std::ios::beg);
  if (!input.read(payload.data(), static_cast<std::streamsize>(size)))
    throw std::runtime_error(std::string("cannot read ") + label);
  char trailing = 0;
  if (input.get(trailing))
    throw std::runtime_error(std::string(label) + " grew while reading");
  if (!input.eof())
    throw std::runtime_error(std::string("cannot finish reading ") + label);
  return payload;
}

OrderFile parse_order_payload(const std::string &payload) {
  OrderFile result;
  result.sha256 = sha256(payload);
  std::array<bool, kKeyBits + 1> seen{};
  size_t position = 0;
  size_t count = 0;
  while (position < payload.size()) {
    const size_t newline = payload.find('\n', position);
    const size_t end = newline == std::string::npos ? payload.size() : newline;
    const std::string_view line(payload.data() + position, end - position);
    if (count >= result.variables.size())
      throw std::runtime_error("order contains too many rows");
    const int variable = parse_integer(line, "order variable", 1, kKeyBits);
    if (seen[static_cast<size_t>(variable)])
      throw std::runtime_error("order contains a duplicate variable");
    seen[static_cast<size_t>(variable)] = true;
    result.variables[count++] = variable;
    position = newline == std::string::npos ? payload.size() : newline + 1U;
  }
  if (count != result.variables.size())
    throw std::runtime_error("order must contain exactly 256 rows");
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    if (!seen[static_cast<size_t>(variable)])
      throw std::runtime_error("order omits a variable");
  }
  return result;
}

OrderFile read_static_order(const std::string &path) {
  return parse_order_payload(
      read_bounded_file(path, kMaximumOrderBytes, "feed order"));
}

class StrictJson final {
public:
  explicit StrictJson(std::string_view input) : input_(input) {}

  SelectorMetadata parse_selector_metadata() {
    skip_whitespace();
    if (!consume('{'))
      throw std::runtime_error("selector metadata is not an object");
    std::set<std::string> keys;
    skip_whitespace();
    if (!consume('}')) {
      for (;;) {
        const std::string key = parse_string();
        if (!keys.insert(key).second)
          throw std::runtime_error("selector metadata contains a duplicate key");
        skip_whitespace();
        require(':', "selector metadata key separator differs");
        skip_whitespace();
        if (key == "schema") {
          metadata_.schema = parse_string();
          schema_seen_ = true;
        } else if (key == "order_sha256") {
          metadata_.order_sha256 = parse_string();
          order_sha_seen_ = true;
        } else if (key == "generation") {
          metadata_.generation = parse_uint64();
          generation_seen_ = true;
        } else {
          parse_value(1);
        }
        skip_whitespace();
        if (consume('}'))
          break;
        require(',', "selector metadata object delimiter differs");
        skip_whitespace();
      }
    }
    skip_whitespace();
    if (position_ != input_.size())
      throw std::runtime_error("selector metadata has trailing bytes");
    if (!schema_seen_ || !order_sha_seen_ || !generation_seen_)
      throw std::runtime_error("selector metadata required field is missing");
    return metadata_;
  }

private:
  static bool is_digit(char value) { return value >= '0' && value <= '9'; }

  void skip_whitespace() {
    while (position_ < input_.size() &&
           (input_[position_] == ' ' || input_[position_] == '\t' ||
            input_[position_] == '\r' || input_[position_] == '\n'))
      ++position_;
  }

  bool consume(char expected) {
    if (position_ < input_.size() && input_[position_] == expected) {
      ++position_;
      return true;
    }
    return false;
  }

  void require(char expected, const char *message) {
    if (!consume(expected))
      throw std::runtime_error(message);
  }

  static unsigned hex_value(char value) {
    if (value >= '0' && value <= '9')
      return static_cast<unsigned>(value - '0');
    if (value >= 'a' && value <= 'f')
      return static_cast<unsigned>(value - 'a' + 10);
    if (value >= 'A' && value <= 'F')
      return static_cast<unsigned>(value - 'A' + 10);
    throw std::runtime_error("selector metadata Unicode escape differs");
  }

  uint32_t parse_hex_quad() {
    if (input_.size() - position_ < 4U)
      throw std::runtime_error("selector metadata Unicode escape is incomplete");
    uint32_t result = 0;
    for (int index = 0; index < 4; ++index)
      result = 16U * result + hex_value(input_[position_++]);
    return result;
  }

  void append_utf8(std::string &result, uint32_t codepoint) {
    if (codepoint <= 0x7fU) {
      result.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7ffU) {
      result.push_back(static_cast<char>(0xc0U | (codepoint >> 6U)));
      result.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    } else if (codepoint <= 0xffffU) {
      result.push_back(static_cast<char>(0xe0U | (codepoint >> 12U)));
      result.push_back(
          static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3fU)));
      result.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    } else if (codepoint <= 0x10ffffU) {
      result.push_back(static_cast<char>(0xf0U | (codepoint >> 18U)));
      result.push_back(
          static_cast<char>(0x80U | ((codepoint >> 12U) & 0x3fU)));
      result.push_back(
          static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3fU)));
      result.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    } else {
      throw std::runtime_error("selector metadata codepoint differs");
    }
  }

  std::string parse_string() {
    require('"', "selector metadata string differs");
    std::string result;
    while (position_ < input_.size()) {
      const unsigned char raw =
          static_cast<unsigned char>(input_[position_++]);
      if (raw == '"')
        return result;
      if (raw < 0x20U)
        throw std::runtime_error("selector metadata string control differs");
      if (raw != '\\') {
        if (raw >= 0x80U)
          throw std::runtime_error(
              "selector metadata must encode non-ASCII through Unicode escapes");
        result.push_back(static_cast<char>(raw));
        continue;
      }
      if (position_ >= input_.size())
        throw std::runtime_error("selector metadata escape is incomplete");
      const char escape = input_[position_++];
      switch (escape) {
      case '"':
      case '\\':
      case '/':
        result.push_back(escape);
        break;
      case 'b':
        result.push_back('\b');
        break;
      case 'f':
        result.push_back('\f');
        break;
      case 'n':
        result.push_back('\n');
        break;
      case 'r':
        result.push_back('\r');
        break;
      case 't':
        result.push_back('\t');
        break;
      case 'u': {
        uint32_t codepoint = parse_hex_quad();
        if (codepoint >= 0xd800U && codepoint <= 0xdbffU) {
          if (input_.size() - position_ < 6U || input_[position_] != '\\' ||
              input_[position_ + 1U] != 'u')
            throw std::runtime_error(
                "selector metadata surrogate pair is incomplete");
          position_ += 2U;
          const uint32_t low = parse_hex_quad();
          if (low < 0xdc00U || low > 0xdfffU)
            throw std::runtime_error("selector metadata low surrogate differs");
          codepoint =
              0x10000U + ((codepoint - 0xd800U) << 10U) + (low - 0xdc00U);
        } else if (codepoint >= 0xdc00U && codepoint <= 0xdfffU) {
          throw std::runtime_error("selector metadata orphan surrogate differs");
        }
        append_utf8(result, codepoint);
        break;
      }
      default:
        throw std::runtime_error("selector metadata escape differs");
      }
    }
    throw std::runtime_error("selector metadata string is incomplete");
  }

  void parse_number() {
    consume('-');
    if (consume('0')) {
      if (position_ < input_.size() && is_digit(input_[position_]))
        throw std::runtime_error("selector metadata number has a leading zero");
    } else {
      if (position_ >= input_.size() || input_[position_] < '1' ||
          input_[position_] > '9')
        throw std::runtime_error("selector metadata number differs");
      while (position_ < input_.size() && is_digit(input_[position_]))
        ++position_;
    }
    if (consume('.')) {
      if (position_ >= input_.size() || !is_digit(input_[position_]))
        throw std::runtime_error("selector metadata fraction differs");
      while (position_ < input_.size() && is_digit(input_[position_]))
        ++position_;
    }
    if (position_ < input_.size() &&
        (input_[position_] == 'e' || input_[position_] == 'E')) {
      ++position_;
      if (position_ < input_.size() &&
          (input_[position_] == '+' || input_[position_] == '-'))
        ++position_;
      if (position_ >= input_.size() || !is_digit(input_[position_]))
        throw std::runtime_error("selector metadata exponent differs");
      while (position_ < input_.size() && is_digit(input_[position_]))
        ++position_;
    }
  }

  uint64_t parse_uint64() {
    const size_t begin = position_;
    if (position_ >= input_.size() || !is_digit(input_[position_]))
      throw std::runtime_error("selector generation is not an unsigned integer");
    if (input_[position_] == '0') {
      ++position_;
      if (position_ < input_.size() && is_digit(input_[position_]))
        throw std::runtime_error("selector generation has a leading zero");
    } else {
      while (position_ < input_.size() && is_digit(input_[position_]))
        ++position_;
    }
    uint64_t result = 0;
    for (size_t index = begin; index < position_; ++index) {
      const unsigned digit = static_cast<unsigned>(input_[index] - '0');
      if (result > (std::numeric_limits<uint64_t>::max() - digit) / 10U)
        throw std::runtime_error("selector generation overflows");
      result = 10U * result + digit;
    }
    return result;
  }

  void parse_literal(std::string_view literal) {
    if (input_.substr(position_, literal.size()) != literal)
      throw std::runtime_error("selector metadata literal differs");
    position_ += literal.size();
  }

  void parse_array(unsigned depth) {
    if (depth > 128U)
      throw std::runtime_error("selector metadata nesting is too deep");
    require('[', "selector metadata array differs");
    skip_whitespace();
    if (consume(']'))
      return;
    for (;;) {
      parse_value(depth + 1U);
      skip_whitespace();
      if (consume(']'))
        return;
      require(',', "selector metadata array delimiter differs");
      skip_whitespace();
    }
  }

  void parse_object(unsigned depth) {
    if (depth > 128U)
      throw std::runtime_error("selector metadata nesting is too deep");
    require('{', "selector metadata object differs");
    std::set<std::string> keys;
    skip_whitespace();
    if (consume('}'))
      return;
    for (;;) {
      const std::string key = parse_string();
      if (!keys.insert(key).second)
        throw std::runtime_error("selector metadata contains a duplicate key");
      skip_whitespace();
      require(':', "selector metadata key separator differs");
      skip_whitespace();
      parse_value(depth + 1U);
      skip_whitespace();
      if (consume('}'))
        return;
      require(',', "selector metadata object delimiter differs");
      skip_whitespace();
    }
  }

  void parse_value(unsigned depth) {
    if (position_ >= input_.size())
      throw std::runtime_error("selector metadata value is incomplete");
    switch (input_[position_]) {
    case '"':
      static_cast<void>(parse_string());
      return;
    case '{':
      parse_object(depth);
      return;
    case '[':
      parse_array(depth);
      return;
    case 't':
      parse_literal("true");
      return;
    case 'f':
      parse_literal("false");
      return;
    case 'n':
      parse_literal("null");
      return;
    default:
      parse_number();
    }
  }

  std::string_view input_;
  size_t position_ = 0;
  SelectorMetadata metadata_{};
  bool schema_seen_ = false;
  bool order_sha_seen_ = false;
  bool generation_seen_ = false;
};

OrderPair read_coherent_pair(const std::string &order_path,
                             const std::string &metadata_path) {
  const std::string metadata_before = read_bounded_file(
      metadata_path, kMaximumMetadataBytes, "selector metadata");
  const std::string order_payload =
      read_bounded_file(order_path, kMaximumOrderBytes, "live order");
  const std::string metadata_after = read_bounded_file(
      metadata_path, kMaximumMetadataBytes, "selector metadata");
  if (metadata_before != metadata_after)
    throw std::runtime_error("selector metadata changed during reload");
  const SelectorMetadata metadata =
      StrictJson(metadata_after).parse_selector_metadata();
  if (metadata.schema != kSelectorSchema)
    throw std::runtime_error("selector metadata schema differs");
  const std::string &declared_sha = metadata.order_sha256;
  if (declared_sha.size() != 64U ||
      std::any_of(declared_sha.begin(), declared_sha.end(), [](char value) {
        return !((value >= '0' && value <= '9') ||
                 (value >= 'a' && value <= 'f'));
      }))
    throw std::runtime_error("selector order SHA-256 differs");
  OrderPair result;
  result.order = parse_order_payload(order_payload);
  if (result.order.sha256 != declared_sha)
    throw std::runtime_error("live order does not match selector metadata");
  result.selector_generation = metadata.generation;
  return result;
}

class LiveOrder final {
public:
  LiveOrder(std::string order_path, std::string metadata_path)
      : order_path_(std::move(order_path)),
        metadata_path_(std::move(metadata_path)) {
    const OrderPair initial = read_coherent_pair(order_path_, metadata_path_);
    current_.variables = initial.order.variables;
    current_.sha256 = initial.order.sha256;
    current_.selector_generation = initial.selector_generation;
    current_.local_epoch = 0;
    current_.reload_status = "initial";
  }

  OrderSnapshot refresh() {
    try {
      const OrderPair candidate =
          read_coherent_pair(order_path_, metadata_path_);
      if (candidate.selector_generation < current_.selector_generation) {
        OrderSnapshot result = current_;
        result.reload_status = "stale_generation_ignored";
        return result;
      }
      if (candidate.selector_generation == current_.selector_generation &&
          candidate.order.sha256 != current_.sha256) {
        OrderSnapshot result = current_;
        result.reload_status = "generation_collision_ignored";
        return result;
      }
      if (candidate.selector_generation == current_.selector_generation &&
          candidate.order.sha256 == current_.sha256) {
        OrderSnapshot result = current_;
        result.reload_status = "unchanged";
        return result;
      }
      const bool changed = candidate.order.sha256 != current_.sha256;
      current_.variables = candidate.order.variables;
      current_.sha256 = candidate.order.sha256;
      current_.selector_generation = candidate.selector_generation;
      ++current_.local_epoch;
      current_.reload_status = changed ? "updated" : "metadata_advanced";
      return current_;
    } catch (const std::exception &) {
      OrderSnapshot result = current_;
      result.reload_status = "invalid_update_ignored";
      return result;
    }
  }

  const OrderSnapshot &initial() const { return current_; }

private:
  std::string order_path_;
  std::string metadata_path_;
  OrderSnapshot current_{};
};

bool mask_test(const Mask &mask, int variable) {
  if (variable < 1 || variable > kKeyBits)
    throw std::runtime_error("mask variable is out of range");
  const int bit = variable - 1;
  return (mask[static_cast<size_t>(bit / 8)] >> (bit % 8)) & 1U;
}

void mask_set(Mask &mask, int variable) {
  if (variable < 1 || variable > kKeyBits)
    throw std::runtime_error("mask variable is out of range");
  const int bit = variable - 1;
  mask[static_cast<size_t>(bit / 8)] = static_cast<unsigned char>(
      mask[static_cast<size_t>(bit / 8)] | (1U << (bit % 8)));
}

void mask_union(Mask &destination, const Mask &source) {
  for (size_t index = 0; index < destination.size(); ++index)
    destination[index] =
        static_cast<unsigned char>(destination[index] | source[index]);
}

int mask_width(const Mask &mask) {
  int result = 0;
  for (const unsigned char byte : mask) {
    unsigned value = byte;
    while (value) {
      result += static_cast<int>(value & 1U);
      value >>= 1U;
    }
  }
  return result;
}

bool mask_is_subset(const Mask &subset, const Mask &superset) {
  for (size_t index = 0; index < subset.size(); ++index) {
    if ((subset[index] & static_cast<unsigned char>(~superset[index])) != 0U)
      return false;
  }
  return true;
}

Mask mask_difference(const Mask &left, const Mask &right) {
  Mask result{};
  for (size_t index = 0; index < result.size(); ++index) {
    result[index] = static_cast<unsigned char>(
        left[index] & static_cast<unsigned char>(~right[index]));
  }
  return result;
}

std::string mask_hex(const Mask &mask) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (const unsigned char byte : mask)
    out << std::setw(2) << static_cast<unsigned>(byte);
  return out.str();
}

std::array<int, kKeyBits>
candidate_literals(const std::string &candidate_hex) {
  std::array<int, kKeyBits> result{};
  for (int byte_index = 0; byte_index < kKeyBytes; ++byte_index) {
    const size_t hex_index = 2U * static_cast<size_t>(byte_index);
    const int byte = 16 * hex_nibble(candidate_hex[hex_index]) +
                     hex_nibble(candidate_hex[hex_index + 1U]);
    for (int bit = 0; bit < 8; ++bit) {
      const int variable = byte_index * 8 + bit + 1;
      result[static_cast<size_t>(variable - 1)] =
          (byte >> bit) & 1 ? variable : -variable;
    }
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

bool same_snapshot(const Snapshot &left, const Snapshot &right) {
  return left.conflicts == right.conflicts &&
         left.decisions == right.decisions &&
         left.propagations == right.propagations;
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

std::string key_model_hex(
    CaDiCaL::Solver &solver, const Mask &query,
    const std::array<int, kKeyBits> &candidate_literal) {
  std::array<unsigned char, kKeyBytes> key{};
  for (int variable = 1; variable <= kKeyBits; ++variable) {
    const int value = solver.val(variable);
    if (value != variable && value != -variable)
      throw std::runtime_error("SAT key model is incomplete");
    if (mask_test(query, variable) &&
        ((value > 0) !=
         (candidate_literal[static_cast<size_t>(variable - 1)] > 0)))
      throw std::runtime_error("SAT model violates a query assumption");
    if (value > 0) {
      const int bit = variable - 1;
      key[static_cast<size_t>(bit / 8)] = static_cast<unsigned char>(
          key[static_cast<size_t>(bit / 8)] | (1U << (bit % 8)));
    }
  }
  return mask_hex(key);
}

void configure_solver(CaDiCaL::Solver &solver, const Arguments &arguments) {
  if (!solver.configure("plain"))
    throw std::runtime_error("CaDiCaL rejected the plain configuration");
  const std::array<std::pair<const char *, int>, 7> options = {{
      {"seed", arguments.seed},
      {"quiet", 1},
      {"factor", 0},
      {"lucky", 0},
      {"walk", 0},
      {"rephase", 0},
      {"forcephase", 1},
  }};
  for (const auto &option : options) {
    if (!solver.set(option.first, option.second) ||
        solver.get(option.first) != option.second)
      throw std::runtime_error(std::string("CaDiCaL rejected option ") +
                               option.first);
  }
}

std::string render_header(const Arguments &arguments,
                          const OrderFile &feed_order,
                          const OrderSnapshot &live_order, int variables,
                          int initial_width) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kHeaderSchema
      << "\",\"cadical_version\":\"" << CaDiCaL::Solver::version()
      << "\",\"variables\":" << variables
      << ",\"key_variables\":256,\"conflict_limit_per_query\":"
      << arguments.conflict_limit << ",\"query_limit\":"
      << arguments.query_limit << ",\"seed\":" << arguments.seed
      << ",\"candidate_hex\":\"" << arguments.candidate_hex
      << "\",\"initial_mask_hex\":\"" << arguments.initial_mask_hex
      << "\",\"initial_width\":" << initial_width
      << ",\"feed_order_sha256\":\"" << feed_order.sha256
      << "\",\"initial_scheduler_order_sha256\":\"" << live_order.sha256
      << "\",\"initial_scheduler_generation\":"
      << live_order.selector_generation
      << ",\"order_contract\":\"atomic-metadata-hash-pair-with-last-good-"
         "fallback\""
      << ",\"scheduling_contract\":\"reload-before-every-query-and-select-"
         "unscheduled-active-prefix\""
      << ",\"state_lifecycle\":\"single-process-persistent-core-and-learned-"
         "clauses\""
      << ",\"core_semantics\":\"status-20-negated-failed-assumptions-exact-"
         "clause-no-projection\""
      << ",\"target_or_reveal_consumed\":false"
      << ",\"scientific_timeout\":null"
      << ",\"block_schedule\":[128,64,32,16,8,4,2,1]"
      << ",\"peak_rss_bytes\":" << peak_rss_bytes() << "}\n";
  return out.str();
}

std::string render_query(const QueryRecord &record, int active_width_after,
                         bool accepted) {
  std::ostringstream out;
  out << "{\"schema\":\"" << kQuerySchema
      << "\",\"query_ordinal\":" << record.ordinal << ",\"phase\":\""
      << record.phase << "\",\"block_size\":";
  if (record.block_size < 0)
    out << "null";
  else
    out << record.block_size;
  out << ",\"attempted_drop_mask_hex\":\""
      << mask_hex(record.attempted_drop) << "\",\"query_mask_hex\":\""
      << mask_hex(record.query) << "\",\"query_width\":"
      << record.query_width << ",\"status\":" << record.status
      << ",\"result_core_mask_hex\":\"" << mask_hex(record.result_core)
      << "\",\"result_core_width\":" << record.result_core_width
      << ",\"active_width_after\":" << active_width_after
      << ",\"accepted\":" << (accepted ? "true" : "false")
      << ",\"scheduler_generation\":" << record.scheduler_generation
      << ",\"scheduler_local_epoch\":" << record.scheduler_local_epoch
      << ",\"scheduler_order_sha256\":\""
      << record.scheduler_order_sha256
      << "\",\"scheduler_reload_status\":\""
      << record.scheduler_reload_status << "\""
      << ",\"delta_conflicts\":" << record.delta.conflicts
      << ",\"delta_decisions\":" << record.delta.decisions
      << ",\"delta_propagations\":" << record.delta.propagations
      << ",\"cumulative_conflicts\":" << record.cumulative.conflicts
      << ",\"cumulative_decisions\":" << record.cumulative.decisions
      << ",\"cumulative_propagations\":" << record.cumulative.propagations
      << ",\"wall_microseconds\":" << record.wall_microseconds
      << ",\"peak_rss_bytes\":" << peak_rss_bytes()
      << ",\"key_model_hex\":";
  if (record.status == 10)
    out << '"' << record.key_model_hex << '"';
  else
    out << "null";
  out << "}\n";
  return out.str();
}

std::string render_footer(const Snapshot &cumulative, int initial_width,
                          int final_width, int query_count,
                          const Counts &counts,
                          const std::string &terminal_reason) {
  if (query_count != counts.sat + counts.unsat + counts.unknown)
    throw std::runtime_error("query status accounting differs");
  std::ostringstream out;
  out << "{\"schema\":\"" << kFooterSchema
      << "\",\"initial_width\":" << initial_width
      << ",\"final_width\":" << final_width
      << ",\"free_bits\":" << kKeyBits - final_width
      << ",\"query_count\":" << query_count << ",\"sat_count\":"
      << counts.sat << ",\"unsat_count\":" << counts.unsat
      << ",\"unknown_count\":" << counts.unknown
      << ",\"accepted_shrink_count\":" << counts.accepted_shrink
      << ",\"terminal_reason\":\"" << terminal_reason
      << "\",\"total_conflicts\":" << cumulative.conflicts
      << ",\"total_decisions\":" << cumulative.decisions
      << ",\"total_propagations\":" << cumulative.propagations
      << ",\"peak_rss_bytes\":" << peak_rss_bytes() << "}\n";
  return out.str();
}

class QueryEngine final {
public:
  QueryEngine(CaDiCaL::Solver &solver, const Arguments &arguments,
              const OrderFile &feed_order,
              const std::array<int, kKeyBits> &candidate_literal,
              const Snapshot &baseline)
      : solver_(solver), arguments_(arguments), feed_order_(feed_order),
        candidate_literal_(candidate_literal), baseline_(baseline),
        last_(baseline) {}

  bool can_query() const { return query_count_ < arguments_.query_limit; }

  QueryRecord solve(const std::string &phase, int block_size,
                    const Mask &active_before, const Mask &attempted_drop,
                    const OrderSnapshot &scheduler) {
    if (!can_query())
      throw std::runtime_error("query limit would be exceeded");
    const bool core_feed = phase == "core_feed";
    const bool chunk_deletion = phase == "chunk_deletion";
    if (!core_feed && !chunk_deletion)
      throw std::runtime_error("query phase differs");
    if (core_feed) {
      if (block_size != -1 || mask_width(attempted_drop) != 0)
        throw std::runtime_error("core-feed query metadata differs");
    } else if (std::find(kBlockSchedule.begin(), kBlockSchedule.end(),
                         block_size) == kBlockSchedule.end() ||
               !mask_width(attempted_drop) ||
               !mask_is_subset(attempted_drop, active_before)) {
      throw std::runtime_error("chunk-deletion query metadata differs");
    }

    QueryRecord record;
    record.ordinal = query_count_;
    record.phase = phase;
    record.block_size = block_size;
    record.attempted_drop = attempted_drop;
    record.active_before = active_before;
    record.query = mask_difference(active_before, attempted_drop);
    record.query_width = mask_width(record.query);
    record.scheduler_order_sha256 = scheduler.sha256;
    record.scheduler_generation = scheduler.selector_generation;
    record.scheduler_local_epoch = scheduler.local_epoch;
    record.scheduler_reload_status = scheduler.reload_status;
    if (record.query_width + mask_width(attempted_drop) !=
        mask_width(active_before))
      throw std::runtime_error("query mask partition differs");

    const auto started = std::chrono::steady_clock::now();
    const Snapshot before = snapshot(solver_);
    if (!same_snapshot(before, last_))
      throw std::runtime_error("solver statistics changed between queries");

    std::vector<std::pair<int, int>> assumptions;
    assumptions.reserve(static_cast<size_t>(record.query_width));
    for (const int variable : feed_order_.variables) {
      if (mask_test(record.query, variable)) {
        const int literal =
            candidate_literal_[static_cast<size_t>(variable - 1)];
        solver_.assume(literal);
        assumptions.emplace_back(variable, literal);
      }
    }
    if (assumptions.size() != static_cast<size_t>(record.query_width))
      throw std::runtime_error("ordered query width differs");
    if (!solver_.limit("conflicts", arguments_.conflict_limit))
      throw std::runtime_error("CaDiCaL rejected conflict limit");
    record.status = solver_.solve();
    if (record.status != 0 && record.status != 10 && record.status != 20)
      throw std::runtime_error("CaDiCaL returned an invalid status");

    const Snapshot after = snapshot(solver_);
    record.delta = subtract_snapshot(after, before);
    record.cumulative = subtract_snapshot(after, baseline_);
    if (record.status == 0 &&
        record.delta.conflicts < arguments_.conflict_limit)
      throw std::runtime_error("CaDiCaL stopped before the conflict limit");

    if (record.status == 20) {
      for (const auto &assumption : assumptions) {
        if (solver_.failed(assumption.second))
          mask_set(record.result_core, assumption.first);
      }
      record.result_core_width = mask_width(record.result_core);
      if (!record.result_core_width)
        throw std::runtime_error(
            "formula proved UNSAT independently of query assumptions");
      if (!mask_is_subset(record.result_core, record.query) ||
          record.result_core_width > record.query_width)
        throw std::runtime_error("failed-assumption core mask differs");
      ++counts_.unsat;
    } else if (record.status == 10) {
      record.result_core_width = 0;
      record.key_model_hex =
          key_model_hex(solver_, record.query, candidate_literal_);
      ++counts_.sat;
    } else {
      record.result_core_width = 0;
      ++counts_.unknown;
    }

    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - started);
    if (elapsed.count() < 0)
      throw std::runtime_error("query wall clock moved backwards");
    record.wall_microseconds = elapsed.count();
    last_ = after;
    ++query_count_;
    return record;
  }

  void emit(const QueryRecord &record, const Mask &active_after,
            bool accepted) {
    if (record.ordinal != emitted_count_)
      throw std::runtime_error("query emission order differs");
    const int before_width = mask_width(record.active_before);
    const int after_width = mask_width(active_after);
    const bool actually_shrank = after_width < before_width;
    if (accepted != actually_shrank)
      throw std::runtime_error("accepted shrink accounting differs");
    if (accepted && record.status != 20)
      throw std::runtime_error("non-UNSAT query accepted a shrink");
    if (record.status == 20) {
      if (active_after != record.result_core)
        throw std::runtime_error("active mask differs from returned core");
    } else if (active_after != record.active_before) {
      throw std::runtime_error("non-UNSAT query changed the active mask");
    }
    if (accepted)
      ++counts_.accepted_shrink;
    write_all(STDOUT_FILENO, render_query(record, after_width, accepted));
    ++emitted_count_;
    wait_at_safe_boundary();
  }

  Snapshot cumulative() {
    const Snapshot current = snapshot(solver_);
    if (!same_snapshot(current, last_))
      throw std::runtime_error("solver statistics changed after final query");
    return subtract_snapshot(current, baseline_);
  }

  int query_count() const { return query_count_; }
  const Counts &counts() const { return counts_; }

private:
  void wait_at_safe_boundary() const {
    if (arguments_.boundary_control_fd < 0)
      return;
    char command = 0;
    for (;;) {
      const ssize_t result =
          ::read(arguments_.boundary_control_fd, &command, sizeof(command));
      if (result < 0 && errno == EINTR)
        continue;
      if (result < 0)
        throw std::runtime_error(std::string("boundary control read failed: ") +
                                 std::strerror(errno));
      if (!result)
        throw std::runtime_error("boundary control closed before continuation");
      break;
    }
    if (command != 'c')
      throw std::runtime_error("boundary control command differs");
  }

  CaDiCaL::Solver &solver_;
  const Arguments &arguments_;
  const OrderFile &feed_order_;
  const std::array<int, kKeyBits> &candidate_literal_;
  Snapshot baseline_{};
  Snapshot last_{};
  int query_count_ = 0;
  int emitted_count_ = 0;
  Counts counts_{};
};

enum class FeedOutcome { FIXED_POINT, SAT_RECOVERY, UNKNOWN, QUERY_LIMIT };

FeedOutcome core_feed(QueryEngine &engine, LiveOrder &live_order,
                      Mask &active) {
  const Mask no_drop{};
  for (;;) {
    if (!engine.can_query())
      return FeedOutcome::QUERY_LIMIT;
    const OrderSnapshot scheduler = live_order.refresh();
    QueryRecord record =
        engine.solve("core_feed", -1, active, no_drop, scheduler);
    bool accepted = false;
    if (record.status == 20) {
      if (!mask_is_subset(record.result_core, active))
        throw std::runtime_error("core feed returned an inconsistent mask");
      accepted = record.result_core_width < mask_width(active);
      active = record.result_core;
    }
    engine.emit(record, active, accepted);
    if (record.status == 10)
      return FeedOutcome::SAT_RECOVERY;
    if (record.status == 0)
      return FeedOutcome::UNKNOWN;
    if (!accepted)
      return FeedOutcome::FIXED_POINT;
  }
}

Mask next_dynamic_chunk(const Mask &active, const Mask &scheduled,
                        const OrderSnapshot &order, int block_size) {
  Mask result{};
  int selected = 0;
  for (const int variable : order.variables) {
    if (mask_test(active, variable) && !mask_test(scheduled, variable)) {
      mask_set(result, variable);
      if (++selected == block_size)
        break;
    }
  }
  return result;
}

std::string distill(QueryEngine &engine, LiveOrder &live_order, Mask &active) {
  FeedOutcome feed = core_feed(engine, live_order, active);
  if (feed == FeedOutcome::SAT_RECOVERY)
    return "sat_recovery";
  if (feed == FeedOutcome::UNKNOWN)
    return "core_feed_unknown";
  if (feed == FeedOutcome::QUERY_LIMIT)
    return "query_limit_reached";

  for (const int block_size : kBlockSchedule) {
    Mask scheduled{};
    for (;;) {
      if (!engine.can_query())
        return "query_limit_reached";
      const OrderSnapshot scheduler = live_order.refresh();
      const Mask attempted_drop =
          next_dynamic_chunk(active, scheduled, scheduler, block_size);
      if (!mask_width(attempted_drop))
        break;
      mask_union(scheduled, attempted_drop);

      QueryRecord record = engine.solve("chunk_deletion", block_size, active,
                                        attempted_drop, scheduler);
      if (record.status == 20) {
        if (record.result_core_width >= mask_width(active))
          throw std::runtime_error(
              "accepted deletion did not shrink active mask");
        active = record.result_core;
        engine.emit(record, active, true);
        feed = core_feed(engine, live_order, active);
        if (feed == FeedOutcome::SAT_RECOVERY)
          return "sat_recovery";
        if (feed == FeedOutcome::UNKNOWN)
          return "core_feed_unknown";
        if (feed == FeedOutcome::QUERY_LIMIT)
          return "query_limit_reached";
      } else {
        engine.emit(record, active, false);
        if (record.status == 10)
          return "sat_recovery";
      }
    }
  }
  return "hierarchical_deletion_complete";
}

} // namespace

int main(int argc, char **argv) {
  try {
    if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR)
      throw std::runtime_error("cannot ignore SIGPIPE");
    const Arguments arguments = parse_arguments(argc, argv);
    verify_sha256();
    if (std::string(CaDiCaL::Solver::version()) != kRequiredVersion)
      throw std::runtime_error("CaDiCaL runtime must be exactly 3.0.0");
    const OrderFile feed_order = read_static_order(arguments.feed_order_path);
    LiveOrder live_order(arguments.live_order_path,
                         arguments.order_metadata_path);
    const std::array<int, kKeyBits> literals =
        candidate_literals(arguments.candidate_hex);
    Mask active = parse_initial_mask_hex(arguments.initial_mask_hex);
    const int initial_width = mask_width(active);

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
              render_header(arguments, feed_order, live_order.initial(),
                            variables, initial_width));
    QueryEngine engine(solver, arguments, feed_order, literals, baseline);
    const std::string terminal_reason =
        distill(engine, live_order, active);
    const int final_width = mask_width(active);
    if (final_width <= 0 || final_width > initial_width)
      throw std::runtime_error("final active width differs");
    const Snapshot cumulative = engine.cumulative();
    write_all(STDOUT_FILENO,
              render_footer(cumulative, initial_width, final_width,
                            engine.query_count(), engine.counts(),
                            terminal_reason));
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "cadical_live_adaptive_core_shrinker: " << error.what()
              << '\n';
    return 1;
  }
}
