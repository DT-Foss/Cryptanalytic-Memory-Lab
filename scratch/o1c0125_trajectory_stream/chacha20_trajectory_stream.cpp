#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

constexpr std::array<uint8_t, 8> kMagic{'O', '1', 'C', 'T', 'R', 'J', '1', 0};
constexpr uint16_t kVersion = 1;
constexpr uint16_t kHeaderBytes = 64;
constexpr uint16_t kRounds = 20;
constexpr uint32_t kFlags = 0x1f;
constexpr uint32_t kRngId = 1;
constexpr uint64_t kDefaultSeed = UINT64_C(0x4f31432d30313235);
constexpr uint64_t kUnboundedCount = std::numeric_limits<uint64_t>::max();
constexpr uint64_t kMaximumBufferedBytes = UINT64_C(512) << 20;

enum class Granularity : uint8_t { QUARTER = 1, DOUBLE_ROUND = 2 };
enum class Encoding : uint8_t { STATE = 0, XOR_DELTA = 1 };

struct Options {
  uint64_t count = 1024;
  uint64_t first_index = 0;
  uint64_t seed = kDefaultSeed;
  uint32_t threads = 0;
  uint32_t ring_slots = 0;
  uint32_t batch_records = 64;
  Granularity granularity = Granularity::DOUBLE_ROUND;
  Encoding encoding = Encoding::XOR_DELTA;
  bool quiet = false;
  bool self_test = false;
  bool describe = false;
};

uint32_t record_bytes(Granularity granularity);

uint64_t parse_u64(std::string_view text, const char *name) {
  if (text.empty() || text.front() == '-')
    throw std::runtime_error(std::string(name) + " is invalid");
  const std::string owned(text);
  char *end = nullptr;
  errno = 0;
  const unsigned long long value = std::strtoull(owned.c_str(), &end, 0);
  if (errno || !end || *end)
    throw std::runtime_error(std::string(name) + " is invalid");
  return static_cast<uint64_t>(value);
}

uint32_t parse_u32(std::string_view text, const char *name, uint32_t minimum,
                   uint32_t maximum) {
  const uint64_t value = parse_u64(text, name);
  if (value < minimum || value > maximum)
    throw std::runtime_error(std::string(name) + " is outside its range");
  return static_cast<uint32_t>(value);
}

void print_help() {
  std::cout
      << "usage: chacha20_trajectory_stream [OPTIONS] > trajectories.bin\n\n"
         "  --count N             records; 0 streams until the pipe closes\n"
         "  --first-index N       first deterministic sample index\n"
         "  --seed N              uint64 seed (decimal or 0x...)\n"
         "  --threads N           worker count (default: hardware, capped at 64)\n"
         "  --ring-slots N        bounded ordered batch slots\n"
         "  --batch-records N     records produced per slot\n"
         "  --granularity double|quarter\n"
         "  --encoding delta|state\n"
         "  --quiet               suppress completion statistics on stderr\n"
         "  --describe            print format JSON, then exit\n"
         "  --self-test           run RFC 8439 vectors, then exit\n";
}

Options parse_options(int argc, char **argv) {
  Options result;
  bool threads_seen = false;
  bool ring_seen = false;
  for (int index = 1; index < argc; ++index) {
    const std::string argument = argv[index];
    if (argument == "--help") {
      print_help();
      std::exit(0);
    }
    if (argument == "--quiet") {
      result.quiet = true;
      continue;
    }
    if (argument == "--self-test") {
      result.self_test = true;
      continue;
    }
    if (argument == "--describe") {
      result.describe = true;
      continue;
    }
    if (index + 1 >= argc)
      throw std::runtime_error("missing value for " + argument);
    const std::string value = argv[++index];
    if (argument == "--count") {
      result.count = parse_u64(value, "count");
    } else if (argument == "--first-index") {
      result.first_index = parse_u64(value, "first-index");
    } else if (argument == "--seed") {
      result.seed = parse_u64(value, "seed");
    } else if (argument == "--threads") {
      result.threads = parse_u32(value, "threads", 1, 64);
      threads_seen = true;
    } else if (argument == "--ring-slots") {
      result.ring_slots = parse_u32(value, "ring-slots", 1, 4096);
      ring_seen = true;
    } else if (argument == "--batch-records") {
      result.batch_records = parse_u32(value, "batch-records", 1, 65536);
    } else if (argument == "--granularity") {
      if (value == "double")
        result.granularity = Granularity::DOUBLE_ROUND;
      else if (value == "quarter")
        result.granularity = Granularity::QUARTER;
      else
        throw std::runtime_error("granularity must be double or quarter");
    } else if (argument == "--encoding") {
      if (value == "delta")
        result.encoding = Encoding::XOR_DELTA;
      else if (value == "state")
        result.encoding = Encoding::STATE;
      else
        throw std::runtime_error("encoding must be delta or state");
    } else {
      throw std::runtime_error("unknown argument " + argument);
    }
  }
  if (result.self_test && result.describe)
    throw std::runtime_error("--self-test and --describe are mutually exclusive");
  if (!threads_seen) {
    const unsigned hardware = std::thread::hardware_concurrency();
    result.threads = std::max(1U, std::min(64U, hardware ? hardware : 1U));
  }
  if (!ring_seen)
    result.ring_slots = std::max(2U, result.threads * 2U);
  if (result.count &&
      result.first_index > std::numeric_limits<uint64_t>::max() -
                               (result.count - 1))
    throw std::runtime_error("finite sample index range wraps uint64");
  if (result.count &&
      result.count >
          (std::numeric_limits<uint64_t>::max() - kHeaderBytes) /
              record_bytes(result.granularity))
    throw std::runtime_error("finite output byte count wraps uint64");
  return result;
}

uint32_t rotl32(uint32_t value, unsigned distance) {
  return (value << distance) | (value >> (32U - distance));
}

void quarter_round(std::array<uint32_t, 16> &state, int a, int b, int c,
                   int d) {
  state[a] += state[b];
  state[d] = rotl32(state[d] ^ state[a], 16);
  state[c] += state[d];
  state[b] = rotl32(state[b] ^ state[c], 12);
  state[a] += state[b];
  state[d] = rotl32(state[d] ^ state[a], 8);
  state[c] += state[d];
  state[b] = rotl32(state[b] ^ state[c], 7);
}

void column_round(std::array<uint32_t, 16> &state) {
  quarter_round(state, 0, 4, 8, 12);
  quarter_round(state, 1, 5, 9, 13);
  quarter_round(state, 2, 6, 10, 14);
  quarter_round(state, 3, 7, 11, 15);
}

void diagonal_round(std::array<uint32_t, 16> &state) {
  quarter_round(state, 0, 5, 10, 15);
  quarter_round(state, 1, 6, 11, 12);
  quarter_round(state, 2, 7, 8, 13);
  quarter_round(state, 3, 4, 9, 14);
}

uint64_t splitmix64(uint64_t value) {
  value += UINT64_C(0x9e3779b97f4a7c15);
  value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
  return value ^ (value >> 31);
}

uint32_t sample_word(uint64_t seed, uint64_t index, uint32_t lane) {
  const uint64_t indexed =
      splitmix64(index ^ UINT64_C(0xd1b54a32d192ed03));
  const uint64_t domain =
      UINT64_C(0x94d049bb133111eb) * (static_cast<uint64_t>(lane) + 1);
  const uint64_t mixed = splitmix64(seed ^ indexed ^ domain);
  return static_cast<uint32_t>(mixed ^ (mixed >> 32));
}

void store16(uint8_t *destination, uint16_t value) {
  destination[0] = static_cast<uint8_t>(value);
  destination[1] = static_cast<uint8_t>(value >> 8);
}

void store32(uint8_t *destination, uint32_t value) {
  for (unsigned index = 0; index < 4; ++index)
    destination[index] = static_cast<uint8_t>(value >> (8U * index));
}

void store64(uint8_t *destination, uint64_t value) {
  for (unsigned index = 0; index < 8; ++index)
    destination[index] = static_cast<uint8_t>(value >> (8U * index));
}

uint32_t load32(const uint8_t *source) {
  uint32_t result = 0;
  for (unsigned index = 0; index < 4; ++index)
    result |= static_cast<uint32_t>(source[index]) << (8U * index);
  return result;
}

void store_state(uint8_t *destination,
                 const std::array<uint32_t, 16> &state) {
  for (size_t index = 0; index < state.size(); ++index)
    store32(destination + index * 4, state[index]);
}

uint32_t checkpoint_count(Granularity granularity) {
  return granularity == Granularity::QUARTER ? 80U : 10U;
}

uint32_t record_bytes(Granularity granularity) {
  return 184U + checkpoint_count(granularity) * 64U;
}

std::array<uint32_t, 16> initial_state(const std::array<uint32_t, 8> &key,
                                       uint32_t counter,
                                       const std::array<uint32_t, 3> &nonce) {
  return {UINT32_C(0x61707865), UINT32_C(0x3320646e),
          UINT32_C(0x79622d32), UINT32_C(0x6b206574),
          key[0],               key[1],
          key[2],               key[3],
          key[4],               key[5],
          key[6],               key[7],
          counter,              nonce[0],
          nonce[1],             nonce[2]};
}

void emit_checkpoint(uint8_t *destination,
                     const std::array<uint32_t, 16> &state,
                     std::array<uint32_t, 16> &previous, Encoding encoding) {
  if (encoding == Encoding::STATE) {
    store_state(destination, state);
  } else {
    for (size_t index = 0; index < state.size(); ++index)
      store32(destination + index * 4, state[index] ^ previous[index]);
  }
  previous = state;
}

void fill_record(uint8_t *destination, uint64_t sample_index, uint64_t seed,
                 Granularity granularity, Encoding encoding) {
  std::array<uint32_t, 8> key{};
  for (uint32_t lane = 0; lane < key.size(); ++lane)
    key[lane] = sample_word(seed, sample_index, lane);
  const uint32_t counter = sample_word(seed, sample_index, 8);
  std::array<uint32_t, 3> nonce{};
  for (uint32_t lane = 0; lane < nonce.size(); ++lane)
    nonce[lane] = sample_word(seed, sample_index, 9 + lane);

  store64(destination, sample_index);
  for (size_t index = 0; index < key.size(); ++index)
    store32(destination + 8 + index * 4, key[index]);
  for (size_t index = 0; index < nonce.size(); ++index)
    store32(destination + 40 + index * 4, nonce[index]);
  store32(destination + 52, counter);

  const std::array<uint32_t, 16> initial =
      initial_state(key, counter, nonce);
  std::array<uint32_t, 16> state = initial;
  std::array<uint32_t, 16> previous = initial;
  store_state(destination + 56, initial);
  uint8_t *cursor = destination + 120;

  for (int double_round = 0; double_round < 10; ++double_round) {
    if (granularity == Granularity::QUARTER) {
      constexpr std::array<std::array<int, 4>, 8> schedule{{
          {{0, 4, 8, 12}}, {{1, 5, 9, 13}}, {{2, 6, 10, 14}},
          {{3, 7, 11, 15}}, {{0, 5, 10, 15}}, {{1, 6, 11, 12}},
          {{2, 7, 8, 13}}, {{3, 4, 9, 14}},
      }};
      for (const auto &indices : schedule) {
        quarter_round(state, indices[0], indices[1], indices[2], indices[3]);
        emit_checkpoint(cursor, state, previous, encoding);
        cursor += 64;
      }
    } else {
      column_round(state);
      diagonal_round(state);
      emit_checkpoint(cursor, state, previous, encoding);
      cursor += 64;
    }
  }
  std::array<uint32_t, 16> feedforward{};
  for (size_t index = 0; index < state.size(); ++index)
    feedforward[index] = state[index] + initial[index];
  store_state(cursor, feedforward);
  cursor += 64;
  if (static_cast<uint32_t>(cursor - destination) != record_bytes(granularity))
    throw std::runtime_error("internal record size differs");
}

std::array<uint8_t, kHeaderBytes> make_header(const Options &options) {
  std::array<uint8_t, kHeaderBytes> header{};
  std::copy(kMagic.begin(), kMagic.end(), header.begin());
  store16(header.data() + 8, kVersion);
  store16(header.data() + 10, kHeaderBytes);
  store16(header.data() + 12, kRounds);
  header[14] = static_cast<uint8_t>(options.granularity);
  header[15] = static_cast<uint8_t>(options.encoding);
  store32(header.data() + 16, checkpoint_count(options.granularity));
  store32(header.data() + 20, record_bytes(options.granularity));
  store32(header.data() + 24, kFlags);
  store32(header.data() + 28, 0);
  store64(header.data() + 32, options.seed);
  store64(header.data() + 40, options.first_index);
  store64(header.data() + 48, options.count ? options.count : kUnboundedCount);
  store32(header.data() + 56, kRngId);
  store32(header.data() + 60, 0);
  return header;
}

bool write_all(int descriptor, const uint8_t *data, size_t size,
               bool allow_broken_pipe) {
  size_t offset = 0;
  while (offset < size) {
    const ssize_t written =
        ::write(descriptor, data + offset, size - offset);
    if (written < 0) {
      if (errno == EINTR)
        continue;
      if (allow_broken_pipe && errno == EPIPE)
        return false;
      throw std::runtime_error(std::string("stdout write failed: ") +
                               std::strerror(errno));
    }
    if (!written)
      throw std::runtime_error("stdout write made no progress");
    offset += static_cast<size_t>(written);
  }
  return true;
}

struct RingSlot {
  explicit RingSlot(uint64_t initial_expected) : expected(initial_expected) {}
  std::mutex mutex;
  std::condition_variable condition;
  uint64_t expected;
  bool ready = false;
  uint32_t records = 0;
  std::vector<uint8_t> data;
};

struct Pipeline {
  explicit Pipeline(const Options &value)
      : options(value), bytes_per_record(record_bytes(value.granularity)),
        finite_batches(value.count
                           ? 1 + (value.count - 1) / value.batch_records
                           : kUnboundedCount) {
    slots.reserve(options.ring_slots);
    for (uint32_t index = 0; index < options.ring_slots; ++index)
      slots.push_back(std::make_unique<RingSlot>(index));
  }

  void notify_all() {
    for (const auto &slot : slots)
      slot->condition.notify_all();
  }

  void fail(std::exception_ptr exception) {
    {
      std::lock_guard<std::mutex> lock(error_mutex);
      if (!error)
        error = exception;
    }
    stop.store(true, std::memory_order_release);
    notify_all();
  }

  void worker() {
    try {
      while (!stop.load(std::memory_order_acquire)) {
        const uint64_t batch = next_batch.fetch_add(1, std::memory_order_relaxed);
        if (options.count && batch >= finite_batches)
          return;
        if (batch > std::numeric_limits<uint64_t>::max() /
                        options.batch_records)
          throw std::runtime_error("unbounded batch index wraps uint64");
        const uint64_t offset = batch * options.batch_records;
        if (offset > std::numeric_limits<uint64_t>::max() - options.first_index)
          throw std::runtime_error("unbounded sample index wraps uint64");
        uint32_t records = options.batch_records;
        if (options.count)
          records = static_cast<uint32_t>(
              std::min<uint64_t>(records, options.count - offset));
        std::vector<uint8_t> payload(
            static_cast<size_t>(records) * bytes_per_record);
        for (uint32_t record = 0; record < records; ++record)
          fill_record(payload.data() +
                          static_cast<size_t>(record) * bytes_per_record,
                      options.first_index + offset + record, options.seed,
                      options.granularity, options.encoding);

        RingSlot &slot = *slots[batch % slots.size()];
        std::unique_lock<std::mutex> lock(slot.mutex);
        slot.condition.wait(lock, [&] {
          return stop.load(std::memory_order_acquire) ||
                 (!slot.ready && slot.expected == batch);
        });
        if (stop.load(std::memory_order_acquire))
          return;
        slot.data = std::move(payload);
        slot.records = records;
        slot.ready = true;
        lock.unlock();
        slot.condition.notify_all();
      }
    } catch (...) {
      fail(std::current_exception());
    }
  }

  void run() {
    // Every worker can hold one batch while waiting for its ordered slot, and
    // every slot can simultaneously hold one completed batch.
    const uint64_t maximum_buffered_bytes =
        (static_cast<uint64_t>(options.ring_slots) + options.threads) *
        options.batch_records * bytes_per_record;
    if (maximum_buffered_bytes > kMaximumBufferedBytes)
      throw std::runtime_error("configured pipeline buffers exceed 512 MiB");
    const auto header = make_header(options);
    if (!write_all(STDOUT_FILENO, header.data(), header.size(), false))
      throw std::runtime_error("header write unexpectedly stopped");
    bytes_written = header.size();

    std::vector<std::thread> workers;
    workers.reserve(options.threads);
    for (uint32_t index = 0; index < options.threads; ++index)
      workers.emplace_back([this] { worker(); });

    uint64_t batch = 0;
    try {
      while (!options.count || batch < finite_batches) {
        RingSlot &slot = *slots[batch % slots.size()];
        std::unique_lock<std::mutex> lock(slot.mutex);
        slot.condition.wait(lock, [&] {
          return stop.load(std::memory_order_acquire) ||
                 (slot.ready && slot.expected == batch);
        });
        if (stop.load(std::memory_order_acquire))
          break;
        const bool written =
            write_all(STDOUT_FILENO, slot.data.data(), slot.data.size(),
                      options.count == 0);
        if (!written) {
          broken_pipe = true;
          stop.store(true, std::memory_order_release);
          lock.unlock();
          notify_all();
          break;
        }
        bytes_written += slot.data.size();
        records_written += slot.records;
        slot.data.clear();
        slot.records = 0;
        slot.ready = false;
        if (slot.expected > std::numeric_limits<uint64_t>::max() -
                                options.ring_slots)
          throw std::runtime_error("ring sequence wraps uint64");
        slot.expected += options.ring_slots;
        lock.unlock();
        slot.condition.notify_all();
        ++batch;
      }
    } catch (...) {
      fail(std::current_exception());
    }
    stop.store(true, std::memory_order_release);
    notify_all();
    for (std::thread &worker_thread : workers)
      worker_thread.join();
    if (error)
      std::rethrow_exception(error);
    if (options.count && records_written != options.count)
      throw std::runtime_error("finite pipeline wrote the wrong record count");
  }

  Options options;
  uint32_t bytes_per_record;
  uint64_t finite_batches;
  std::vector<std::unique_ptr<RingSlot>> slots;
  std::atomic<uint64_t> next_batch{0};
  std::atomic<bool> stop{false};
  std::mutex error_mutex;
  std::exception_ptr error;
  uint64_t records_written = 0;
  uint64_t bytes_written = 0;
  bool broken_pipe = false;
};

std::string bytes_hex(const std::array<uint8_t, 64> &bytes) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (const uint8_t byte : bytes)
    out << std::setw(2) << static_cast<unsigned>(byte);
  return out.str();
}

std::array<uint8_t, 64>
block_output(const std::array<uint32_t, 8> &key, uint32_t counter,
             const std::array<uint32_t, 3> &nonce) {
  const auto initial = initial_state(key, counter, nonce);
  auto state = initial;
  for (int round = 0; round < 10; ++round) {
    column_round(state);
    diagonal_round(state);
  }
  std::array<uint8_t, 64> output{};
  for (size_t index = 0; index < state.size(); ++index)
    store32(output.data() + index * 4, state[index] + initial[index]);
  return output;
}

void self_test() {
  std::array<uint32_t, 16> quarter{};
  quarter[0] = UINT32_C(0x11111111);
  quarter[1] = UINT32_C(0x01020304);
  quarter[2] = UINT32_C(0x9b8d6f43);
  quarter[3] = UINT32_C(0x01234567);
  quarter_round(quarter, 0, 1, 2, 3);
  if (quarter[0] != UINT32_C(0xea2a92f4) ||
      quarter[1] != UINT32_C(0xcb1cf8ce) ||
      quarter[2] != UINT32_C(0x4581472e) ||
      quarter[3] != UINT32_C(0x5881c4bb))
    throw std::runtime_error("RFC 8439 quarter-round vector failed");

  std::array<uint32_t, 8> key{};
  for (size_t word = 0; word < key.size(); ++word) {
    std::array<uint8_t, 4> bytes{};
    for (size_t byte = 0; byte < bytes.size(); ++byte)
      bytes[byte] = static_cast<uint8_t>(word * 4 + byte);
    key[word] = load32(bytes.data());
  }
  const std::array<uint32_t, 3> nonce{UINT32_C(0x09000000),
                                      UINT32_C(0x4a000000),
                                      UINT32_C(0x00000000)};
  const auto output = block_output(key, 1, nonce);
  const std::string expected =
      "10f1e7e4d13b5915500fdd1fa32071c4"
      "c7d1f4c733c068030422aa9ac3d46c4e"
      "d2826446079faa0914c2d705d98b02a2"
      "b5129cd1de164eb9cbd083e8a2503c4e";
  if (bytes_hex(output) != expected)
    throw std::runtime_error("RFC 8439 block vector failed");

  std::vector<uint8_t> delta_record(record_bytes(Granularity::DOUBLE_ROUND));
  std::vector<uint8_t> state_record(record_bytes(Granularity::DOUBLE_ROUND));
  fill_record(delta_record.data(), 7, 11, Granularity::DOUBLE_ROUND,
              Encoding::XOR_DELTA);
  fill_record(state_record.data(), 7, 11, Granularity::DOUBLE_ROUND,
              Encoding::STATE);
  std::array<uint32_t, 16> reconstructed{};
  for (size_t word = 0; word < reconstructed.size(); ++word)
    reconstructed[word] = load32(delta_record.data() + 56 + word * 4);
  for (uint32_t checkpoint = 0; checkpoint < 10; ++checkpoint) {
    for (size_t word = 0; word < reconstructed.size(); ++word) {
      reconstructed[word] ^=
          load32(delta_record.data() + 120 + checkpoint * 64 + word * 4);
      const uint32_t expected_word =
          load32(state_record.data() + 120 + checkpoint * 64 + word * 4);
      if (reconstructed[word] != expected_word)
        throw std::runtime_error("delta reconstruction self-test failed");
    }
  }
  std::cout
      << "{\"schema\":\"o1c0125-self-test-v1\","
         "\"rfc8439_quarter_round\":\"PASS\","
         "\"rfc8439_block\":\"PASS\","
         "\"delta_reconstruction\":\"PASS\","
         "\"official_block_hex\":\""
      << expected << "\"}\n";
}

void describe() {
  std::cout
      << "{\"schema\":\"o1c0125-format-description-v1\","
         "\"magic_hex\":\"4f314354524a3100\","
         "\"version\":1,\"header_bytes\":64,\"rounds\":20,"
         "\"record_prefix_bytes\":120,\"final_feedforward_bytes\":64,"
         "\"double_checkpoints\":10,\"double_record_bytes\":824,"
         "\"quarter_checkpoints\":80,\"quarter_record_bytes\":5304,"
         "\"word_encoding\":\"little-endian uint32\","
         "\"count_zero\":\"unbounded until downstream pipe closes\"}\n";
}

const char *granularity_name(Granularity granularity) {
  return granularity == Granularity::QUARTER ? "quarter" : "double";
}

const char *encoding_name(Encoding encoding) {
  return encoding == Encoding::XOR_DELTA ? "delta" : "state";
}

} // namespace

int main(int argc, char **argv) {
  try {
    std::signal(SIGPIPE, SIG_IGN);
    const Options options = parse_options(argc, argv);
    if (options.self_test) {
      self_test();
      return 0;
    }
    if (options.describe) {
      describe();
      return 0;
    }
    const auto started = std::chrono::steady_clock::now();
    Pipeline pipeline(options);
    pipeline.run();
    const double seconds = std::chrono::duration<double>(
                               std::chrono::steady_clock::now() - started)
                               .count();
    if (!options.quiet) {
      const double records_per_second =
          seconds > 0.0 ? pipeline.records_written / seconds : 0.0;
      const double mib_per_second =
          seconds > 0.0 ? pipeline.bytes_written / seconds / (1U << 20) : 0.0;
      std::cerr << std::setprecision(9)
                << "{\"schema\":\"o1c0125-stream-stats-v1\","
                   "\"records\":"
                << pipeline.records_written << ",\"bytes\":"
                << pipeline.bytes_written << ",\"seconds\":" << seconds
                << ",\"records_per_second\":" << records_per_second
                << ",\"mib_per_second\":" << mib_per_second
                << ",\"threads\":" << options.threads
                << ",\"ring_slots\":" << options.ring_slots
                << ",\"batch_records\":" << options.batch_records
                << ",\"granularity\":\""
                << granularity_name(options.granularity)
                << "\",\"encoding\":\"" << encoding_name(options.encoding)
                << "\",\"broken_pipe\":"
                << (pipeline.broken_pipe ? "true" : "false") << "}\n";
    }
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "chacha20_trajectory_stream: " << error.what() << '\n';
    return 1;
  }
}
