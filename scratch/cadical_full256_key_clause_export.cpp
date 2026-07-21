#define main cadical_o1_p8_causal_stream_embedded_main
#include "cadical_o1_p8_causal_stream.cpp"
#undef main

#include <limits>
#include <map>

namespace {

constexpr const char *kKeyClauseFooterSchema =
    "o1-256-cadical-key-clause-export-footer-v1";
constexpr const char *kKeyClauseSpoolHeaderSchema =
    "o1-256-key-clause-spool-header-v1";
constexpr const char *kKeyClauseSpoolOccurrenceSchema =
    "o1-256-key-clause-spool-occurrence-v1";
constexpr int64_t kMaximumSpoolBytes = int64_t{512} * 1024 * 1024;

struct ExportArguments {
  Arguments base;
  std::string spool_path;
};

void print_export_help() {
  std::cout
      << "usage: cadical_full256_key_clause_export --cnf PATH --mode internal "
         "--coordinates V1,V2,V3,V4,V5,V6,V7,V8 --conflict-limit 512 "
         "[--seed 0] --key-clause-spool PATH\n\n"
         "Runs the frozen persistent P8 stream and passively spools only "
         "learned clauses already entirely over key variables 1..256.\n";
}

ExportArguments parse_export_arguments(int argc, char **argv) {
  std::vector<char *> filtered;
  filtered.reserve(static_cast<size_t>(argc));
  filtered.push_back(argv[0]);
  std::string spool_path;
  for (int index = 1; index < argc; ++index) {
    if (std::string_view(argv[index]) == "--help") {
      print_export_help();
      std::exit(0);
    }
    if (std::string_view(argv[index]) != "--key-clause-spool") {
      filtered.push_back(argv[index]);
      continue;
    }
    if (!spool_path.empty() || index + 1 >= argc)
      throw std::runtime_error("key-clause spool argument differs");
    spool_path = argv[++index];
    if (spool_path.empty())
      throw std::runtime_error("key-clause spool path is empty");
  }
  Arguments base =
      parse_arguments(static_cast<int>(filtered.size()), filtered.data());
  if (spool_path.empty())
    throw std::runtime_error("missing --key-clause-spool");
  return {std::move(base), std::move(spool_path)};
}

class KeyClauseExportLearner final : public CaDiCaL::Learner {
public:
  KeyClauseExportLearner(int variables, const std::string &spool_path)
      : variables_(variables),
        spool_(spool_path, std::ios::binary | std::ios::trunc) {
    if (variables_ < kKeyBits)
      throw std::runtime_error("key-clause learner variable count differs");
    if (!spool_)
      throw std::runtime_error("cannot open key-clause spool");
    write_spool("{\"schema\":\"" +
                std::string(kKeyClauseSpoolHeaderSchema) +
                "\",\"key_bits\":256}\n");
  }

  bool learning(int size) override {
    if (clause_open_)
      throw std::runtime_error("learned-clause callback overlaps");
    if (size < 0 || size > variables_)
      throw std::runtime_error("learned-clause size differs");
    ++learned_clause_callbacks_;
    clause_open_ = true;
    expected_literals_ = size;
    current_clause_.clear();
    current_clause_.reserve(static_cast<size_t>(size));
    ++accepted_clause_count_;
    return true;
  }

  void learn(int literal) override {
    if (!clause_open_)
      throw std::runtime_error("learned literal arrived without open clause");
    if (literal) {
      const int variable = std::abs(literal);
      if (variable < 1 || variable > variables_)
        throw std::runtime_error("learned literal variable differs");
      if (static_cast<int>(current_clause_.size()) >= expected_literals_)
        throw std::runtime_error("learned clause exceeds declared size");
      current_clause_.push_back(literal);
      ++received_clause_literals_;
      return;
    }
    if (static_cast<int>(current_clause_.size()) != expected_literals_)
      throw std::runtime_error("learned clause literal count differs");
    finalize_clause();
    clause_open_ = false;
    expected_literals_ = 0;
    current_clause_.clear();
  }

  void set_cell_ordinal(int ordinal) {
    if (clause_open_)
      throw std::runtime_error("cell changed during learned-clause callback");
    if (ordinal < 0 || ordinal >= kCells)
      throw std::runtime_error("key-clause cell ordinal differs");
    current_cell_ordinal_ = ordinal;
  }

  void validate_closed() const {
    if (clause_open_)
      throw std::runtime_error("learned-clause callback remains open");
    if (accepted_clause_count_ != learned_clause_callbacks_)
      throw std::runtime_error("learned-clause callback accounting differs");
  }

  void close_spool() {
    validate_closed();
    spool_.flush();
    if (!spool_)
      throw std::runtime_error("key-clause spool flush failed");
    spool_.close();
    if (spool_.fail())
      throw std::runtime_error("key-clause spool close failed");
  }

  std::string render_footer() const {
    validate_closed();
    std::ostringstream out;
    out << "{\"schema\":\"" << kKeyClauseFooterSchema
        << "\",\"learned_clause_callbacks\":"
        << learned_clause_callbacks_
        << ",\"accepted_clause_count\":" << accepted_clause_count_
        << ",\"received_clause_literals\":" << received_clause_literals_
        << ",\"mixed_clause_count\":" << mixed_clause_count_
        << ",\"mixed_key_literal_sum\":" << mixed_key_literal_sum_
        << ",\"mixed_max_key_literals\":" << mixed_max_key_literals_
        << ",\"key_only_occurrence_count\":"
        << key_only_occurrence_count_
        << ",\"spool_bytes\":" << spool_bytes_
        << ",\"first_key_only_cell_ordinal\":";
    if (first_key_only_cell_ordinal_ == kNoOrdinal)
      out << "null";
    else
      out << first_key_only_cell_ordinal_;
    out << ",\"first_key_only_callback_index\":";
    if (first_key_only_callback_index_ == 0)
      out << "null";
    else
      out << first_key_only_callback_index_;
    out << ",\"learned_width_histogram\":[";
    bool first = true;
    for (const auto &[width, count] : learned_width_histogram_) {
      if (!first)
        out << ',';
      first = false;
      out << '[' << width << ',' << count << ']';
    }
    out << "],\"key_literal_count_histogram\":[";
    first = true;
    for (const auto &[count_literals, count] : key_literal_count_histogram_) {
      if (!first)
        out << ',';
      first = false;
      out << '[' << count_literals << ',' << count << ']';
    }
    out << "],\"key_only_width_histogram\":[";
    first = true;
    for (const auto &[width, count] : key_only_width_histogram_) {
      if (!first)
        out << ',';
      first = false;
      out << '[' << width << ',' << count << ']';
    }
    out << "]}\n";
    return out.str();
  }

private:
  static constexpr int kNoOrdinal = std::numeric_limits<int>::min();

  static bool canonical_literal_less(int left, int right) {
    const int left_variable = std::abs(left);
    const int right_variable = std::abs(right);
    if (left_variable != right_variable)
      return left_variable < right_variable;
    return left < right;
  }

  void write_spool(const std::string &record) {
    if (record.size() > static_cast<size_t>(kMaximumSpoolBytes) ||
        spool_bytes_ > kMaximumSpoolBytes -
                           static_cast<int64_t>(record.size()))
      throw std::runtime_error("key-clause spool byte cap exceeded");
    spool_.write(record.data(), static_cast<std::streamsize>(record.size()));
    if (!spool_)
      throw std::runtime_error("key-clause spool write failed");
    spool_bytes_ += static_cast<int64_t>(record.size());
  }

  void write_key_only_occurrence() {
    std::ostringstream out;
    out << "{\"schema\":\"" << kKeyClauseSpoolOccurrenceSchema
        << "\",\"cell_ordinal\":" << current_cell_ordinal_
        << ",\"callback_index\":" << learned_clause_callbacks_
        << ",\"clause\":[";
    for (size_t index = 0; index < current_clause_.size(); ++index) {
      if (index)
        out << ',';
      out << current_clause_[index];
    }
    out << "]}\n";
    write_spool(out.str());
  }

  void finalize_clause() {
    std::sort(current_clause_.begin(), current_clause_.end(),
              canonical_literal_less);
    int key_literals = 0;
    for (size_t index = 0; index < current_clause_.size(); ++index) {
      const int literal = current_clause_[index];
      if (std::abs(literal) <= kKeyBits)
        ++key_literals;
      if (index &&
          std::abs(current_clause_[index - 1]) == std::abs(literal))
        throw std::runtime_error(
            "learned clause contains duplicate or complementary variable");
    }
    ++learned_width_histogram_[static_cast<int>(current_clause_.size())];
    ++key_literal_count_histogram_[key_literals];
    if (key_literals != static_cast<int>(current_clause_.size())) {
      ++mixed_clause_count_;
      mixed_key_literal_sum_ += key_literals;
      mixed_max_key_literals_ = std::max(mixed_max_key_literals_, key_literals);
      return;
    }
    ++key_only_occurrence_count_;
    ++key_only_width_histogram_[static_cast<int>(current_clause_.size())];
    if (first_key_only_callback_index_ == 0) {
      first_key_only_callback_index_ = learned_clause_callbacks_;
      first_key_only_cell_ordinal_ = current_cell_ordinal_;
    }
    write_key_only_occurrence();
  }

  int variables_;
  bool clause_open_ = false;
  int expected_literals_ = 0;
  int current_cell_ordinal_ = kNoOrdinal;
  std::vector<int> current_clause_;
  int64_t learned_clause_callbacks_ = 0;
  int64_t accepted_clause_count_ = 0;
  int64_t received_clause_literals_ = 0;
  int64_t mixed_clause_count_ = 0;
  int64_t mixed_key_literal_sum_ = 0;
  int mixed_max_key_literals_ = 0;
  int64_t key_only_occurrence_count_ = 0;
  int64_t first_key_only_callback_index_ = 0;
  int first_key_only_cell_ordinal_ = kNoOrdinal;
  int64_t spool_bytes_ = 0;
  std::ofstream spool_;
  std::map<int, int64_t> learned_width_histogram_;
  std::map<int, int64_t> key_literal_count_histogram_;
  std::map<int, int64_t> key_only_width_histogram_;
};

} // namespace

int main(int argc, char **argv) {
  try {
    const ExportArguments export_arguments = parse_export_arguments(argc, argv);
    const Arguments &arguments = export_arguments.base;
    if (arguments.mode != Mode::INTERNAL)
      throw std::runtime_error("key-clause export requires internal mode");
    if (std::string(CaDiCaL::Solver::version()) != kRequiredVersion)
      throw std::runtime_error("CaDiCaL runtime must be exactly 3.0.0");

    // Keep the callback alive until after the solver is destroyed on every path.
    std::unique_ptr<KeyClauseExportLearner> learner;
    CaDiCaL::Solver solver;
    configure_solver(solver, arguments);
    int variables = 0;
    if (const char *error =
            solver.read_dimacs(arguments.cnf_path.c_str(), variables, 2))
      throw std::runtime_error(std::string("DIMACS read failed: ") + error);
    if (variables < kKeyBits || variables > kMaximumVariables)
      throw std::runtime_error("DIMACS variable count differs");

    learner = std::make_unique<KeyClauseExportLearner>(
        variables, export_arguments.spool_path);
    const int propagation_status = solver.propagate();
    if (propagation_status != 0)
      throw std::runtime_error("root propagation reached terminal status");
    const Snapshot baseline = snapshot(solver);

    write_all(STDOUT_FILENO, render_header(arguments, variables));
    solver.connect_learner(learner.get());
    for (int ordinal = 0; ordinal < kCells; ++ordinal) {
      learner->set_cell_ordinal(ordinal);
      const int mask = ordinal ^ (ordinal >> 1);
      run_cell(solver, arguments, baseline, ordinal, mask);
    }
    solver.disconnect_learner();
    learner->close_spool();
    write_all(STDOUT_FILENO, learner->render_footer());
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "cadical_full256_key_clause_export: " << error.what() << '\n';
    return 1;
  }
}
