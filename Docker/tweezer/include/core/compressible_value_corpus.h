#ifndef YCSB_C_COMPRESSIBLE_VALUE_CORPUS_H_
#define YCSB_C_COMPRESSIBLE_VALUE_CORPUS_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace ycsbc {
namespace value_generator {

// Match RocksDB db_bench's default value generator: each 100-byte piece is
// made from 50 bytes of deterministic printable random data repeated twice.
// The corpus is immutable and shared by every YCSB worker. Each worker owns
// only its cursor into this buffer.
constexpr std::size_t kCompressible50CorpusBytes = 1U << 20;
constexpr std::size_t kCompressible50PieceBytes = 100;
constexpr std::size_t kCompressible50RawBytes = 50;
constexpr double kCompressible50TargetRatio = 0.5;

inline uint32_t NextRocksDbRandom(uint32_t &state) {
  constexpr uint32_t kModulus = 2147483647U;
  constexpr uint64_t kMultiplier = 16807U;
  const uint64_t product = static_cast<uint64_t>(state) * kMultiplier;
  state = static_cast<uint32_t>((product >> 31) + (product & kModulus));
  if (state > kModulus) {
    state -= kModulus;
  }
  return state;
}

inline std::string BuildCompressible50Corpus() {
  std::string corpus;
  corpus.reserve(kCompressible50CorpusBytes);

  // RocksDB's db_bench RandomGenerator uses Random(301).
  uint32_t random_state = 301U;
  char raw[kCompressible50RawBytes];
  while (corpus.size() < kCompressible50CorpusBytes) {
    for (std::size_t i = 0; i < kCompressible50RawBytes; ++i) {
      // Match rocksdb::Random::RandomString(): printable ASCII [' ', '~'].
      raw[i] = static_cast<char>(
          ' ' + NextRocksDbRandom(random_state) % 95U);
    }

    for (std::size_t i = 0;
         i < kCompressible50PieceBytes &&
         corpus.size() < kCompressible50CorpusBytes;
         ++i) {
      corpus.push_back(raw[i % kCompressible50RawBytes]);
    }
  }
  return corpus;
}

inline const std::string &SharedCompressible50Corpus() {
  // C++11 guarantees thread-safe initialization. The object is never mutated
  // after construction, so reads need no locks or atomics.
  static const std::string corpus = BuildCompressible50Corpus();
  return corpus;
}

}  // namespace value_generator
}  // namespace ycsbc

#endif  // YCSB_C_COMPRESSIBLE_VALUE_CORPUS_H_
