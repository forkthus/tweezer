// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only

#include "monitoring/needledb_measurement.h"

#ifdef NEEDLEDB_MEASUREMENT

#include <atomic>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <limits>
#include <new>

#include "table/block_based/block_type.h"

namespace ROCKSDB_NAMESPACE {

constexpr size_t kNeedledbBlockClassCount = 4;

struct NeedledbCompactionRecord {
  uint64_t id = 0;
  int job_id = 0;
  int reason = 0;
  int input_level = 0;
  int output_level = 0;
  std::atomic<uint64_t> start_cycles{0};
  std::atomic<uint64_t> run_start_cycles{0};
  std::atomic<uint64_t> run_cycles{0};
  std::atomic<uint64_t> wall_cycles{0};
  std::atomic<uint64_t> input_records{0};
  std::atomic<uint64_t> input_bytes{0};
  std::atomic<uint64_t> output_records{0};
  std::atomic<uint64_t> output_bytes{0};
  std::atomic<uint64_t> physical_read_bytes{0};
  std::atomic<uint64_t> physical_write_bytes{0};
  std::atomic<uint64_t> heap_allocated_bytes{0};
  std::atomic<uint64_t> heap_live_bytes{0};
  std::atomic<uint64_t> heap_peak_bytes{0};
  std::atomic<uint64_t> served_pages[kNeedledbBlockClassCount];
  std::atomic<uint64_t> served_bytes[kNeedledbBlockClassCount];
  std::atomic<uint64_t> cache_hit_pages[kNeedledbBlockClassCount];
  std::atomic<uint64_t> cache_miss_lookups[kNeedledbBlockClassCount];
  std::atomic<uint64_t> prefetch_pages[kNeedledbBlockClassCount];
  std::atomic<uint64_t> persistent_cache_pages[kNeedledbBlockClassCount];
  std::atomic<uint64_t> file_pages[kNeedledbBlockClassCount];
  std::atomic<uint64_t> output_pages[kNeedledbBlockClassCount];
  std::atomic<uint64_t> output_block_bytes[kNeedledbBlockClassCount];
  std::atomic<bool> success{false};
  std::atomic<bool> finished{false};
};

namespace {

constexpr size_t kCryptoPrimitiveCount = 2;
constexpr size_t kCryptoLocationCount = 4;
constexpr size_t kBlockClassCount = kNeedledbBlockClassCount;
constexpr size_t kMaxCompactionRecords = 4096;
constexpr size_t kHeapTableSize = 65536;
void* const kHeapTombstone = reinterpret_cast<void*>(1);

struct CryptoCounter {
  std::atomic<uint64_t> invocations{0};
  std::atomic<uint64_t> bytes{0};
  std::atomic<uint64_t> cycles{0};
};

struct HeapEntry {
  void* ptr;
  uint64_t bytes;
  NeedledbCompactionRecord* record;
};

CryptoCounter crypto_counters[kCryptoPrimitiveCount][kCryptoLocationCount];
NeedledbCompactionRecord compaction_records[kMaxCompactionRecords];
HeapEntry heap_table[kHeapTableSize];

std::atomic<bool> measurement_active{false};
std::atomic<uint64_t> logical_bytes{0};
std::atomic<uint64_t> physical_read_bytes{0};
std::atomic<uint64_t> physical_write_bytes{0};
std::atomic<uint64_t> compaction_record_count{0};
std::atomic<uint64_t> compaction_records_dropped{0};
std::atomic<uint64_t> heap_tracking_overflows{0};
std::atomic<uint64_t> compaction_heap_live_bytes{0};
std::atomic<uint64_t> compaction_heap_peak_bytes{0};
std::atomic_flag heap_table_lock = ATOMIC_FLAG_INIT;
thread_local NeedledbCompactionRecord* current_compaction = nullptr;

const char* const crypto_primitive_names[kCryptoPrimitiveCount] = {
    "aes_gcm", "hmac"};
const char* const crypto_location_names[kCryptoLocationCount] = {
    "memtable_read", "memtable_write", "sstable_read", "sstable_write"};
const char* const block_class_names[kBlockClassCount] = {
    "data", "index", "filter", "metadata"};

size_t CryptoPrimitiveIndex(NeedledbCryptoPrimitive primitive) {
  return primitive == NeedledbCryptoPrimitive::kAesGcm ? 0 : 1;
}

size_t CryptoLocationIndex(NeedledbCryptoLocation location) {
  switch (location) {
    case NeedledbCryptoLocation::kMemtableRead:
      return 0;
    case NeedledbCryptoLocation::kMemtableWrite:
      return 1;
    case NeedledbCryptoLocation::kSstableRead:
      return 2;
    case NeedledbCryptoLocation::kSstableWrite:
      return 3;
    case NeedledbCryptoLocation::kUntracked:
      break;
  }
  return kCryptoLocationCount;
}

size_t BlockClassIndex(NeedledbBlockClass block_class) {
  return static_cast<size_t>(block_class);
}

void UpdateMaximum(std::atomic<uint64_t>* maximum, uint64_t value) {
  uint64_t previous = maximum->load(std::memory_order_relaxed);
  while (value > previous &&
         !maximum->compare_exchange_weak(previous, value,
                                         std::memory_order_relaxed,
                                         std::memory_order_relaxed)) {
  }
}

void HeapLock() {
  while (heap_table_lock.test_and_set(std::memory_order_acquire)) {
    __asm__ __volatile__("pause");
  }
}

void HeapUnlock() { heap_table_lock.clear(std::memory_order_release); }

size_t HeapHash(void* ptr) {
  return (reinterpret_cast<uintptr_t>(ptr) >> 4) % kHeapTableSize;
}

void ChargeHeap(NeedledbCompactionRecord* record, uint64_t bytes);

}  // namespace

namespace {

void ResetCompactionRecord(NeedledbCompactionRecord* record) {
  record->id = 0;
  record->job_id = 0;
  record->reason = 0;
  record->input_level = 0;
  record->output_level = 0;
  record->start_cycles.store(0, std::memory_order_relaxed);
  record->run_start_cycles.store(0, std::memory_order_relaxed);
  record->run_cycles.store(0, std::memory_order_relaxed);
  record->wall_cycles.store(0, std::memory_order_relaxed);
  record->input_records.store(0, std::memory_order_relaxed);
  record->input_bytes.store(0, std::memory_order_relaxed);
  record->output_records.store(0, std::memory_order_relaxed);
  record->output_bytes.store(0, std::memory_order_relaxed);
  record->physical_read_bytes.store(0, std::memory_order_relaxed);
  record->physical_write_bytes.store(0, std::memory_order_relaxed);
  record->heap_allocated_bytes.store(0, std::memory_order_relaxed);
  record->heap_live_bytes.store(0, std::memory_order_relaxed);
  record->heap_peak_bytes.store(0, std::memory_order_relaxed);
  for (size_t i = 0; i < kBlockClassCount; ++i) {
    record->served_pages[i].store(0, std::memory_order_relaxed);
    record->served_bytes[i].store(0, std::memory_order_relaxed);
    record->cache_hit_pages[i].store(0, std::memory_order_relaxed);
    record->cache_miss_lookups[i].store(0, std::memory_order_relaxed);
    record->prefetch_pages[i].store(0, std::memory_order_relaxed);
    record->persistent_cache_pages[i].store(0, std::memory_order_relaxed);
    record->file_pages[i].store(0, std::memory_order_relaxed);
    record->output_pages[i].store(0, std::memory_order_relaxed);
    record->output_block_bytes[i].store(0, std::memory_order_relaxed);
  }
  record->success.store(false, std::memory_order_relaxed);
  record->finished.store(false, std::memory_order_relaxed);
}

void ChargeHeap(NeedledbCompactionRecord* record, uint64_t bytes) {
  record->heap_allocated_bytes.fetch_add(bytes, std::memory_order_relaxed);
  const uint64_t record_live =
      record->heap_live_bytes.fetch_add(bytes, std::memory_order_relaxed) +
      bytes;
  UpdateMaximum(&record->heap_peak_bytes, record_live);
  const uint64_t global_live =
      compaction_heap_live_bytes.fetch_add(bytes, std::memory_order_relaxed) +
      bytes;
  UpdateMaximum(&compaction_heap_peak_bytes, global_live);
}

}  // namespace

uint64_t NeedledbCyclesBegin() {
  uint32_t low;
  uint32_t high;
  __asm__ __volatile__("lfence\n\trdtsc" : "=a"(low), "=d"(high) : : "memory");
  return (static_cast<uint64_t>(high) << 32) | low;
}

uint64_t NeedledbCyclesEnd() {
  uint32_t low;
  uint32_t high;
  __asm__ __volatile__("rdtscp\n\tlfence"
                       : "=a"(low), "=d"(high)
                       :
                       : "rcx", "memory");
  return (static_cast<uint64_t>(high) << 32) | low;
}

bool NeedledbMeasurementActive() {
  return measurement_active.load(std::memory_order_acquire);
}

void NeedledbMeasurementReset() {
  measurement_active.store(false, std::memory_order_release);
  current_compaction = nullptr;
  for (size_t primitive = 0; primitive < kCryptoPrimitiveCount; ++primitive) {
    for (size_t location = 0; location < kCryptoLocationCount; ++location) {
      crypto_counters[primitive][location].invocations.store(
          0, std::memory_order_relaxed);
      crypto_counters[primitive][location].bytes.store(0,
                                                       std::memory_order_relaxed);
      crypto_counters[primitive][location].cycles.store(
          0, std::memory_order_relaxed);
    }
  }
  for (auto& record : compaction_records) {
    ResetCompactionRecord(&record);
  }
  std::memset(heap_table, 0, sizeof(heap_table));
  logical_bytes.store(0, std::memory_order_relaxed);
  physical_read_bytes.store(0, std::memory_order_relaxed);
  physical_write_bytes.store(0, std::memory_order_relaxed);
  compaction_record_count.store(0, std::memory_order_relaxed);
  compaction_records_dropped.store(0, std::memory_order_relaxed);
  heap_tracking_overflows.store(0, std::memory_order_relaxed);
  compaction_heap_live_bytes.store(0, std::memory_order_relaxed);
  compaction_heap_peak_bytes.store(0, std::memory_order_relaxed);
  heap_table_lock.clear(std::memory_order_release);
  measurement_active.store(true, std::memory_order_release);
}

void NeedledbMeasurementRecordLogicalBytes(uint64_t bytes) {
  if (NeedledbMeasurementActive()) {
    logical_bytes.fetch_add(bytes, std::memory_order_relaxed);
  }
}

void NeedledbMeasurementRecordPhysicalRead(uint64_t bytes) {
  if (!NeedledbMeasurementActive() || bytes == 0) {
    return;
  }
  physical_read_bytes.fetch_add(bytes, std::memory_order_relaxed);
  if (current_compaction != nullptr) {
    current_compaction->physical_read_bytes.fetch_add(
        bytes, std::memory_order_relaxed);
  }
}

void NeedledbMeasurementRecordPhysicalWrite(uint64_t bytes) {
  if (!NeedledbMeasurementActive() || bytes == 0) {
    return;
  }
  physical_write_bytes.fetch_add(bytes, std::memory_order_relaxed);
  if (current_compaction != nullptr) {
    current_compaction->physical_write_bytes.fetch_add(
        bytes, std::memory_order_relaxed);
  }
}

void NeedledbMeasurementRecordCrypto(NeedledbCryptoPrimitive primitive,
                                     NeedledbCryptoLocation location,
                                     uint64_t bytes, uint64_t cycles) {
  if (!NeedledbMeasurementActive()) {
    return;
  }
  const size_t location_index = CryptoLocationIndex(location);
  if (location_index == kCryptoLocationCount) {
    return;
  }
  CryptoCounter& counter =
      crypto_counters[CryptoPrimitiveIndex(primitive)][location_index];
  counter.invocations.fetch_add(1, std::memory_order_relaxed);
  counter.bytes.fetch_add(bytes, std::memory_order_relaxed);
  counter.cycles.fetch_add(cycles, std::memory_order_relaxed);
}

NeedledbCompactionRecord* NeedledbCompactionBegin(
    int job_id, int reason, int input_level, int output_level,
    uint64_t input_size) {
  if (!NeedledbMeasurementActive()) {
    return nullptr;
  }
  const uint64_t slot =
      compaction_record_count.fetch_add(1, std::memory_order_relaxed);
  if (slot >= kMaxCompactionRecords) {
    compaction_records_dropped.fetch_add(1, std::memory_order_relaxed);
    return nullptr;
  }
  NeedledbCompactionRecord* record = &compaction_records[slot];
  ResetCompactionRecord(record);
  record->id = slot + 1;
  record->job_id = job_id;
  record->reason = reason;
  record->input_level = input_level;
  record->output_level = output_level;
  record->input_bytes.store(input_size, std::memory_order_relaxed);
  record->start_cycles.store(NeedledbCyclesBegin(), std::memory_order_relaxed);
  return record;
}

void NeedledbCompactionRunBegin(NeedledbCompactionRecord* record) {
  if (record != nullptr) {
    record->run_start_cycles.store(NeedledbCyclesBegin(),
                                   std::memory_order_relaxed);
  }
}

void NeedledbCompactionRunEnd(NeedledbCompactionRecord* record) {
  if (record == nullptr) {
    return;
  }
  const uint64_t start =
      record->run_start_cycles.exchange(0, std::memory_order_relaxed);
  if (start != 0) {
    record->run_cycles.store(NeedledbCyclesEnd() - start,
                             std::memory_order_relaxed);
  }
}

void NeedledbCompactionSetResults(NeedledbCompactionRecord* record,
                                  uint64_t input_records_count,
                                  uint64_t input_size,
                                  uint64_t output_records_count,
                                  uint64_t output_size) {
  if (record == nullptr) {
    return;
  }
  record->input_records.store(input_records_count, std::memory_order_relaxed);
  record->input_bytes.store(input_size, std::memory_order_relaxed);
  record->output_records.store(output_records_count,
                               std::memory_order_relaxed);
  record->output_bytes.store(output_size, std::memory_order_relaxed);
}

void NeedledbCompactionFinish(NeedledbCompactionRecord* record, bool success) {
  if (record == nullptr ||
      record->finished.load(std::memory_order_acquire)) {
    return;
  }
  NeedledbCompactionRunEnd(record);
  const uint64_t start = record->start_cycles.load(std::memory_order_relaxed);
  record->wall_cycles.store(start == 0 ? 0 : NeedledbCyclesEnd() - start,
                            std::memory_order_relaxed);
  record->success.store(success, std::memory_order_relaxed);
  record->finished.store(true, std::memory_order_release);
}

NeedledbCompactionRecord* NeedledbCompactionSetCurrent(
    NeedledbCompactionRecord* record) {
  NeedledbCompactionRecord* previous = current_compaction;
  current_compaction = record;
  return previous;
}

NeedledbCompactionRecord* NeedledbCompactionCurrent() {
  return current_compaction;
}

NeedledbCompactionScope::NeedledbCompactionScope(
    NeedledbCompactionRecord* record)
    : previous_(NeedledbCompactionSetCurrent(record)) {}

NeedledbCompactionScope::~NeedledbCompactionScope() {
  NeedledbCompactionSetCurrent(previous_);
}

NeedledbBlockClass NeedledbClassifyBlock(BlockType block_type) {
  switch (block_type) {
    case BlockType::kData:
      return NeedledbBlockClass::kData;
    case BlockType::kIndex:
      return NeedledbBlockClass::kIndex;
    case BlockType::kFilter:
      return NeedledbBlockClass::kFilter;
    default:
      return NeedledbBlockClass::kMetadata;
  }
}

void NeedledbCompactionBlockCacheLookup(NeedledbBlockClass block_class,
                                        bool hit, uint64_t bytes) {
  NeedledbCompactionRecord* record = current_compaction;
  if (!NeedledbMeasurementActive() || record == nullptr) {
    return;
  }
  const size_t index = BlockClassIndex(block_class);
  if (hit) {
    record->cache_hit_pages[index].fetch_add(1, std::memory_order_relaxed);
    record->served_pages[index].fetch_add(1, std::memory_order_relaxed);
    record->served_bytes[index].fetch_add(bytes, std::memory_order_relaxed);
  } else {
    record->cache_miss_lookups[index].fetch_add(1,
                                                std::memory_order_relaxed);
  }
}

void NeedledbCompactionBlockRead(NeedledbBlockClass block_class,
                                 NeedledbBlockSource source, uint64_t bytes) {
  NeedledbCompactionRecord* record = current_compaction;
  if (!NeedledbMeasurementActive() || record == nullptr) {
    return;
  }
  const size_t index = BlockClassIndex(block_class);
  record->served_pages[index].fetch_add(1, std::memory_order_relaxed);
  record->served_bytes[index].fetch_add(bytes, std::memory_order_relaxed);
  switch (source) {
    case NeedledbBlockSource::kPrefetch:
      record->prefetch_pages[index].fetch_add(1, std::memory_order_relaxed);
      break;
    case NeedledbBlockSource::kPersistentCache:
      record->persistent_cache_pages[index].fetch_add(
          1, std::memory_order_relaxed);
      break;
    case NeedledbBlockSource::kFile:
      record->file_pages[index].fetch_add(1, std::memory_order_relaxed);
      break;
  }
}

void NeedledbCompactionBlockOutput(NeedledbBlockClass block_class,
                                   uint64_t bytes) {
  NeedledbCompactionRecord* record = current_compaction;
  if (!NeedledbMeasurementActive() || record == nullptr) {
    return;
  }
  const size_t index = BlockClassIndex(block_class);
  record->output_pages[index].fetch_add(1, std::memory_order_relaxed);
  record->output_block_bytes[index].fetch_add(bytes,
                                               std::memory_order_relaxed);
}

void NeedledbMeasurementHeapAdopt(void* ptr, size_t bytes,
                                  NeedledbCompactionRecord* record) {
  if (!NeedledbMeasurementActive() || ptr == nullptr || bytes == 0 ||
      record == nullptr) {
    return;
  }

  HeapLock();
  const size_t start = HeapHash(ptr);
  size_t free_slot = kHeapTableSize;
  for (size_t offset = 0; offset < kHeapTableSize; ++offset) {
    const size_t slot = (start + offset) % kHeapTableSize;
    if (heap_table[slot].ptr == ptr) {
      HeapUnlock();
      return;
    }
    if (heap_table[slot].ptr == kHeapTombstone && free_slot == kHeapTableSize) {
      free_slot = slot;
    } else if (heap_table[slot].ptr == nullptr) {
      if (free_slot == kHeapTableSize) {
        free_slot = slot;
      }
      break;
    }
  }
  if (free_slot == kHeapTableSize) {
    heap_tracking_overflows.fetch_add(1, std::memory_order_relaxed);
    HeapUnlock();
    return;
  }
  heap_table[free_slot] = {ptr, static_cast<uint64_t>(bytes), record};
  HeapUnlock();
  ChargeHeap(record, static_cast<uint64_t>(bytes));
}

void NeedledbMeasurementHeapAlloc(void* ptr, size_t bytes) {
  NeedledbMeasurementHeapAdopt(ptr, bytes, current_compaction);
}

void NeedledbMeasurementHeapFree(void* ptr) {
  if (!NeedledbMeasurementActive() || ptr == nullptr) {
    return;
  }
  NeedledbCompactionRecord* record = nullptr;
  uint64_t bytes = 0;
  HeapLock();
  const size_t start = HeapHash(ptr);
  for (size_t offset = 0; offset < kHeapTableSize; ++offset) {
    const size_t slot = (start + offset) % kHeapTableSize;
    if (heap_table[slot].ptr == nullptr) {
      break;
    }
    if (heap_table[slot].ptr == ptr) {
      record = heap_table[slot].record;
      bytes = heap_table[slot].bytes;
      heap_table[slot] = {kHeapTombstone, 0, nullptr};
      break;
    }
  }
  HeapUnlock();
  if (record != nullptr) {
    record->heap_live_bytes.fetch_sub(bytes, std::memory_order_relaxed);
    compaction_heap_live_bytes.fetch_sub(bytes, std::memory_order_relaxed);
  }
}

void NeedledbMeasurementFinishAndPrint() {
  measurement_active.store(false, std::memory_order_release);
  current_compaction = nullptr;

  // This fork counts crypto with TWEEZER_CRYPTO_CYCLE_MEASUREMENT instead, so
  // nothing calls NeedledbMeasurementRecordCrypto; print the crypto counters
  // only if something recorded them.
  bool crypto_recorded = false;
  for (size_t primitive = 0; primitive < kCryptoPrimitiveCount; ++primitive) {
    for (size_t location = 0; location < kCryptoLocationCount; ++location) {
      crypto_recorded |= crypto_counters[primitive][location].invocations.load(
                             std::memory_order_relaxed) != 0;
    }
  }
  for (size_t primitive = 0; crypto_recorded && primitive < kCryptoPrimitiveCount;
       ++primitive) {
    for (size_t location = 0; location < kCryptoLocationCount; ++location) {
      const CryptoCounter& counter = crypto_counters[primitive][location];
      const uint64_t invocations =
          counter.invocations.load(std::memory_order_relaxed);
      const uint64_t cycles = counter.cycles.load(std::memory_order_relaxed);
      std::fprintf(stdout,
                   "needledb_crypto primitive=%s location=%s "
                   "invocations=%" PRIu64 " bytes=%" PRIu64
                   " cycles=%" PRIu64 " cycles_per_invocation=%" PRIu64
                   "\n",
                   crypto_primitive_names[primitive],
                   crypto_location_names[location],
                   invocations,
                   counter.bytes.load(std::memory_order_relaxed),
                   cycles, invocations == 0 ? 0 : cycles / invocations);
    }
  }

  const uint64_t started =
      compaction_record_count.load(std::memory_order_acquire);
  const uint64_t count =
      started < kMaxCompactionRecords ? started : kMaxCompactionRecords;
  uint64_t completed = 0;
  uint64_t failed = 0;
  uint64_t unfinished = 0;
  uint64_t total_input_bytes = 0;
  uint64_t total_output_bytes = 0;
  uint64_t total_run_cycles = 0;
  uint64_t total_wall_cycles = 0;
  uint64_t max_run_cycles = 0;
  uint64_t compaction_reads = 0;
  uint64_t compaction_writes = 0;
  uint64_t aggregate_served[kBlockClassCount] = {};
  uint64_t aggregate_hits[kBlockClassCount] = {};
  uint64_t aggregate_misses[kBlockClassCount] = {};
  uint64_t aggregate_prefetch[kBlockClassCount] = {};
  uint64_t aggregate_persistent[kBlockClassCount] = {};
  uint64_t aggregate_file[kBlockClassCount] = {};
  uint64_t aggregate_output[kBlockClassCount] = {};

  for (uint64_t i = 0; i < count; ++i) {
    NeedledbCompactionRecord& record = compaction_records[i];
    if (!record.finished.load(std::memory_order_acquire)) {
      ++unfinished;
      continue;
    }
    if (record.success.load(std::memory_order_relaxed)) {
      ++completed;
    } else {
      ++failed;
    }
    total_input_bytes += record.input_bytes.load(std::memory_order_relaxed);
    total_output_bytes += record.output_bytes.load(std::memory_order_relaxed);
    const uint64_t run = record.run_cycles.load(std::memory_order_relaxed);
    total_run_cycles += run;
    total_wall_cycles += record.wall_cycles.load(std::memory_order_relaxed);
    if (run > max_run_cycles) {
      max_run_cycles = run;
    }
    compaction_reads +=
        record.physical_read_bytes.load(std::memory_order_relaxed);
    compaction_writes +=
        record.physical_write_bytes.load(std::memory_order_relaxed);
    for (size_t block = 0; block < kBlockClassCount; ++block) {
      aggregate_served[block] +=
          record.served_pages[block].load(std::memory_order_relaxed);
      aggregate_hits[block] +=
          record.cache_hit_pages[block].load(std::memory_order_relaxed);
      aggregate_misses[block] +=
          record.cache_miss_lookups[block].load(std::memory_order_relaxed);
      aggregate_prefetch[block] +=
          record.prefetch_pages[block].load(std::memory_order_relaxed);
      aggregate_persistent[block] +=
          record.persistent_cache_pages[block].load(std::memory_order_relaxed);
      aggregate_file[block] +=
          record.file_pages[block].load(std::memory_order_relaxed);
      aggregate_output[block] +=
          record.output_pages[block].load(std::memory_order_relaxed);
    }
  }

  const uint64_t logical = logical_bytes.load(std::memory_order_relaxed);
  const uint64_t reads = physical_read_bytes.load(std::memory_order_relaxed);
  const uint64_t writes = physical_write_bytes.load(std::memory_order_relaxed);
  const double write_amplification =
      logical == 0 ? 0.0 : static_cast<double>(writes) / logical;
  const double io_amplification =
      logical == 0 ? 0.0 : static_cast<double>(reads + writes) / logical;
  const double compaction_write_amplification =
      logical == 0 ? 0.0 : static_cast<double>(compaction_writes) / logical;
  const double compaction_io_amplification =
      logical == 0
          ? 0.0
          : static_cast<double>(compaction_reads + compaction_writes) / logical;

  std::fprintf(
      stdout,
      "needledb_compaction_summary started=%" PRIu64
      " completed=%" PRIu64 " failed=%" PRIu64 " unfinished=%" PRIu64
      " dropped=%" PRIu64 " input_bytes=%" PRIu64
      " output_bytes=%" PRIu64 " run_cycles=%" PRIu64
      " wall_cycles=%" PRIu64 " max_run_cycles=%" PRIu64 "\n",
      started, completed, failed, unfinished,
      compaction_records_dropped.load(std::memory_order_relaxed),
      total_input_bytes, total_output_bytes, total_run_cycles,
      total_wall_cycles, max_run_cycles);
  std::fprintf(
      stdout,
      "needledb_load_io logical_bytes=%" PRIu64 " read_bytes=%" PRIu64
      " write_bytes=%" PRIu64 " total_io_bytes=%" PRIu64
      " write_amplification=%.6f total_io_amplification=%.6f "
      "compaction_read_bytes=%" PRIu64
      " compaction_write_bytes=%" PRIu64
      " compaction_io_bytes=%" PRIu64
      " compaction_write_amplification=%.6f "
      "compaction_io_amplification=%.6f\n",
      logical, reads, writes, reads + writes, write_amplification,
      io_amplification, compaction_reads, compaction_writes,
      compaction_reads + compaction_writes,
      compaction_write_amplification, compaction_io_amplification);
  std::fprintf(
      stdout,
      "needledb_compaction_heap peak_concurrent_bytes=%" PRIu64
      " live_bytes=%" PRIu64 " tracking_overflows=%" PRIu64 "\n",
      compaction_heap_peak_bytes.load(std::memory_order_relaxed),
      compaction_heap_live_bytes.load(std::memory_order_relaxed),
      heap_tracking_overflows.load(std::memory_order_relaxed));
  std::fprintf(stdout,
               "needledb_enclave_transitions supported=0 "
               "reason=scone_runtime_boundary_not_exposed\n");

  for (size_t block = 0; block < kBlockClassCount; ++block) {
    std::fprintf(
        stdout,
        "needledb_compaction_blocks block_type=%s served=%" PRIu64
        " cache_hits=%" PRIu64 " cache_misses=%" PRIu64
        " prefetch=%" PRIu64 " persistent_cache=%" PRIu64
        " file=%" PRIu64 " output=%" PRIu64 "\n",
        block_class_names[block], aggregate_served[block],
        aggregate_hits[block], aggregate_misses[block],
        aggregate_prefetch[block], aggregate_persistent[block],
        aggregate_file[block], aggregate_output[block]);
  }

  for (uint64_t i = 0; i < count; ++i) {
    NeedledbCompactionRecord& record = compaction_records[i];
    if (!record.finished.load(std::memory_order_acquire)) {
      continue;
    }
    std::fprintf(
        stdout,
        "needledb_compaction id=%" PRIu64 " job_id=%d reason=%d "
        "input_level=%d output_level=%d status=%s "
        "input_records=%" PRIu64 " input_bytes=%" PRIu64
        " output_records=%" PRIu64 " output_bytes=%" PRIu64
        " duration_cycles=%" PRIu64 " wall_cycles=%" PRIu64
        " heap_allocated_bytes=%" PRIu64 " heap_peak_bytes=%" PRIu64
        " heap_live_bytes=%" PRIu64 " read_bytes=%" PRIu64
        " write_bytes=%" PRIu64 " io_bytes=%" PRIu64 "\n",
        record.id, record.job_id, record.reason, record.input_level,
        record.output_level,
        record.success.load(std::memory_order_relaxed) ? "completed" : "failed",
        record.input_records.load(std::memory_order_relaxed),
        record.input_bytes.load(std::memory_order_relaxed),
        record.output_records.load(std::memory_order_relaxed),
        record.output_bytes.load(std::memory_order_relaxed),
        record.run_cycles.load(std::memory_order_relaxed),
        record.wall_cycles.load(std::memory_order_relaxed),
        record.heap_allocated_bytes.load(std::memory_order_relaxed),
        record.heap_peak_bytes.load(std::memory_order_relaxed),
        record.heap_live_bytes.load(std::memory_order_relaxed),
        record.physical_read_bytes.load(std::memory_order_relaxed),
        record.physical_write_bytes.load(std::memory_order_relaxed),
        record.physical_read_bytes.load(std::memory_order_relaxed) +
            record.physical_write_bytes.load(std::memory_order_relaxed));
    for (size_t block = 0; block < kBlockClassCount; ++block) {
      std::fprintf(
          stdout,
          "needledb_compaction_block id=%" PRIu64
          " block_type=%s served=%" PRIu64 " served_bytes=%" PRIu64
          " cache_hits=%" PRIu64 " cache_misses=%" PRIu64
          " prefetch=%" PRIu64 " persistent_cache=%" PRIu64
          " file=%" PRIu64 " output=%" PRIu64
          " output_bytes=%" PRIu64 "\n",
          record.id, block_class_names[block],
          record.served_pages[block].load(std::memory_order_relaxed),
          record.served_bytes[block].load(std::memory_order_relaxed),
          record.cache_hit_pages[block].load(std::memory_order_relaxed),
          record.cache_miss_lookups[block].load(std::memory_order_relaxed),
          record.prefetch_pages[block].load(std::memory_order_relaxed),
          record.persistent_cache_pages[block].load(std::memory_order_relaxed),
          record.file_pages[block].load(std::memory_order_relaxed),
          record.output_pages[block].load(std::memory_order_relaxed),
          record.output_block_bytes[block].load(std::memory_order_relaxed));
    }
  }
  std::fflush(stdout);
}

}  // namespace ROCKSDB_NAMESPACE

extern "C" {

void* __real_malloc(size_t size);
void __real_free(void* ptr);
void* __real_calloc(size_t count, size_t size);
void* __real_realloc(void* ptr, size_t size);
int __real_posix_memalign(void** memptr, size_t alignment, size_t size);
void* __real__Znwm(size_t size);
void* __real__Znam(size_t size);
void __real__ZdlPv(void* ptr);
void __real__ZdaPv(void* ptr);
void __real__ZdlPvm(void* ptr, size_t size);
void __real__ZdaPvm(void* ptr, size_t size);
void* __real__ZnwmRKSt9nothrow_t(size_t size, const std::nothrow_t& tag);
void* __real__ZnamRKSt9nothrow_t(size_t size, const std::nothrow_t& tag);
void __real__ZdlPvRKSt9nothrow_t(void* ptr, const std::nothrow_t& tag);
void __real__ZdaPvRKSt9nothrow_t(void* ptr, const std::nothrow_t& tag);

void* __wrap_malloc(size_t size) {
  void* ptr = __real_malloc(size);
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(ptr, size);
  return ptr;
}

void __wrap_free(void* ptr) {
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(ptr);
  __real_free(ptr);
}

void* __wrap_calloc(size_t count, size_t size) {
  void* ptr = __real_calloc(count, size);
  if (size == 0 || count <= std::numeric_limits<size_t>::max() / size) {
    ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(ptr, count * size);
  }
  return ptr;
}

void* __wrap_realloc(void* old_ptr, size_t size) {
  void* ptr = __real_realloc(old_ptr, size);
  if (ptr != nullptr || size == 0) {
    ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(old_ptr);
    ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(ptr, size);
  }
  return ptr;
}

int __wrap_posix_memalign(void** memptr, size_t alignment, size_t size) {
  const int result = __real_posix_memalign(memptr, alignment, size);
  if (result == 0) {
    ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(*memptr, size);
  }
  return result;
}

void* __wrap__Znwm(size_t size) {
  void* ptr = __real__Znwm(size);
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(ptr, size);
  return ptr;
}

void* __wrap__Znam(size_t size) {
  void* ptr = __real__Znam(size);
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(ptr, size);
  return ptr;
}

void __wrap__ZdlPv(void* ptr) {
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(ptr);
  __real__ZdlPv(ptr);
}

void __wrap__ZdaPv(void* ptr) {
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(ptr);
  __real__ZdaPv(ptr);
}

void __wrap__ZdlPvm(void* ptr, size_t size) {
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(ptr);
  __real__ZdlPvm(ptr, size);
}

void __wrap__ZdaPvm(void* ptr, size_t size) {
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(ptr);
  __real__ZdaPvm(ptr, size);
}

void* __wrap__ZnwmRKSt9nothrow_t(size_t size, const std::nothrow_t& tag) {
  void* ptr = __real__ZnwmRKSt9nothrow_t(size, tag);
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(ptr, size);
  return ptr;
}

void* __wrap__ZnamRKSt9nothrow_t(size_t size, const std::nothrow_t& tag) {
  void* ptr = __real__ZnamRKSt9nothrow_t(size, tag);
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapAlloc(ptr, size);
  return ptr;
}

void __wrap__ZdlPvRKSt9nothrow_t(void* ptr, const std::nothrow_t& tag) {
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(ptr);
  __real__ZdlPvRKSt9nothrow_t(ptr, tag);
}

void __wrap__ZdaPvRKSt9nothrow_t(void* ptr, const std::nothrow_t& tag) {
  ROCKSDB_NAMESPACE::NeedledbMeasurementHeapFree(ptr);
  __real__ZdaPvRKSt9nothrow_t(ptr, tag);
}

}  // extern "C"

#endif  // NEEDLEDB_MEASUREMENT
