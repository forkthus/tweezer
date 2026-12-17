// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only

#pragma once

#include <cstddef>
#include <cstdint>

#include "rocksdb/rocksdb_namespace.h"

namespace ROCKSDB_NAMESPACE {

enum class BlockType : uint8_t;

enum class NeedledbCryptoPrimitive : uint8_t {
  kAesGcm,
  kHmac,
};

enum class NeedledbCryptoLocation : uint8_t {
  kMemtableRead,
  kMemtableWrite,
  kSstableRead,
  kSstableWrite,
  kUntracked,
};

enum class NeedledbBlockClass : uint8_t {
  kData,
  kIndex,
  kFilter,
  kMetadata,
};

enum class NeedledbBlockSource : uint8_t {
  kPrefetch,
  kPersistentCache,
  kFile,
};

struct NeedledbCompactionRecord;

#ifdef NEEDLEDB_MEASUREMENT

uint64_t NeedledbCyclesBegin();
uint64_t NeedledbCyclesEnd();

bool NeedledbMeasurementActive();
void NeedledbMeasurementReset();
void NeedledbMeasurementFinishAndPrint();
void NeedledbMeasurementRecordLogicalBytes(uint64_t bytes);
void NeedledbMeasurementRecordPhysicalRead(uint64_t bytes);
void NeedledbMeasurementRecordPhysicalWrite(uint64_t bytes);
void NeedledbMeasurementRecordCrypto(NeedledbCryptoPrimitive primitive,
                                     NeedledbCryptoLocation location,
                                     uint64_t bytes, uint64_t cycles);

NeedledbCompactionRecord* NeedledbCompactionBegin(
    int job_id, int reason, int input_level, int output_level,
    uint64_t input_bytes);
void NeedledbCompactionRunBegin(NeedledbCompactionRecord* record);
void NeedledbCompactionRunEnd(NeedledbCompactionRecord* record);
void NeedledbCompactionSetResults(NeedledbCompactionRecord* record,
                                  uint64_t input_records,
                                  uint64_t input_bytes,
                                  uint64_t output_records,
                                  uint64_t output_bytes);
void NeedledbCompactionFinish(NeedledbCompactionRecord* record, bool success);

NeedledbCompactionRecord* NeedledbCompactionSetCurrent(
    NeedledbCompactionRecord* record);
NeedledbCompactionRecord* NeedledbCompactionCurrent();

class NeedledbCompactionScope {
 public:
  explicit NeedledbCompactionScope(NeedledbCompactionRecord* record);
  ~NeedledbCompactionScope();

  NeedledbCompactionScope(const NeedledbCompactionScope&) = delete;
  NeedledbCompactionScope& operator=(const NeedledbCompactionScope&) = delete;

 private:
  NeedledbCompactionRecord* previous_;
};

NeedledbBlockClass NeedledbClassifyBlock(BlockType block_type);
void NeedledbCompactionBlockCacheLookup(NeedledbBlockClass block_class,
                                        bool hit, uint64_t bytes);
void NeedledbCompactionBlockRead(NeedledbBlockClass block_class,
                                 NeedledbBlockSource source, uint64_t bytes);
void NeedledbCompactionBlockOutput(NeedledbBlockClass block_class,
                                   uint64_t bytes);

void NeedledbMeasurementHeapAlloc(void* ptr, size_t bytes);
void NeedledbMeasurementHeapAdopt(void* ptr, size_t bytes,
                                  NeedledbCompactionRecord* record);
void NeedledbMeasurementHeapFree(void* ptr);

#else

inline bool NeedledbMeasurementActive() { return false; }
inline void NeedledbMeasurementReset() {}
inline void NeedledbMeasurementFinishAndPrint() {}
inline void NeedledbMeasurementRecordLogicalBytes(uint64_t) {}
inline void NeedledbMeasurementRecordPhysicalRead(uint64_t) {}
inline void NeedledbMeasurementRecordPhysicalWrite(uint64_t) {}
inline void NeedledbMeasurementRecordCrypto(NeedledbCryptoPrimitive,
                                            NeedledbCryptoLocation, uint64_t,
                                            uint64_t) {}

inline NeedledbCompactionRecord* NeedledbCompactionBegin(
    int, int, int, int, uint64_t) {
  return nullptr;
}
inline void NeedledbCompactionRunBegin(NeedledbCompactionRecord*) {}
inline void NeedledbCompactionRunEnd(NeedledbCompactionRecord*) {}
inline void NeedledbCompactionSetResults(NeedledbCompactionRecord*, uint64_t,
                                         uint64_t, uint64_t, uint64_t) {}
inline void NeedledbCompactionFinish(NeedledbCompactionRecord*, bool) {}
inline NeedledbCompactionRecord* NeedledbCompactionSetCurrent(
    NeedledbCompactionRecord*) {
  return nullptr;
}
inline NeedledbCompactionRecord* NeedledbCompactionCurrent() {
  return nullptr;
}

class NeedledbCompactionScope {
 public:
  explicit NeedledbCompactionScope(NeedledbCompactionRecord*) {}
};

inline NeedledbBlockClass NeedledbClassifyBlock(BlockType) {
  return NeedledbBlockClass::kMetadata;
}
inline void NeedledbCompactionBlockCacheLookup(NeedledbBlockClass, bool,
                                               uint64_t) {}
inline void NeedledbCompactionBlockRead(NeedledbBlockClass,
                                        NeedledbBlockSource, uint64_t) {}
inline void NeedledbCompactionBlockOutput(NeedledbBlockClass, uint64_t) {}
inline void NeedledbMeasurementHeapAlloc(void*, size_t) {}
inline void NeedledbMeasurementHeapAdopt(void*, size_t,
                                         NeedledbCompactionRecord*) {}
inline void NeedledbMeasurementHeapFree(void*) {}

#endif

}  // namespace ROCKSDB_NAMESPACE
