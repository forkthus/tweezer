#pragma once

#include <cstdint>
#include <string>
#include "openssl/evp.h"
#include "rocksdb/status.h"
#include "rocksdb/slice.h"
#include "rocksdb/flush_block_policy.h"
#include "table/block_based/block.h"
#include "table/format.h"

namespace ROCKSDB_NAMESPACE{

#ifdef TWEEZER_CRYPTO_CYCLE_MEASUREMENT
static inline uint64_t tweezer_crypto_cycles_begin() {
  uint32_t lo;
  uint32_t hi;

  __asm__ __volatile__("lfence\n\t"
                       "rdtsc\n\t"
                       : "=a"(lo), "=d"(hi)
                       :
                       : "memory");
  return (static_cast<uint64_t>(hi) << 32) | lo;
}

static inline uint64_t tweezer_crypto_cycles_end() {
  uint32_t lo;
  uint32_t hi;
  uint32_t aux;

  __asm__ __volatile__("rdtscp\n\t"
                       "lfence\n\t"
                       : "=a"(lo), "=d"(hi), "=c"(aux)
                       :
                       : "memory");
  return (static_cast<uint64_t>(hi) << 32) | lo;
}
#endif

//Will be removed
extern unsigned char gcm_iv[];
extern unsigned char gcm_aad[];
extern unsigned char memtable_key[];

bool isKeyExist(std::string FileName);

void GenerateKey(std::string FileName, unsigned char* out);

void AddSSTKeyToList(uint64_t file_number,unsigned char* key);

void DeleteSSTKeyFromList(uint64_t file_number);

void GenerateMemKey(void);

std::string FilenameToKey(std::string file_name);

void Encryption(Slice data, unsigned char* key, unsigned char* iv, unsigned char* aad, unsigned char* tags = nullptr);

void Decryption(Slice data, unsigned char* key, unsigned char* iv, unsigned char* aad, unsigned char* tags = nullptr);

void log_encrypt (const Slice &record, char* key, char* tags = nullptr, char* aad = nullptr);

void log_decrypt (const Slice &record, char* key, char* tags = nullptr, char* aad = nullptr);

#ifdef TWEEZER_CRYPTO_CYCLE_MEASUREMENT
uint64_t get_num_aes_gcm_ops();
uint64_t get_aes_gcm_bytes();
uint64_t get_aes_gcm_cycles();
uint64_t get_num_wal_aes_gcm_auth_ops();
uint64_t get_wal_aes_gcm_auth_bytes();
uint64_t get_wal_aes_gcm_auth_cycles();
uint64_t get_num_memtable_aes_gcm_auth_ops();
uint64_t get_memtable_aes_gcm_auth_bytes();
uint64_t get_memtable_aes_gcm_auth_cycles();
#endif

//output should larger than size
void GenerateRandomBytes(char* output,int size);
}
