#include <string>
#include <map>
#include "rocksdb/slice.h"
#include "openssl/hmac.h"
#include "openssl/evp.h"
#include "sgx/enc_dec.h"
#include "sgx/hmac.h"
#include "file/filename.h"

namespace ROCKSDB_NAMESPACE{

extern std::map<uint64_t, std::string> KeyList;
extern pthread_rwlock_t key_lock;

#ifdef TWEEZER_CRYPTO_CYCLE_MEASUREMENT
static std::atomic<uint64_t>  num_hashes;
static std::atomic<uint64_t>  num_hashed_bytes;
static std::atomic<uint64_t>  num_hash_cycles;
#endif

void digest(unsigned char* hmac, const Slice block,std::string sst_key){
#ifdef TWEEZER_CRYPTO_CYCLE_MEASUREMENT
	const uint64_t start_cycles = tweezer_crypto_cycles_begin();
#endif
	const unsigned char* key = (const unsigned char*)sst_key.data();
//Solving Memory corruption
	unsigned int n;
	HMAC(EVP_sha3_384(), key, 32,(const unsigned char*) block.data(), block.size(), hmac,&n);
#ifdef TWEEZER_CRYPTO_CYCLE_MEASUREMENT
	const uint64_t elapsed_cycles = tweezer_crypto_cycles_end() - start_cycles;
#endif
#ifdef TWEEZER_CRYPTO_CYCLE_MEASUREMENT
		num_hashes.fetch_add(1, std::memory_order_relaxed);
		num_hashed_bytes.fetch_add(block.size(), std::memory_order_relaxed);
		num_hash_cycles += elapsed_cycles;
#endif
}

#ifdef TWEEZER_CRYPTO_CYCLE_MEASUREMENT
uint64_t get_num_hashes() {
  uint64_t rv = num_hashes;
  /* Implicitly reset this on each phase of the benchmark */
  num_hashes = 0;
  return rv;
}

uint64_t get_hashed_bytes() {
  uint64_t rv = num_hashed_bytes;
  /* Implicitly reset this on each phase of the benchmark */
  num_hashed_bytes = 0;
  return rv;
}

uint64_t get_hash_cycles() {
  uint64_t rv = num_hash_cycles;
  num_hash_cycles = 0;
  return rv;
}
#endif

}
