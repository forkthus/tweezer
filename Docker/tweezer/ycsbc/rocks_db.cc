//
//  rocks_db.cc
//  YCSB-C
//
//  Created by Rob Johnson on 3/20/2022.
//  Copyright (c) 2022 VMware.
//

#include "db/rocks_db.h"
#include <string>
#include <vector>
#include <rocksdb/convenience.h>
#include <rocksdb/utilities/options_util.h>
#ifdef NEEDLEDB_MEASUREMENT
#include "monitoring/needledb_measurement.h"
#include "db/db_impl/db_impl.h"
#endif

using std::string;
using std::vector;

namespace ycsbc {

void RocksDB::InitializeOptions(utils::Properties &props)
{
  const std::map<std::string, std::string> &m = props.properties();
  rocksdb::ConfigOptions copts;

  if (m.count("rocksdb.config_file")) {
    std::vector<rocksdb::ColumnFamilyDescriptor> cf_descs;
    assert(LoadOptionsFromFile(copts, m.at("rocksdb.config_file"), &options, &cf_descs) == rocksdb::Status::OK());
  }

  std::string options_string;
  for (auto tuple : m) {
    if (tuple.first.find("rocksdb.options.") == 0) {
      auto key = tuple.first.substr(strlen("rocksdb.options."), std::string::npos);
      options_string.append(key).append("=").append(tuple.second).append(";");

    } else if (tuple.first == "rocksdb.write_options.sync") {
      long int sync = props.GetIntProperty("rocksdb.write_options.sync");
      woptions.sync = sync;
    } else if (tuple.first == "rocksdb.write_options.disableWAL") {
      long int disableWAL = props.GetIntProperty("rocksdb.write_options.disableWAL");
      woptions.disableWAL = disableWAL;
    } else if (tuple.first == "rocksdb.config_file") {
      // ignore it here -- loaded above
    } else if (tuple.first == "rocksdb.database_filename") {
      // ignore it, used in constructor
    } else if (tuple.first.find("rocksdb.") == 0) {
      std::cout << "Unknown rocksdb config option " << tuple.first << std::endl;
      assert(0);
    }
  }
  rocksdb::Options new_options;
  const rocksdb::Status options_status =
      GetOptionsFromString(copts, options, options_string, &new_options);
  if (!options_status.ok()) {
    throw utils::Exception("Invalid RocksDB options: " +
                           options_status.ToString());
  }
  options = new_options;
  std::cerr << "#YCSB_ROCKSDB_OPTIONS_APPLIED "
            << (options_string.empty() ? "<defaults>" : options_string)
            << std::endl;
}

  RocksDB::RocksDB(utils::Properties &props, bool preloaded)
{
  InitializeOptions(props);
  std::string database_filename = props.GetProperty("rocksdb.database_filename");
  options.create_if_missing = !preloaded;
  options.error_if_exists = !preloaded;
  rocksdb::Status status = rocksdb::DB::Open(options, database_filename, &db);
  assert(status.ok());
}

RocksDB::~RocksDB()
{
  std::cout << "=================Destroy DB==============" << std::endl;
#ifdef NEEDLEDB_MEASUREMENT
  if (rocksdb::NeedledbMeasurementActive()) {
    rocksdb::FlushOptions flush_options;
    flush_options.wait = true;
    rocksdb::Status status = db->Flush(flush_options);
    assert(status.ok());
    status =
        static_cast<rocksdb::DBImpl*>(db)->NeedledbWaitForBackgroundWork();
    assert(status.ok());
  }
#endif
  db->Close();
  delete db;
}

void RocksDB::Init()
{
}

void RocksDB::Close()
{
}

int RocksDB::Read(const string &table,
                     const string &key,
                     const vector<string> *fields,
                     vector<KVPair> &result)
{
  (void)table;
  (void)fields;
  (void)result;
  string value;
  rocksdb::Status status = db->Get(roptions, rocksdb::Slice(key), &value);
  assert(status.ok() || status.IsNotFound()); // TODO is it expected we're querying non-existing keys?
  return DB::kOK;
}

int RocksDB::Scan(const string &table,
                  const string &key, int len,
                  const vector<string> *fields,
                  vector<vector<KVPair>> &result)
{
  (void)table;
  (void)fields;
  (void)result;
  rocksdb::Iterator* it = db->NewIterator(roptions);
  int i = 0;
  for (it->Seek(key); i < len && it->Valid(); it->Next()) {
    i++;
  }
  delete it;
  return DB::kOK;
}

int RocksDB::Update(const string &table,
                    const string &key,
                    vector<KVPair> &values)
{
  return Insert(table, key, values);
}

int RocksDB::Insert(const string &table, const string &key, vector<KVPair> &values)
{
  (void)table;
  assert(values.size() == 1);
  rocksdb::Status status = db->Put(woptions, rocksdb::Slice(key), rocksdb::Slice(values[0].second));
  assert(status.ok());
#ifdef NEEDLEDB_MEASUREMENT
  rocksdb::NeedledbMeasurementRecordLogicalBytes(
      key.size() + values[0].second.size());
#endif
  return DB::kOK;
}

int RocksDB::Delete(const string &table, const string &key)
{
  (void)table;
  rocksdb::Status status = db->Delete(woptions, rocksdb::Slice(key));
  assert(status.ok());
  return DB::kOK;
}

} // ycsbc


// Might want this for later:
//
//
//     inline void sync(bool /*fullSync*/) {
//         static struct rocksdb::FlushOptions foptions = rocksdb::FlushOptions();
//         rocksdb::Status status = db.Flush(foptions);
//         assert(status.ok());
//     }
