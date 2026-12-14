//
//  core_workload.cc
//  YCSB-C
//
//  Created by Jinglei Ren on 12/9/14.
//  Copyright (c) 2014 Jinglei Ren <jinglei@ren.systems>.
//

#include "core/uniform_generator.h"
#include "core/zipfian_generator.h"
#include "core/scrambled_zipfian_generator.h"
#include "core/skewed_latest_generator.h"
#include "core/const_generator.h"
#include "core/core_workload.h"
#ifdef YCSB_C_VALUE_GENERATOR_COMPRESSIBLE_50
#include "core/compressible_value_corpus.h"
#endif

#include <iostream>
#include <string>

using ycsbc::CoreWorkload;
using std::string;

const string CoreWorkload::TABLENAME_PROPERTY = "table";
const string CoreWorkload::TABLENAME_DEFAULT = "usertable";

const string CoreWorkload::FIELD_COUNT_PROPERTY = "fieldcount";
const string CoreWorkload::FIELD_COUNT_DEFAULT = "10";

const string CoreWorkload::FIELD_LENGTH_DISTRIBUTION_PROPERTY =
    "field_len_dist";
const string CoreWorkload::FIELD_LENGTH_DISTRIBUTION_DEFAULT = "constant";

const string CoreWorkload::FIELD_LENGTH_PROPERTY = "fieldlength";
const string CoreWorkload::FIELD_LENGTH_DEFAULT = "100";

const string CoreWorkload::READ_ALL_FIELDS_PROPERTY = "readallfields";
const string CoreWorkload::READ_ALL_FIELDS_DEFAULT = "true";

const string CoreWorkload::WRITE_ALL_FIELDS_PROPERTY = "writeallfields";
const string CoreWorkload::WRITE_ALL_FIELDS_DEFAULT = "false";

const string CoreWorkload::READ_PROPORTION_PROPERTY = "readproportion";
const string CoreWorkload::READ_PROPORTION_DEFAULT = "0.95";

const string CoreWorkload::UPDATE_PROPORTION_PROPERTY = "updateproportion";
const string CoreWorkload::UPDATE_PROPORTION_DEFAULT = "0.05";

const string CoreWorkload::INSERT_PROPORTION_PROPERTY = "insertproportion";
const string CoreWorkload::INSERT_PROPORTION_DEFAULT = "0.0";

const string CoreWorkload::SCAN_PROPORTION_PROPERTY = "scanproportion";
const string CoreWorkload::SCAN_PROPORTION_DEFAULT = "0.0";

const string CoreWorkload::READMODIFYWRITE_PROPORTION_PROPERTY =
    "readmodifywriteproportion";
const string CoreWorkload::READMODIFYWRITE_PROPORTION_DEFAULT = "0.0";

const string CoreWorkload::REQUEST_DISTRIBUTION_PROPERTY =
    "requestdistribution";
const string CoreWorkload::REQUEST_DISTRIBUTION_DEFAULT = "uniform";

const string CoreWorkload::ZERO_PADDING_PROPERTY = "zeropadding";
const string CoreWorkload::ZERO_PADDING_DEFAULT = "20";

const string CoreWorkload::MAX_SCAN_LENGTH_PROPERTY = "maxscanlength";
const string CoreWorkload::MAX_SCAN_LENGTH_DEFAULT = "1000";

const string CoreWorkload::SCAN_LENGTH_DISTRIBUTION_PROPERTY =
    "scanlengthdistribution";
const string CoreWorkload::SCAN_LENGTH_DISTRIBUTION_DEFAULT = "uniform";

const string CoreWorkload::INSERT_ORDER_PROPERTY = "insertorder";
const string CoreWorkload::INSERT_ORDER_DEFAULT = "hashed";

const string CoreWorkload::INSERT_START_PROPERTY = "insertstart";
const string CoreWorkload::INSERT_START_DEFAULT = "0";

const string CoreWorkload::RECORD_COUNT_PROPERTY = "recordcount";
const string CoreWorkload::OPERATION_COUNT_PROPERTY = "operationcount";

void CoreWorkload::InitLoadWorkload(const utils::Properties &p, unsigned int nthreads, unsigned int this_thread, BatchedCounterGenerator *key_generator) {
  (void)nthreads;
  table_name_ = p.GetProperty(TABLENAME_PROPERTY,TABLENAME_DEFAULT);

  field_count_ = std::stoi(p.GetProperty(FIELD_COUNT_PROPERTY,
                                         FIELD_COUNT_DEFAULT));
  field_len_generator_ = GetFieldLenGenerator(p);

  record_count_ = std::stoi(p.GetProperty(RECORD_COUNT_PROPERTY));

  zero_padding_ = std::stoi(p.GetProperty(ZERO_PADDING_PROPERTY, ZERO_PADDING_DEFAULT));

  if (p.GetProperty(INSERT_ORDER_PROPERTY, INSERT_ORDER_DEFAULT) == "hashed") {
    ordered_inserts_ = false;
  } else {
    ordered_inserts_ = true;
  }

  generator_.seed(this_thread * 3423452437 + 8349344563457);

#ifdef YCSB_C_VALUE_GENERATOR_COMPRESSIBLE_50
  const size_t max_field_length = static_cast<size_t>(std::stoull(
      p.GetProperty(FIELD_LENGTH_PROPERTY, FIELD_LENGTH_DEFAULT)));
  InitValueCorpus(this_thread, max_field_length);
#endif

  insert_key_sequence_.Set(record_count_);

  key_generator_ = key_generator;
  key_batch_start_ = key_generator_->Next();
  key_generator_batch_.Set(key_batch_start_);
  batch_remaining_ = key_generator_->BatchSize();
}


void CoreWorkload::InitRunWorkload(const utils::Properties &p, unsigned int nthreads, unsigned int this_thread) {
  (void)nthreads;
  generator_.seed(this_thread * 3423452437 + 8349344563457);

  double read_proportion = std::stod(p.GetProperty(READ_PROPORTION_PROPERTY,
                                                   READ_PROPORTION_DEFAULT));
  double update_proportion = std::stod(p.GetProperty(UPDATE_PROPORTION_PROPERTY,
                                                     UPDATE_PROPORTION_DEFAULT));
  double insert_proportion = std::stod(p.GetProperty(INSERT_PROPORTION_PROPERTY,
                                                     INSERT_PROPORTION_DEFAULT));
  double scan_proportion = std::stod(p.GetProperty(SCAN_PROPORTION_PROPERTY,
                                                   SCAN_PROPORTION_DEFAULT));
  double readmodifywrite_proportion = std::stod(p.GetProperty(
      READMODIFYWRITE_PROPORTION_PROPERTY, READMODIFYWRITE_PROPORTION_DEFAULT));

  std::string request_dist = p.GetProperty(REQUEST_DISTRIBUTION_PROPERTY,
                                           REQUEST_DISTRIBUTION_DEFAULT);
  int max_scan_len = std::stoi(p.GetProperty(MAX_SCAN_LENGTH_PROPERTY,
                                             MAX_SCAN_LENGTH_DEFAULT));
  std::string scan_len_dist = p.GetProperty(SCAN_LENGTH_DISTRIBUTION_PROPERTY,
                                            SCAN_LENGTH_DISTRIBUTION_DEFAULT);

  read_all_fields_ = utils::StrToBool(p.GetProperty(READ_ALL_FIELDS_PROPERTY,
                                                    READ_ALL_FIELDS_DEFAULT));
  write_all_fields_ = utils::StrToBool(p.GetProperty(WRITE_ALL_FIELDS_PROPERTY,
                                                     WRITE_ALL_FIELDS_DEFAULT));

  if (read_proportion > 0) {
    op_chooser_.AddValue(READ, read_proportion);
  }
  if (update_proportion > 0) {
    op_chooser_.AddValue(UPDATE, update_proportion);
  }
  if (insert_proportion > 0) {
    op_chooser_.AddValue(INSERT, insert_proportion);
  }
  if (scan_proportion > 0) {
    op_chooser_.AddValue(SCAN, scan_proportion);
  }
  if (readmodifywrite_proportion > 0) {
    op_chooser_.AddValue(READMODIFYWRITE, readmodifywrite_proportion);
  }

  if (request_dist == "uniform") {
    key_chooser_ = new UniformGenerator(generator_, 0, record_count_ - 1);

  } else if (request_dist == "zipfian") {
    // If the number of keys changes, we don't want to change popular keys.
    // So we construct the scrambled zipfian generator with a keyspace
    // that is larger than what exists at the beginning of the test.
    // If the generator picks a key that is not inserted yet, we just ignore it
    // and pick another key.
    int op_count = std::stoi(p.GetProperty(OPERATION_COUNT_PROPERTY));
    int new_keys = (int)(op_count * insert_proportion * 2); // a fudge factor
    key_chooser_ = new ScrambledZipfianGenerator(generator_, record_count_ + new_keys);

  } else if (request_dist == "latest") {
    key_chooser_ = new SkewedLatestGenerator(generator_, *key_generator_);

  } else {
    throw utils::Exception("Unknown request distribution: " + request_dist);
  }

  field_chooser_ = new UniformGenerator(generator_, 0, field_count_ - 1);

  if (scan_len_dist == "uniform") {
    scan_len_chooser_ = new UniformGenerator(generator_, 1, max_scan_len);
  } else if (scan_len_dist == "zipfian") {
    scan_len_chooser_ = new ZipfianGenerator(generator_, 1, max_scan_len);
  } else {
    throw utils::Exception("Distribution not allowed for scan length: " +
        scan_len_dist);
  }

  //batch_size_ = 1;
}

#ifdef YCSB_C_VALUE_GENERATOR_COMPRESSIBLE_50
void CoreWorkload::InitValueCorpus(unsigned int this_thread,
                                   size_t max_field_length) {
  value_corpus_ = &ycsbc::value_generator::SharedCompressible50Corpus();
  value_corpus_offset_ = 0;
  if (max_field_length > value_corpus_->size()) {
    throw utils::Exception(
        "Value length exceeds the shared compressible-0.5 corpus size");
  }

  if (this_thread == 0) {
    std::cerr << "#YCSB_C_VALUE_GENERATOR_COMPRESSIBLE_50"
              << " enabled; target_ratio="
              << ycsbc::value_generator::kCompressible50TargetRatio
              << "; shared_corpus_bytes=" << value_corpus_->size()
              << "; corpus_instances=1" << std::endl;
  }
}

void CoreWorkload::NextCorpusValue(std::string &value, size_t length) {
  if (value_corpus_ == NULL || length > value_corpus_->size()) {
    throw utils::Exception(
        "Value length exceeds the shared compressible-0.5 corpus size");
  }
  if (value_corpus_offset_ + length > value_corpus_->size()) {
    value_corpus_offset_ = 0;
  }

  value.assign(value_corpus_->data() + value_corpus_offset_, length);
  value_corpus_offset_ += length;
}
#endif

void CoreWorkload::DeInitRunWorkload() {
  delete key_chooser_;
  delete field_chooser_;
  delete scan_len_chooser_;
  // Have to set to NULL; Otherwise, destructor will delete them again.
  key_chooser_ = NULL;
  field_chooser_ = NULL;
  scan_len_chooser_ = NULL;
}

ycsbc::Generator<uint64_t> *CoreWorkload::GetFieldLenGenerator(
    const utils::Properties &p) {
  string field_len_dist = p.GetProperty(FIELD_LENGTH_DISTRIBUTION_PROPERTY,
                                        FIELD_LENGTH_DISTRIBUTION_DEFAULT);
  int field_len = std::stoi(p.GetProperty(FIELD_LENGTH_PROPERTY,
                                          FIELD_LENGTH_DEFAULT));
  if(field_len_dist == "constant") {
    return new ConstGenerator(field_len);
  } else if(field_len_dist == "uniform") {
    return new UniformGenerator(generator_, 1, field_len);
  } else if(field_len_dist == "zipfian") {
    return new ZipfianGenerator(generator_, 1, field_len);
  } else {
    throw utils::Exception("Unknown field length distribution: " +
        field_len_dist);
  }
}

void CoreWorkload::BuildValues(std::vector<ycsbc::DB::KVPair> &values) {
  values.clear();
  for (int i = 0; i < field_count_; ++i) {
    ycsbc::DB::KVPair pair;
    pair.first.append("field").append(std::to_string(i));
#ifdef YCSB_C_VALUE_GENERATOR_COMPRESSIBLE_50
    NextCorpusValue(pair.second, field_len_generator_->Next());
#else
    pair.second.append(field_len_generator_->Next(), uniform_letter_dist_(generator_));
#endif
    values.push_back(pair);
  }
}

void CoreWorkload::InitPairs(std::vector<ycsbc::DB::KVPair> &values) {
  for (int i = 0; i < field_count_; ++i) {
    ycsbc::DB::KVPair pair;
    pair.first.append("field").append(std::to_string(i));
    pair.second.append(field_len_generator_->Next(), '_');
    values.push_back(pair);
  }
}

void CoreWorkload::UpdateValues(std::vector<ycsbc::DB::KVPair> &values) {
  assert(values.size() == (unsigned int)field_count_);
  for (int i = 0; i < field_count_; ++i) {
#ifdef YCSB_C_VALUE_GENERATOR_COMPRESSIBLE_50
    NextCorpusValue(values[i].second, values[i].second.size());
#else
    values[i].second[0] = uniform_letter_dist_(generator_);
#endif
  }
}

void CoreWorkload::BuildUpdate(std::vector<ycsbc::DB::KVPair> &update) {
  ycsbc::DB::KVPair pair;
  pair.first.append(NextFieldName());
#ifdef YCSB_C_VALUE_GENERATOR_COMPRESSIBLE_50
  NextCorpusValue(pair.second, field_len_generator_->Next());
#else
  pair.second.append(field_len_generator_->Next(), uniform_letter_dist_(generator_));
#endif
  update.push_back(pair);
}
