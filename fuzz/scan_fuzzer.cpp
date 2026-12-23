// libFuzzer target for the scan and the repair of damaged files.
//
// The input does not hold a PAR2 file. It selects how to make the source
// files, the PAR2 set and the damage:
// - The source files are made of a few block patterns (zeros, one byte value,
//   seeded random data, a copy of an earlier block). Thus the set often has
//   the same block more than once, like real files.
// - The damage is like a download that lost articles: ranges of zeros, data
//   that moved, cut files, missing files.
// - The verify uses 1 to 4 threads, and can use data skipping, rename only,
//   in-place repair and an extra file.
// The checks:
// - Work: the bytes that the MD5 stream of the verifier hashed must stay in
//   proportion to the bytes on disk. A scan that hashes a full block for each
//   byte breaks this check. The stream also hashes the windows of the scan.
// - Result: verify must give success, "repair possible" or "repair not
//   possible". After a repair that verify called possible, each file must be
//   equal to its source.

#include "libpar2internal.h"

#include <fuzzer/FuzzedDataProvider.h>

#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;

namespace
{

// The work check: MD5 can hash each byte this many times, plus a fixed
// amount for each block. A verify and a repair with a verify after it hash
// each file a few times. A full block hash for each byte is more by a factor
// of the block size, which is at least 64 here.
constexpr unsigned long long kWorkPerByte = 16;
constexpr unsigned long long kWorkPerBlock = 16;

// The bytes that the MD5 streams of the verifier hashed
std::atomic<unsigned long long> md5bytes{0};

class CountingMD5Stream : public par2::ReferenceMD5Stream
{
public:
  void Update(const void *data, size_t length) override
  {
    md5bytes.fetch_add(length, std::memory_order_relaxed);
    par2::ReferenceMD5Stream::Update(data, length);
  }
};

[[noreturn]] void Fail(const char *what, const std::string &detail)
{
  std::fprintf(stderr, "FINDING: %s: %s\n", what, detail.c_str());
  std::fflush(stderr);
  std::abort();
}

void WriteFile(const fs::path &path, const Bytes &data)
{
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
}

bool ReadFile(const fs::path &path, Bytes &data)
{
  std::ifstream in(path, std::ios::binary);
  if (!in)
    return false;
  data.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  return true;
}

Bytes Pattern(FuzzedDataProvider &fdp, size_t length, const std::vector<Bytes> &earlier)
{
  switch (fdp.ConsumeIntegralInRange<int>(0, 3))
  {
  case 0:
    return Bytes(length, 0);
  case 1:
    return Bytes(length, fdp.ConsumeIntegral<unsigned char>());
  case 2:
  {
    std::mt19937 rng(fdp.ConsumeIntegral<unsigned int>());
    Bytes b(length);
    for (auto &c : b)
      c = static_cast<unsigned char>(rng());
    return b;
  }
  default:
    if (earlier.empty())
      return Bytes(length, 0);
    Bytes b = earlier[fdp.ConsumeIntegralInRange<size_t>(0, earlier.size() - 1)];
    b.resize(length, 0);
    return b;
  }
}

void Damage(FuzzedDataProvider &fdp, std::vector<Bytes> &files, std::vector<bool> &present, size_t blocksize)
{
  const int ops = fdp.ConsumeIntegralInRange<int>(0, 6);
  for (int op = 0; op < ops && fdp.remaining_bytes() > 0; op++)
  {
    const size_t f = fdp.ConsumeIntegralInRange<size_t>(0, files.size() - 1);
    Bytes &d = files[f];
    const size_t off = d.empty() ? 0 : fdp.ConsumeIntegralInRange<size_t>(0, d.size());
    const size_t len = fdp.ConsumeIntegralInRange<size_t>(1, 16 * blocksize);
    const size_t end = std::min(d.size(), off + len);
    switch (fdp.ConsumeIntegralInRange<int>(0, 7))
    {
    case 0: // an article that is filled with zeros
      std::fill(d.begin() + off, d.begin() + end, 0);
      break;
    case 1: // an article that is not there
      d.erase(d.begin() + off, d.begin() + end);
      break;
    case 2: // zeros put in
      d.insert(d.begin() + off, len, 0);
      break;
    case 3: // other data put in
    {
      std::mt19937 rng(fdp.ConsumeIntegral<unsigned int>());
      Bytes junk(len);
      for (auto &c : junk)
        c = static_cast<unsigned char>(rng());
      d.insert(d.begin() + off, junk.begin(), junk.end());
      break;
    }
    case 4: // the end of the file is not there
      d.resize(off);
      break;
    case 5: // a range that is there two times
    {
      Bytes copy(d.begin() + off, d.begin() + end);
      const size_t to = d.empty() ? 0 : fdp.ConsumeIntegralInRange<size_t>(0, d.size());
      d.insert(d.begin() + to, copy.begin(), copy.end());
      break;
    }
    case 6: // the file is not there
      present[f] = false;
      break;
    default: // the files have each other's names
    {
      const size_t g = fdp.ConsumeIntegralInRange<size_t>(0, files.size() - 1);
      std::swap(files[f], files[g]);
      bool pf = present[f];
      present[f] = present[g];
      present[g] = pf;
      break;
    }
    }
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);

  const size_t blocksize = 4 * fdp.ConsumeIntegralInRange<size_t>(16, 256); // 64 to 1024 bytes
  const size_t filecount = fdp.ConsumeIntegralInRange<size_t>(1, 3);
  const unsigned recoveryblocks = fdp.ConsumeIntegralInRange<unsigned>(0, 8);

  std::vector<Bytes> sources(filecount);
  std::vector<Bytes> blocks;
  for (auto &source : sources)
  {
    const size_t count = fdp.ConsumeIntegralInRange<size_t>(1, 24);
    for (size_t i = 0; i < count; i++)
    {
      const bool short_block = i + 1 == count && fdp.ConsumeBool();
      const size_t length = short_block ? fdp.ConsumeIntegralInRange<size_t>(1, blocksize) : blocksize;
      Bytes b = Pattern(fdp, length, blocks);
      source.insert(source.end(), b.begin(), b.end());
      blocks.push_back(std::move(b));
    }
  }

  static const fs::path dir = fs::path("/dev/shm") / ("par2-scan-fuzzer-" + std::to_string(getpid()));
  std::error_code ec;
  fs::remove_all(dir, ec);
  fs::create_directories(dir);

  std::vector<std::string> names;
  for (size_t i = 0; i < filecount; i++)
  {
    names.push_back((dir / ("f" + std::to_string(i) + ".bin")).string());
    WriteFile(names.back(), sources[i]);
  }
  const std::string parfile = (dir / "set.par2").string();

  {
    par2::Par2Creator creator(dir.string());
    creator.SetSourceFiles(names);
    creator.SetBlockSize(blocksize);
    creator.SetRecoveryBlockCount(recoveryblocks);
    creator.SetThreadCounts(1, 1);
    if (creator.Create(parfile) != par2::eSuccess)
      return 0;
  }

  std::vector<Bytes> damaged = sources;
  std::vector<bool> present(filecount, true);
  Damage(fdp, damaged, present, blocksize);

  // How the verify runs: threads, data skipping (-N, -S), rename only (-O),
  // in-place repair (-i), and an extra file (a copy of a source file under
  // another name, or other data).
  const unsigned threads = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
  const bool skipping = fdp.ConsumeBool();
  const unsigned long long leaway = skipping ? fdp.ConsumeIntegralInRange<unsigned long long>(0, 2 * blocksize) : 0;
  const bool renameonly = fdp.ConsumeBool();
  const bool inplace = fdp.ConsumeBool();
  const int extrakind = fdp.ConsumeIntegralInRange<int>(0, 2);
  std::vector<std::string> extrafiles;
  Bytes extra;
  if (extrakind == 1)
  {
    const size_t f = fdp.ConsumeIntegralInRange<size_t>(0, filecount - 1);
    extra = fdp.ConsumeBool() ? sources[f] : damaged[f];
  }
  else if (extrakind == 2)
  {
    extra = Pattern(fdp, fdp.ConsumeIntegralInRange<size_t>(1, 8 * blocksize), blocks);
  }
  if (extrakind != 0)
  {
    extrafiles.push_back((dir / "extra.bin").string());
    WriteFile(extrafiles.back(), extra);
  }

  unsigned long long ondisk = extra.size();
  for (size_t i = 0; i < filecount; i++)
  {
    if (present[i])
    {
      WriteFile(names[i], damaged[i]);
      ondisk += damaged[i].size();
    }
    else
    {
      fs::remove(names[i], ec);
    }
  }
  unsigned long long sourcebytes = 0;
  unsigned long long totalblocks = recoveryblocks;
  for (const auto &s : sources)
  {
    sourcebytes += s.size();
    totalblocks += (s.size() + blocksize - 1) / blocksize;
  }
  for (const auto &entry : fs::directory_iterator(dir))
    if (entry.path().extension() == ".par2")
      ondisk += entry.file_size();

  // To look at one input: PAR2_FUZZ_DUMP=DIR ./scan_fuzzer INPUT copies the
  // set and the damaged files to DIR before the verify.
  if (const char *dump = std::getenv("PAR2_FUZZ_DUMP"))
  {
    fs::remove_all(dump, ec);
    fs::copy(dir, dump, fs::copy_options::recursive);
  }

  md5bytes = 0;
  par2::Backends backends;
  backends.md5stream = []() { return std::unique_ptr<par2::MD5Stream>(new CountingMD5Stream()); };
  par2::Result verify;
  par2::Result repair = par2::eSuccess;
  {
    par2::Par2Verifier verifier(dir.string(), backends);
    verifier.SetThreadCounts(threads, threads);
    verifier.SetDataSkipping(skipping, leaway);
    verifier.SetRenameOnly(renameonly);
    verifier.SetInPlaceRepair(inplace);
    if (verifier.AddPar2File(parfile) != par2::eSuccess)
      Fail("AddPar2File", "the set that Par2Creator made does not load");
    verify = verifier.Verify(extrafiles);
    if (verify == par2::eRepairPossible)
      repair = verifier.Repair(true);
  }
  const unsigned long long work = md5bytes;
  const unsigned long long limit = kWorkPerByte * (ondisk + sourcebytes) + kWorkPerBlock * blocksize * totalblocks;

  const std::string summary = "blocksize " + std::to_string(blocksize) + ", files " + std::to_string(filecount) +
                              ", recovery blocks " + std::to_string(recoveryblocks) + ", bytes on disk " +
                              std::to_string(ondisk) + ", MD5 bytes " + std::to_string(work) + ", limit " +
                              std::to_string(limit) + ", verify " + std::to_string(verify) + ", repair " +
                              std::to_string(repair) + ", threads " + std::to_string(threads) + ", skipping " +
                              std::to_string(skipping) + " leaway " + std::to_string(leaway) + ", rename only " +
                              std::to_string(renameonly) + ", in place " + std::to_string(inplace) + ", extra file " +
                              std::to_string(extrakind);

  if (work > limit)
    Fail("too much work", summary);
  if (verify != par2::eSuccess && verify != par2::eRepairPossible && verify != par2::eRepairNotPossible)
    Fail("unexpected verify result", summary);
  if (verify == par2::eRepairPossible && repair != par2::eSuccess)
    Fail("verify said repair is possible, but repair failed", summary);
  if (verify == par2::eSuccess || verify == par2::eRepairPossible)
  {
    for (size_t i = 0; i < filecount; i++)
    {
      Bytes now;
      if (!ReadFile(names[i], now))
        Fail("a file is missing after verify or repair", names[i] + "; " + summary);
      if (now != sources[i])
        Fail("a file is not equal to its source after verify or repair", names[i] + "; " + summary);
    }
  }

  fs::remove_all(dir, ec);
  return 0;
}
