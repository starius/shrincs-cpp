#include <emp-ag2pc/emp-ag2pc.h>

#include <openssl/sha.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

constexpr int kKeyIdBytes = 32;
constexpr int kPkSeedBytes = 16;
constexpr int kMessageBytes = 32;
constexpr int kShareBytes = 16;
constexpr int kRBytes = 32;
constexpr int kHelloVersion = 1;
constexpr const char* kBackendName = "EMPAg2pc_ClassicalMaliciousRawTCP";
constexpr const char* kBackendId =
    "emp-ag2pc/classical-iknp-malicious/raw-netio";

struct Args {
  int party = 0;
  int port = 0;
  std::string peer;
  std::string circuitPath;
  std::string keyIdHex;
  std::string pkSeedHex;
  std::string messageHex;
  std::string prfShareHex;
  bool verbose = false;
};

struct Metrics {
  long long connectMs = 0;
  long long functionIndependentMs = 0;
  long long functionDependentMs = 0;
  long long onlineMs = 0;
  long long totalMs = 0;
  std::uint64_t sentBytes = 0;
};

struct Hello {
  std::uint8_t version = kHelloVersion;
  std::uint8_t party = 0;
  std::array<unsigned char, kKeyIdBytes> keyId{};
  std::array<unsigned char, SHA256_DIGEST_LENGTH> payloadHash{};
  std::array<unsigned char, SHA256_DIGEST_LENGTH> circuitHash{};
  std::array<unsigned char, SHA256_DIGEST_LENGTH> backendHash{};
};

std::vector<unsigned char> readFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    throw std::runtime_error("failed to open file: " + path);
  }
  return std::vector<unsigned char>(std::istreambuf_iterator<char>(in), {});
}

std::array<unsigned char, SHA256_DIGEST_LENGTH> sha256Bytes(
    const std::vector<unsigned char>& data) {
  std::array<unsigned char, SHA256_DIGEST_LENGTH> out{};
  SHA256(data.data(), data.size(), out.data());
  return out;
}

std::array<unsigned char, SHA256_DIGEST_LENGTH> sha256Bytes(
    const unsigned char* data, std::size_t size) {
  std::array<unsigned char, SHA256_DIGEST_LENGTH> out{};
  SHA256(data, size, out.data());
  return out;
}

std::array<unsigned char, SHA256_DIGEST_LENGTH> sha256String(
    const std::string& value) {
  return sha256Bytes(reinterpret_cast<const unsigned char*>(value.data()),
                     value.size());
}

int hexNibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

template <std::size_t N>
std::array<unsigned char, N> decodeHexFixed(const std::string& label,
                                            const std::string& hex) {
  if (hex.size() != N * 2) {
    throw std::runtime_error(label + " has wrong hex length");
  }
  std::array<unsigned char, N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    const int hi = hexNibble(hex[2 * i]);
    const int lo = hexNibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      throw std::runtime_error(label + " contains non-hex data");
    }
    out[i] = static_cast<unsigned char>((hi << 4) | lo);
  }
  return out;
}

std::string hexEncode(const unsigned char* data, std::size_t size) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (std::size_t i = 0; i < size; ++i) {
    out << std::setw(2) << static_cast<unsigned int>(data[i]);
  }
  return out.str();
}

bool isBitSet(const unsigned char* data, std::size_t bitIndex) {
  const std::size_t byteIndex = bitIndex / 8;
  const std::size_t offset = bitIndex % 8;
  return ((data[byteIndex] >> (7 - offset)) & 0x01U) != 0;
}

std::vector<bool> bytesToBits(const unsigned char* data, std::size_t size) {
  std::vector<bool> bits(size * 8, false);
  for (std::size_t i = 0; i < bits.size(); ++i) {
    bits[i] = isBitSet(data, i);
  }
  return bits;
}

std::array<unsigned char, kRBytes> bitsToBytes(const bool* bits,
                                               std::size_t bitCount) {
  if (bitCount != kRBytes * 8) {
    throw std::runtime_error("unexpected output bit count");
  }
  std::array<unsigned char, kRBytes> out{};
  for (std::size_t i = 0; i < bitCount; ++i) {
    if (bits[i]) {
      out[i / 8] |= static_cast<unsigned char>(1U << (7 - (i % 8)));
    }
  }
  return out;
}

Args parseArgs(int argc, char** argv) {
  Args args;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto requireValue = [&](const char* name) -> std::string {
      if (i + 1 >= argc) {
        throw std::runtime_error(std::string("missing value for ") + name);
      }
      return argv[++i];
    };

    if (arg == "--party") {
      args.party = std::stoi(requireValue("--party"));
    } else if (arg == "--port") {
      args.port = std::stoi(requireValue("--port"));
    } else if (arg == "--peer") {
      args.peer = requireValue("--peer");
    } else if (arg == "--circuit") {
      args.circuitPath = requireValue("--circuit");
    } else if (arg == "--key-id-hex") {
      args.keyIdHex = requireValue("--key-id-hex");
    } else if (arg == "--pk-seed-hex") {
      args.pkSeedHex = requireValue("--pk-seed-hex");
    } else if (arg == "--message-hex") {
      args.messageHex = requireValue("--message-hex");
    } else if (arg == "--prf-share-hex") {
      args.prfShareHex = requireValue("--prf-share-hex");
    } else if (arg == "--verbose") {
      args.verbose = true;
    } else {
      throw std::runtime_error("unknown argument: " + arg);
    }
  }

  if (args.party != emp::ALICE && args.party != emp::BOB) {
    throw std::runtime_error("--party must be 1 (ALICE) or 2 (BOB)");
  }
  if (args.port <= 0 || args.port > 65535) {
    throw std::runtime_error("--port must be in 1..65535");
  }
  if (args.party == emp::BOB && args.peer.empty()) {
    throw std::runtime_error("--peer is required for party 2");
  }
  if (args.circuitPath.empty() || args.keyIdHex.empty() ||
      args.pkSeedHex.empty() || args.messageHex.empty() ||
      args.prfShareHex.empty()) {
    throw std::runtime_error(
        "--circuit, --key-id-hex, --pk-seed-hex, --message-hex, and "
        "--prf-share-hex are required");
  }
  return args;
}

Hello buildHello(
    int party, const std::array<unsigned char, kKeyIdBytes>& keyId,
    const std::array<unsigned char, kPkSeedBytes>& pkSeed,
    const std::array<unsigned char, kMessageBytes>& message,
    const std::vector<unsigned char>& circuitBytes) {
  Hello hello;
  hello.party = static_cast<std::uint8_t>(party);
  hello.keyId = keyId;

  std::vector<unsigned char> payload;
  payload.insert(payload.end(), pkSeed.begin(), pkSeed.end());
  payload.insert(payload.end(), message.begin(), message.end());
  hello.payloadHash = sha256Bytes(payload);
  hello.circuitHash = sha256Bytes(circuitBytes);
  hello.backendHash = sha256String(kBackendId);
  return hello;
}

void exchangeHello(emp::NetIO& io, int party, const Hello& local) {
  Hello remote;
  if (party == emp::ALICE) {
    io.send_data(&local, sizeof(local));
    io.flush();
    io.recv_data(&remote, sizeof(remote));
  } else {
    io.recv_data(&remote, sizeof(remote));
    io.send_data(&local, sizeof(local));
    io.flush();
  }

  if (remote.version != kHelloVersion) {
    throw std::runtime_error("hello version mismatch");
  }
  if (remote.party == local.party) {
    throw std::runtime_error("peer reported the same party index");
  }
  if (remote.keyId != local.keyId || remote.payloadHash != local.payloadHash ||
      remote.circuitHash != local.circuitHash ||
      remote.backendHash != local.backendHash) {
    throw std::runtime_error("peer hello mismatch");
  }
}

void fillAliceInput(bool* input,
                    const std::array<unsigned char, kShareBytes>& share) {
  std::fill(input, input + (kShareBytes * 8), false);
  const auto bits = bytesToBits(share.data(), share.size());
  for (std::size_t i = 0; i < bits.size(); ++i) {
    input[i] = bits[i];
  }
}

void fillBobInput(
    bool* input, const std::array<unsigned char, kPkSeedBytes>& pkSeed,
    const std::array<unsigned char, kMessageBytes>& message,
    const std::array<unsigned char, kShareBytes>& share) {
  const auto pkBits = bytesToBits(pkSeed.data(), pkSeed.size());
  const auto msgBits = bytesToBits(message.data(), message.size());
  const auto shareBits = bytesToBits(share.data(), share.size());

  std::size_t pos = 0;
  for (bool bit : pkBits) {
    input[pos++] = bit;
  }
  for (bool bit : msgBits) {
    input[pos++] = bit;
  }
  for (bool bit : shareBits) {
    input[pos++] = bit;
  }
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const auto args = parseArgs(argc, argv);
    const auto keyId = decodeHexFixed<kKeyIdBytes>("key id", args.keyIdHex);
    const auto pkSeed = decodeHexFixed<kPkSeedBytes>("pk_seed", args.pkSeedHex);
    const auto message =
        decodeHexFixed<kMessageBytes>("message", args.messageHex);
    const auto prfShare =
        decodeHexFixed<kShareBytes>("prf share", args.prfShareHex);
    const auto circuitBytes = readFile(args.circuitPath);
    const auto hello = buildHello(args.party, keyId, pkSeed, message,
                                  circuitBytes);

    Metrics metrics;
    const auto totalStart = Clock::now();
    const auto connectStart = Clock::now();
    emp::NetIO io(args.party == emp::ALICE ? nullptr : args.peer.c_str(),
                  args.port, true);
    io.set_nodelay();
    exchangeHello(io, args.party, hello);
    metrics.connectMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                            Clock::now() - connectStart)
                            .count();

    emp::BristolFormat circuit(args.circuitPath.c_str());
    if (circuit.n1 != 512 || circuit.n2 != 128 || circuit.n3 != 256) {
      throw std::runtime_error("unexpected prf_msg circuit shape");
    }

    std::ostringstream captured;
    auto* originalBuf = std::cout.rdbuf(captured.rdbuf());

    emp::C2PC<emp::NetIO> twopc(&io, args.party, &circuit);
    io.flush();

    auto stageStart = Clock::now();
    twopc.function_independent();
    io.flush();
    metrics.functionIndependentMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                              stageStart)
            .count();

    stageStart = Clock::now();
    twopc.function_dependent();
    io.flush();
    metrics.functionDependentMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                              stageStart)
            .count();

    auto localInput = std::make_unique<bool[]>(circuit.n1 + circuit.n2);
    std::fill(localInput.get(), localInput.get() + circuit.n1 + circuit.n2,
              false);
    if (args.party == emp::ALICE) {
      fillAliceInput(localInput.get() + circuit.n1, prfShare);
    } else {
      fillBobInput(localInput.get(), pkSeed, message, prfShare);
    }

    auto output = std::make_unique<bool[]>(circuit.n3);
    std::fill(output.get(), output.get() + circuit.n3, false);
    stageStart = Clock::now();
    twopc.online(localInput.get(), output.get(), true);
    metrics.onlineMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                              stageStart)
            .count();

    std::cout.rdbuf(originalBuf);
    if (!captured.str().empty()) {
      std::cerr << captured.str();
    }

    metrics.sentBytes = io.counter;
    metrics.totalMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                          Clock::now() - totalStart)
                          .count();

    const auto r = bitsToBytes(output.get(), circuit.n3);
    std::cout << hexEncode(r.data(), r.size()) << "\n";
    std::cerr << "backend=" << kBackendName << "\n";
    std::cerr << "backend_id=" << kBackendId << "\n";
    std::cerr << "pq_friendly_ot=false\n";
    std::cerr << "authenticated_garbled_gc=true\n";
    std::cerr << "security_target_pq_malicious_abort=false\n";
    std::cerr << "connect_ms=" << metrics.connectMs << "\n";
    std::cerr << "function_independent_ms=" << metrics.functionIndependentMs
              << "\n";
    std::cerr << "function_dependent_ms=" << metrics.functionDependentMs
              << "\n";
    std::cerr << "online_ms=" << metrics.onlineMs << "\n";
    std::cerr << "total_ms=" << metrics.totalMs << "\n";
    std::cerr << "sent_bytes=" << metrics.sentBytes << "\n";
    std::cerr << "circuit_path=" << args.circuitPath << "\n";
    std::cerr << "circuit_gates=" << circuit.num_gate << "\n";
    std::cerr << "circuit_wires=" << circuit.num_wire << "\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << "\n";
    return 1;
  }
}
