#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "nddev_auth.hpp"

using nddev::auth::v1::Status;
using nddev::auth::v1::Verifier;

static std::string read_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    assert(ifs.is_open());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

static std::string extract_token(const std::string& json, std::string_view name) {
    const std::string needle = "\"name\": \"" + std::string(name) + "\"";
    const auto pos = json.find(needle);
    assert(pos != std::string::npos);
    const std::string key = "\"token\": \"";
    const auto tok_pos = json.find(key, pos);
    assert(tok_pos != std::string::npos);
    const auto start = tok_pos + key.size();
    const auto end = json.find('"', start);
    assert(end != std::string::npos);
    return json.substr(start, end - start);
}

static std::string make_policy(const std::string& jwks_json) {
    return "{\"issuer\":\"https://issuer.example.test\","
           "\"audience\":\"https://api.example.test\","
           "\"clock_skew_secs\":30,"
           "\"max_token_lifetime_secs\":3600,"
           "\"max_token_bytes\":16384,"
           "\"static_jwks\":" +
           jwks_json + "}";
}

int main(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "usage: " << argv[0]
                  << " <jwks_primary.json> <jwks_rotated.json> <live_vectors.json>\n";
        return 2;
    }

    assert(nddev::auth::v1::abi_version() == 0x00010000u);

    const std::string primary_jwks = read_file(argv[1]);
    const std::string rotated_jwks = read_file(argv[2]);
    const std::string vectors_json = read_file(argv[3]);

    // 1. Open and test move-only RAII semantics
    auto v1_res = Verifier::open(make_policy(primary_jwks));
    assert(v1_res.has_value());
    Verifier v1 = std::move(*v1_res);
    assert(v1.is_open());

    Verifier v_moved = std::move(v1);
    assert(!v1.is_open());
    assert(v1.raw_handle() == 0);
    assert(v_moved.is_open());
    assert(v_moved.refresh().has_value());

    // Moved-from verifier rejects verify cleanly
    const std::string tok_min = extract_token(vectors_json, "valid_primary_minimal");
    auto stale_res = v1.verify(tok_min);
    assert(!stale_res.has_value());
    assert(stale_res.error() == Status::InvalidHandle);

    // 2. Positive vectors including Unicode claims and rotated k2
    auto ok_min = v_moved.verify(tok_min);
    assert(ok_min.has_value());
    assert(ok_min->find("\"schema_version\":1") != std::string::npos);
    assert(ok_min->find("\"sub\":\"user-123\"") != std::string::npos);

    const std::string tok_full = extract_token(vectors_json, "valid_primary_full_claims");
    auto ok_full = v_moved.verify(tok_full);
    assert(ok_full.has_value());
    assert(ok_full->find("\"tenant\":\"tenant-alpha\"") != std::string::npos);
    assert(ok_full->find("user-\xc3\xbc\xc3\xb1\xc3\xae\xc3\xa7\xc3\xb8\x64\xc3\xa9") != std::string::npos);

    auto v_rot_res = Verifier::open(make_policy(rotated_jwks));
    assert(v_rot_res.has_value());
    Verifier v_rot = std::move(*v_rot_res);
    const std::string tok_k2 = extract_token(vectors_json, "valid_rotated_k2");
    assert(v_moved.verify(tok_k2).error() == Status::InvalidToken);
    assert(v_rot.verify(tok_k2).has_value());

    // 3. Negative vectors
    const std::vector<std::string_view> negatives = {
        "invalid_expired",
        "invalid_future_nbf",
        "invalid_wrong_issuer",
        "invalid_wrong_audience",
        "invalid_wrong_typ_jwt",
        "invalid_wrong_alg_none",
        "invalid_duplicate_header_json_key",
        "invalid_duplicate_payload_json_key",
        "invalid_jwk_header_injection",
        "invalid_unknown_kid",
        "invalid_tampered_signature",
        "invalid_malformed_base64url_padding",
        "invalid_oversized_token",
        "invalid_id_token_substitution_nonce",
    };

    for (auto name : negatives) {
        const std::string tok = extract_token(vectors_json, name);
        auto res = v_moved.verify(tok);
        if (res.has_value() || res.error() != Status::InvalidToken) {
            const int32_t st = res.has_value()
                                   ? static_cast<int32_t>(Status::Ok)
                                   : static_cast<int32_t>(res.error());
            std::cerr << "negative vector failed: name=" << name << " status=" << st << "\n";
            std::abort();
        }
    }

    // 4. Concurrent multi-threaded verify + explicit close synchronization check
    // (Raw handle copy exercised across threads while explicit close fires safely.)
    {
        const uint64_t raw = v_moved.raw_handle();
        std::atomic<size_t> verified_ok{0};
        std::vector<std::thread> workers;
        workers.reserve(6);
        for (int i = 0; i < 6; ++i) {
            workers.emplace_back([raw, &tok_min, &verified_ok]() {
                std::vector<uint8_t> buf(NDDEV_AUTH_V1_MAX_OUTPUT_BYTES);
                for (int j = 0; j < 300; ++j) {
                    size_t written = 0;
                    const int32_t rc = nddev_auth_v1_verify(
                        raw,
                        reinterpret_cast<const uint8_t*>(tok_min.data()),
                        tok_min.size(),
                        buf.data(),
                        buf.size(),
                        &written);
                    if (rc == NDDEV_AUTH_STATUS_OK) {
                        assert(written > 0);
                        verified_ok.fetch_add(1, std::memory_order_relaxed);
                    } else if (rc == NDDEV_AUTH_STATUS_INVALID_HANDLE) {
                        assert(written == 0);
                        break;
                    } else {
                        assert(false && "unexpected status in concurrent C++23 verify/close");
                    }
                }
            });
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        assert(v_moved.close() == Status::Ok);
        for (auto& worker : workers) {
            worker.join();
        }
        // Idempotent second close on RAII wrapper
        assert(v_moved.close() == Status::Ok);
    }

    // Explicit RAII destructor closes v_rot cleanly on scope exit.
    std::cout << "C++23 binding test passed (RAII move-only + positive/negative vectors + concurrent verify/close)\n";
    return 0;
}
