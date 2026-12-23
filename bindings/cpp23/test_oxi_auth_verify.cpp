#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "oxi_auth_verify.hpp"
#include "nddev_auth.hpp"

using oxi::auth::verify::Status;
using oxi::auth::verify::Verifier;

[[noreturn]] static void fail(std::string_view what, std::string_view name) {
    std::cerr << what << ": " << name << "\n";
    std::exit(1);
}

/// Lines with tabs, written by `auth-vectors --live`.
static std::vector<std::vector<std::string>> read_lines(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        fail("cannot open", path);
    }
    std::vector<std::vector<std::string>> lines;
    for (std::string line; std::getline(file, line);) {
        std::vector<std::string> fields;
        size_t start = 0;
        for (size_t end = 0; end != std::string::npos; start = end + 1) {
            end = line.find('\t', start);
            fields.push_back(line.substr(start, end - start));
        }
        lines.push_back(std::move(fields));
    }
    return lines;
}

static std::string unhex(std::string_view text) {
    std::string bytes;
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        bytes.push_back(static_cast<char>(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
    }
    return bytes;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: " << argv[0] << " <live directory>\n";
        return 2;
    }
    const std::string directory = argv[1];
    if (oxi::auth::verify::abi_version() != OXI_AUTH_VERIFY_V1_ABI_VERSION) {
        fail("wrong ABI version", directory);
    }
    const auto legacy = nddev::auth::v1::Verifier::open("{}");
    if (nddev::auth::v1::abi_version() != NDDEV_AUTH_V1_ABI_VERSION ||
        legacy.has_value() || legacy.error() != nddev::auth::v1::Status::InvalidArgument ||
        static_cast<int32_t>(legacy.error()) != NDDEV_AUTH_STATUS_INVALID_ARGUMENT) {
        fail("deprecated nddev_auth.hpp compatibility mismatch", directory);
    }

    // 1. Policies: every good one opens, every bad one is refused.
    std::map<std::string, Verifier> verifiers;
    for (const auto& line : read_lines(directory + "/policies.tsv")) {
        auto opened = Verifier::open(line.at(2));
        if (opened.has_value() != (line.at(1) == "opens")) {
            fail("wrong answer for policy", line.at(0));
        }
        if (opened) {
            verifiers.emplace(line.at(0), std::move(*opened));
        } else if (opened.error() != Status::InvalidArgument) {
            fail("wrong status for policy", line.at(0));
        }
    }

    // 2. Tokens: status, reason and every byte of the answer.
    size_t tokens = 0;
    std::string person;
    for (const auto& line : read_lines(directory + "/tokens.tsv")) {
        const Verifier& verifier = verifiers.at(line.at(1));
        const std::string token = unhex(line.at(3));
        const auto answer = verifier.verify_with_reason(token);
        const auto plain = verifier.verify(token);
        if (line.at(2) == "accepted") {
            if (!answer || *answer != line.at(4) || !plain || *plain != line.at(4)) {
                fail("wrong answer", line.at(0));
            }
        } else if (answer || answer.error().status != Status::InvalidToken ||
                   answer.error().reason_name() != line.at(2) || plain ||
                   plain.error() != Status::InvalidToken) {
            fail("wrong refusal", line.at(0));
        }
        if (line.at(0) == "person") {
            person = token;
        }
        ++tokens;
    }
    if (tokens < 300 || person.empty()) {
        fail("the set is not complete", directory);
    }

    // 3. A verifier can be moved, and the old object is empty.
    Verifier first = std::move(verifiers.at("default"));
    verifiers.erase("default");
    Verifier v_moved = std::move(first);
    assert(!first.is_open() && first.raw_handle() == 0 && v_moved.is_open());
    assert(v_moved.refresh().has_value());
    assert(first.verify(person).error() == Status::InvalidHandle);

    // 4. Concurrent multi-threaded verify + explicit close synchronization check
    // (Raw handle copy exercised across threads while explicit close fires safely.)
    {
        const uint64_t raw = v_moved.raw_handle();
        std::atomic<size_t> verified_ok{0};
        std::vector<std::thread> workers;
        workers.reserve(6);
        for (int i = 0; i < 6; ++i) {
            workers.emplace_back([raw, &person, &verified_ok]() {
                std::vector<uint8_t> buf(OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES);
                for (int j = 0; j < 300; ++j) {
                    size_t written = 0;
                    const int32_t rc = oxi_auth_verify_v1_verify(
                        raw,
                        reinterpret_cast<const uint8_t*>(person.data()),
                        person.size(),
                        buf.data(),
                        buf.size(),
                        &written);
                    if (rc == OXI_AUTH_VERIFY_STATUS_OK) {
                        assert(written > 0);
                        verified_ok.fetch_add(1, std::memory_order_relaxed);
                    } else if (rc == OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE) {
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

    std::cout << "C++23 binding test passed: " << tokens << " tokens, moving, threads\n";
    return 0;
}
