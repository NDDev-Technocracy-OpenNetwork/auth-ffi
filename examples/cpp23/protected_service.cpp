// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "oxi_auth_verify.hpp"

extern char** environ;

namespace {

using oxi::auth::verify::Failure;
using oxi::auth::verify::Status;
using oxi::auth::verify::Verifier;

constexpr size_t kMaxRequestBytes = 32768;
constexpr size_t kMaxCaPemBytes = 65536;
constexpr size_t kMaxTokenBytes = 8192;

volatile sig_atomic_t g_stop = 0;

void handle_stop_signal(int) noexcept {
    g_stop = 1;
}

bool set_cloexec(int fd) noexcept {
    const int flags = ::fcntl(fd, F_GETFD);
    return flags >= 0 && ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

class UniqueFd final {
public:
    UniqueFd() noexcept = default;
    explicit UniqueFd(int fd) noexcept : fd_(fd) {}
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.fd_, -1));
        }
        return *this;
    }
    ~UniqueFd() noexcept { reset(); }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

    void reset(int next = -1) noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = next;
    }

private:
    int fd_ = -1;
};

struct Config {
    uint16_t port = 0;
    std::string issuer;
    std::string audience;
    std::string jwks_url;
    std::optional<std::string> ca_cert_path;
    std::optional<std::string> me_url;
    Verifier verifier;
};

enum class MeStatus {
    Active,
    Revoked,
    Error,
};

char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool ascii_ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

bool is_jwt_chars(std::string_view s) noexcept {
    if (s.empty() || s.size() > kMaxTokenBytes) {
        return false;
    }
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        c == '-' || c == '_' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

void append_json_string(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20) {
                    char esc[7];
                    std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
                    out.append(esc, 6);
                } else {
                    out.push_back(ch);
                }
                break;
        }
    }
    out.push_back('"');
}

std::optional<std::string> read_file_bounded(const std::string& path, size_t max_bytes) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return std::nullopt;
    }
    std::string content;
    content.reserve(4096);
    char chunk[4096];
    while (file.read(chunk, sizeof(chunk)) || file.gcount() > 0) {
        const auto n = static_cast<size_t>(file.gcount());
        if (content.size() + n > max_bytes) {
            return std::nullopt;
        }
        content.append(chunk, n);
    }
    if (file.bad() || content.empty()) {
        return std::nullopt;
    }
    return content;
}

std::optional<std::string> build_policy_json(const Config& cfg) {
    std::string policy;
    policy.reserve(512);
    policy.append("{\"issuer\":");
    append_json_string(policy, cfg.issuer);
    policy.append(",\"audience\":");
    append_json_string(policy, cfg.audience);
    policy.append(",\"allowed_principal_kinds\":[\"interactive\",\"service\"]");
    policy.append(",\"jwks_uri\":");
    append_json_string(policy, cfg.jwks_url);
    if (cfg.ca_cert_path) {
        auto pem = read_file_bounded(*cfg.ca_cert_path, kMaxCaPemBytes);
        if (!pem) {
            std::cerr << "failed to read AUTH_CA_CERT: " << *cfg.ca_cert_path << "\n";
            return std::nullopt;
        }
        policy.append(",\"tls_ca_pem\":");
        append_json_string(policy, *pem);
    }
    policy.push_back('}');
    return policy;
}

void skip_ws(std::string_view buf, size_t& pos) noexcept {
    while (pos < buf.size() &&
           (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n')) {
        ++pos;
    }
}

bool skip_json_string(std::string_view buf, size_t& pos) noexcept {
    if (pos >= buf.size() || buf[pos] != '"') {
        return false;
    }
    ++pos;
    while (pos < buf.size()) {
        if (buf[pos] == '\\') {
            pos += 2;
            if (pos > buf.size()) {
                return false;
            }
            continue;
        }
        if (buf[pos] == '"') {
            ++pos;
            return true;
        }
        ++pos;
    }
    return false;
}

bool skip_json_value(std::string_view buf, size_t& pos) noexcept {
    skip_ws(buf, pos);
    if (pos >= buf.size()) {
        return false;
    }
    if (buf[pos] == '"') {
        return skip_json_string(buf, pos);
    }
    if (buf[pos] == '{' || buf[pos] == '[') {
        int depth = 0;
        while (pos < buf.size()) {
            const char cur = buf[pos];
            if (cur == '"') {
                if (!skip_json_string(buf, pos)) {
                    return false;
                }
                continue;
            }
            if (cur == '{' || cur == '[') {
                ++depth;
            } else if (cur == '}' || cur == ']') {
                --depth;
                ++pos;
                if (depth == 0) {
                    return true;
                }
                continue;
            }
            ++pos;
        }
        return false;
    }
    while (pos < buf.size() && buf[pos] != ',' && buf[pos] != '}' && buf[pos] != ']' &&
           buf[pos] != ' ' && buf[pos] != '\t' && buf[pos] != '\r' && buf[pos] != '\n') {
        ++pos;
    }
    return true;
}

// Extracts the raw JSON string literal (including quotes) for a top-level string field.
std::optional<std::string_view> json_find_top_string(
    std::string_view buf,
    std::string_view key) noexcept {
    size_t pos = 0;
    skip_ws(buf, pos);
    if (pos >= buf.size() || buf[pos] != '{') {
        return std::nullopt;
    }
    ++pos;
    while (pos < buf.size()) {
        skip_ws(buf, pos);
        if (pos >= buf.size() || buf[pos] == '}') {
            return std::nullopt;
        }
        const size_t k_start = pos;
        if (!skip_json_string(buf, pos)) {
            return std::nullopt;
        }
        const std::string_view raw_key = buf.substr(k_start + 1, pos - k_start - 2);
        skip_ws(buf, pos);
        if (pos >= buf.size() || buf[pos] != ':') {
            return std::nullopt;
        }
        ++pos;
        skip_ws(buf, pos);
        if (raw_key == key) {
            if (pos >= buf.size() || buf[pos] != '"') {
                return std::nullopt;
            }
            const size_t v_start = pos;
            if (!skip_json_string(buf, pos)) {
                return std::nullopt;
            }
            return buf.substr(v_start, pos - v_start);
        }
        if (!skip_json_value(buf, pos)) {
            return std::nullopt;
        }
        skip_ws(buf, pos);
        if (pos < buf.size() && buf[pos] == ',') {
            ++pos;
        }
    }
    return std::nullopt;
}

bool write_all_fd(int fd, std::string_view data) noexcept {
    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = ::write(fd, data.data() + sent, data.size() - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

void send_http_response(
    int client_fd,
    int code,
    std::string_view reason,
    std::string_view content_type,
    std::string_view body) {
    std::string header = "HTTP/1.1 " + std::to_string(code) + " " + std::string(reason) +
                         "\r\nContent-Type: " + std::string(content_type) +
                         "\r\nContent-Length: " + std::to_string(body.size()) +
                         "\r\nConnection: close\r\n\r\n";
    if (!write_all_fd(client_fd, header)) {
        return;
    }
    if (!body.empty()) {
        (void)write_all_fd(client_fd, body);
    }
}

void send_json_error(int client_fd, int code, std::string_view reason, std::string_view error) {
    std::string body = "{\"error\":\"";
    body.append(error);
    body.append("\"}");
    send_http_response(client_fd, code, reason, "application/json", body);
}

std::expected<std::string, Failure> verify_with_refresh(
    const Verifier& verifier,
    std::string_view token) {
    auto res = verifier.verify_with_reason(token);
    if (!res && res.error().status == Status::KeysetUnavailable) {
        for (int i = 0; i < 80 && !g_stop; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            res = verifier.verify_with_reason(token);
            if (res || res.error().status != Status::KeysetUnavailable) {
                break;
            }
        }
    }
    if (!res &&
        res.error().status == Status::InvalidToken &&
        res.error().reason == OXI_AUTH_VERIFY_REASON_KEY_UNKNOWN) {
        (void)verifier.refresh();
        for (int i = 0; i < 40 && !g_stop; ++i) {
            if (i == 16) {
                (void)verifier.refresh();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            res = verifier.verify_with_reason(token);
            if (res ||
                res.error().status != Status::InvalidToken ||
                res.error().reason != OXI_AUTH_VERIFY_REASON_KEY_UNKNOWN) {
                break;
            }
        }
    }
    return res;
}

// Checks live session revocation via GET $AUTH_ME_URL using curl without a shell.
MeStatus check_session_active(const Config& cfg, std::string_view token) {
    if (!is_jwt_chars(token)) {
        return MeStatus::Revoked;
    }

    int in_raw[2] = {-1, -1};
    int out_raw[2] = {-1, -1};
    if (::pipe(in_raw) != 0) {
        return MeStatus::Error;
    }
    UniqueFd in_read(in_raw[0]);
    UniqueFd in_write(in_raw[1]);
    if (::pipe(out_raw) != 0) {
        return MeStatus::Error;
    }
    UniqueFd out_read(out_raw[0]);
    UniqueFd out_write(out_raw[1]);

    (void)set_cloexec(in_read.get());
    (void)set_cloexec(in_write.get());
    (void)set_cloexec(out_read.get());
    (void)set_cloexec(out_write.get());

    posix_spawn_file_actions_t actions;
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return MeStatus::Error;
    }
    (void)::posix_spawn_file_actions_adddup2(&actions, in_read.get(), STDIN_FILENO);
    (void)::posix_spawn_file_actions_adddup2(&actions, out_write.get(), STDOUT_FILENO);
    (void)::posix_spawn_file_actions_addclose(&actions, in_read.get());
    (void)::posix_spawn_file_actions_addclose(&actions, in_write.get());
    (void)::posix_spawn_file_actions_addclose(&actions, out_read.get());
    (void)::posix_spawn_file_actions_addclose(&actions, out_write.get());

    std::vector<std::string> args = {
        "curl",
        "-sS",
        "-o", "/dev/null",
        "-w", "%{http_code}",
        "--connect-timeout", "3",
        "--max-time", "5",
        "--noproxy", "*",
        "--proto", "=https,http",
    };
    if (cfg.me_url->starts_with("https://")) {
        args.emplace_back("--tlsv1.3");
        if (cfg.ca_cert_path) {
            args.emplace_back("--cacert");
            args.push_back(*cfg.ca_cert_path);
        }
    }
    args.emplace_back("-K");
    args.emplace_back("-");
    args.emplace_back("--");
    args.push_back(*cfg.me_url);

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);

    pid_t pid = -1;
    const int spawn_rc = ::posix_spawnp(&pid, "curl", &actions, nullptr, argv.data(), environ);
    ::posix_spawn_file_actions_destroy(&actions);
    in_read.reset();
    out_write.reset();

    if (spawn_rc != 0) {
        std::cerr << "failed to spawn curl: " << std::strerror(spawn_rc) << "\n";
        return MeStatus::Error;
    }

    std::string cfg_line;
    cfg_line.reserve(token.size() + 40);
    cfg_line.append("header = \"Authorization: Bearer ");
    cfg_line.append(token);
    cfg_line.append("\"\n");
    const bool wrote = write_all_fd(in_write.get(), cfg_line);
    in_write.reset();

    std::string code_str;
    char tmp[32];
    for (;;) {
        const ssize_t n = ::read(out_read.get(), tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        if (code_str.size() < 16) {
            code_str.append(tmp, static_cast<size_t>(n));
        }
    }
    out_read.reset();

    int wstatus = 0;
    while (::waitpid(pid, &wstatus, 0) == -1 && errno == EINTR) {
    }

    if (!wrote || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        std::cerr << "AUTH_ME_URL check failed (curl exit="
                  << (WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1) << ")\n";
        return MeStatus::Error;
    }

    char* endptr = nullptr;
    const long http_code = std::strtol(code_str.c_str(), &endptr, 10);
    if (endptr == code_str.c_str() || *endptr != '\0') {
        return MeStatus::Error;
    }
    if (http_code == 200) {
        return MeStatus::Active;
    }
    if (http_code == 401 || http_code == 403) {
        std::cerr << "session rejected by AUTH_ME_URL (HTTP " << http_code << ")\n";
        return MeStatus::Revoked;
    }
    std::cerr << "unexpected AUTH_ME_URL status (HTTP " << http_code << ")\n";
    return MeStatus::Error;
}

std::optional<std::string_view> extract_bearer_token(std::string_view headers) noexcept {
    std::optional<std::string_view> found;
    size_t pos = 0;
    while (pos < headers.size()) {
        const size_t nl = headers.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
                                    ? headers.substr(pos)
                                    : headers.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? headers.size() : nl + 1;
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (line.empty()) {
            break;
        }
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) {
            continue;
        }
        if (!ascii_ieq(line.substr(0, colon), "Authorization")) {
            continue;
        }
        if (found) {
            return std::nullopt;
        }
        std::string_view val = line.substr(colon + 1);
        while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
            val.remove_prefix(1);
        }
        while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) {
            val.remove_suffix(1);
        }
        if (val.size() <= 7 || !ascii_ieq(val.substr(0, 6), "Bearer") ||
            (val[6] != ' ' && val[6] != '\t')) {
            return std::nullopt;
        }
        val.remove_prefix(7);
        while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
            val.remove_prefix(1);
        }
        if (val.empty()) {
            return std::nullopt;
        }
        for (const char ch : val) {
            const auto c = static_cast<unsigned char>(ch);
            if (c == ' ' || c == '\t' || c < 0x20 || c == 0x7f) {
                return std::nullopt;
            }
        }
        found = val;
    }
    return found;
}

void handle_protected(int client_fd, const Config& cfg, std::string_view headers) {
    const auto token = extract_bearer_token(headers);
    if (!token) {
        send_json_error(client_fd, 401, "Unauthorized", "unauthorized");
        return;
    }

    const auto verified = verify_with_refresh(cfg.verifier, *token);
    if (!verified) {
        if (verified.error().status == Status::KeysetUnavailable) {
            send_json_error(client_fd, 503, "Service Unavailable", "keyset_unavailable");
            return;
        }
        if (verified.error().status == Status::InvalidToken) {
            std::cerr << "token refused: " << verified.error().reason_name() << "\n";
        } else {
            std::cerr << "verifier error: status="
                      << static_cast<int32_t>(verified.error().status) << "\n";
        }
        send_json_error(client_fd, 401, "Unauthorized", "unauthorized");
        return;
    }

    if (cfg.me_url) {
        const MeStatus me = check_session_active(cfg, *token);
        if (me == MeStatus::Revoked) {
            send_json_error(client_fd, 401, "Unauthorized", "unauthorized");
            return;
        }
        if (me != MeStatus::Active) {
            send_json_error(client_fd, 503, "Service Unavailable", "auth_service_unavailable");
            return;
        }
    }

    const std::string_view json = *verified;
    const auto sub = json_find_top_string(json, "sub");
    const auto tenant_id = json_find_top_string(json, "tenant_id");
    const auto principal_kind = json_find_top_string(json, "principal_kind");
    const std::string_view place_id = json_find_top_string(json, "place_id").value_or("\"\"");
    if (!sub || !tenant_id || !principal_kind) {
        send_json_error(client_fd, 500, "Internal Server Error", "internal_error");
        return;
    }

    std::string body;
    body.reserve(sub->size() + tenant_id->size() + place_id.size() + principal_kind->size() + 64);
    body.append("{\"sub\":");
    body.append(*sub);
    body.append(",\"tenant_id\":");
    body.append(*tenant_id);
    body.append(",\"place_id\":");
    body.append(place_id);
    body.append(",\"principal_kind\":");
    body.append(*principal_kind);
    body.push_back('}');
    send_http_response(client_fd, 200, "OK", "application/json", body);
}

void handle_connection(int client_fd, const Config& cfg) {
    const struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    (void)::setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    std::string buf;
    buf.reserve(4096);
    size_t hdr_end = std::string::npos;
    char chunk[4096];
    while (buf.size() < kMaxRequestBytes) {
        const size_t space = std::min(sizeof(chunk), kMaxRequestBytes - buf.size());
        const ssize_t n = ::recv(client_fd, chunk, space, 0);
        if (n < 0) {
            if (errno == EINTR && !g_stop) {
                continue;
            }
            return;
        }
        if (n == 0) {
            break;
        }
        buf.append(chunk, static_cast<size_t>(n));
        hdr_end = buf.find("\r\n\r\n");
        if (hdr_end != std::string::npos) {
            break;
        }
        hdr_end = buf.find("\n\n");
        if (hdr_end != std::string::npos) {
            break;
        }
    }
    if (buf.empty()) {
        return;
    }
    if (hdr_end == std::string::npos) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }

    const size_t line_end = buf.find('\n');
    if (line_end == std::string::npos) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }
    std::string_view req_line(buf.data(), line_end);
    if (!req_line.empty() && req_line.back() == '\r') {
        req_line.remove_suffix(1);
    }

    const size_t sp1 = req_line.find(' ');
    if (sp1 == std::string_view::npos) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }
    const std::string_view method = req_line.substr(0, sp1);
    const size_t sp2 = req_line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos) {
        send_json_error(client_fd, 400, "Bad Request", "bad_request");
        return;
    }
    std::string_view path = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    if (const size_t q = path.find('?'); q != std::string_view::npos) {
        path = path.substr(0, q);
    }

    if (path == "/healthz") {
        if (method != "GET") {
            send_json_error(client_fd, 405, "Method Not Allowed", "method_not_allowed");
            return;
        }
        send_http_response(client_fd, 200, "OK", "text/plain", "ok");
        return;
    }
    if (path == "/protected") {
        if (method != "GET") {
            send_json_error(client_fd, 405, "Method Not Allowed", "method_not_allowed");
            return;
        }
        const size_t hdr_start = line_end + 1;
        const std::string_view headers =
            (hdr_end >= hdr_start) ? std::string_view(buf.data() + hdr_start, hdr_end - hdr_start)
                                   : std::string_view{};
        handle_protected(client_fd, cfg, headers);
        return;
    }

    send_json_error(client_fd, 404, "Not Found", "not_found");
}

std::optional<std::string> require_env(const char* name) {
    const char* val = std::getenv(name);
    if (!val || val[0] == '\0') {
        std::cerr << "missing required environment variable: " << name << "\n";
        return std::nullopt;
    }
    return std::string(val);
}

std::optional<std::string> optional_env(const char* name) {
    const char* val = std::getenv(name);
    if (!val || val[0] == '\0') {
        return std::nullopt;
    }
    return std::string(val);
}

bool valid_http_url(std::string_view url) noexcept {
    if (!url.starts_with("https://") && !url.starts_with("http://")) {
        return false;
    }
    for (const char ch : url) {
        const auto c = static_cast<unsigned char>(ch);
        if (c <= 0x20 || c == 0x7f) {
            return false;
        }
    }
    return true;
}

}  // namespace

int main() {
    const auto port_str = require_env("PORT");
    const auto issuer = require_env("AUTH_ISSUER");
    const auto audience = require_env("AUTH_AUDIENCE");
    const auto jwks_url = require_env("AUTH_JWKS_URL");
    if (!port_str || !issuer || !audience || !jwks_url) {
        return 2;
    }

    char* endptr = nullptr;
    const long port_long = std::strtol(port_str->c_str(), &endptr, 10);
    if (endptr == port_str->c_str() || *endptr != '\0' || port_long < 1 || port_long > 65535) {
        std::cerr << "invalid PORT: " << *port_str << "\n";
        return 2;
    }

    Config cfg;
    cfg.port = static_cast<uint16_t>(port_long);
    cfg.issuer = *issuer;
    cfg.audience = *audience;
    cfg.jwks_url = *jwks_url;
    cfg.ca_cert_path = optional_env("AUTH_CA_CERT");
    cfg.me_url = optional_env("AUTH_ME_URL");

    if (cfg.me_url && !valid_http_url(*cfg.me_url)) {
        std::cerr << "invalid AUTH_ME_URL: must be http:// or https:// without whitespace\n";
        return 2;
    }

    const uint32_t abi = oxi::auth::verify::abi_version();
    if ((abi >> 16) != (OXI_AUTH_VERIFY_V1_ABI_VERSION >> 16) ||
        (abi & 0xffffu) < (OXI_AUTH_VERIFY_V1_ABI_VERSION & 0xffffu)) {
        std::cerr << "incompatible liboxi_auth_verify ABI version: " << abi << "\n";
        return 1;
    }

    const auto policy = build_policy_json(cfg);
    if (!policy) {
        return 1;
    }

    auto opened = Verifier::open(*policy);
    if (!opened) {
        std::cerr << "Verifier::open failed: status="
                  << static_cast<int32_t>(opened.error()) << "\n";
        return 1;
    }
    cfg.verifier = std::move(*opened);

    std::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa {};
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)::sigaction(SIGINT, &sa, nullptr);
    (void)::sigaction(SIGTERM, &sa, nullptr);

    UniqueFd listen_fd(::socket(AF_INET, SOCK_STREAM, 0));
    if (!listen_fd.valid()) {
        std::perror("socket");
        return 1;
    }
    (void)set_cloexec(listen_fd.get());

    const int reuse = 1;
    (void)::setsockopt(listen_fd.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        return 1;
    }
    addr.sin_port = htons(cfg.port);

    if (::bind(listen_fd.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::perror("bind");
        return 1;
    }
    if (::listen(listen_fd.get(), 64) != 0) {
        std::perror("listen");
        return 1;
    }

    std::cerr << "listening on http://127.0.0.1:" << cfg.port << "\n" << std::flush;

    while (!g_stop) {
        const int raw_client = ::accept(listen_fd.get(), nullptr, nullptr);
        if (raw_client < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::perror("accept");
            break;
        }
        UniqueFd client_fd(raw_client);
        (void)set_cloexec(client_fd.get());
        handle_connection(client_fd.get(), cfg);
    }

    listen_fd.reset();
    (void)cfg.verifier.close();
    return 0;
}
