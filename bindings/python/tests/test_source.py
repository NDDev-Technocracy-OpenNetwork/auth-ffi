"""Loading the keys: changes, strict TLS 1.3, a server that is down, invented key ids."""

import asyncio
import json
import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Generator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import override

import pytest
from test_vectors import JWKS, SETTINGS, TOKENS

from oxi_auth_verify import KeysUnavailable, Refused, Verifier
from oxi_auth_verify._keys import MAX_KEY_SET_BYTES
from oxi_auth_verify._source import KeySource, fetch_from, pause_after


def published(*kids: str, generation: str = "") -> str:
    x = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
    keys = ",".join(f'{{"kty":"OKP","crv":"Ed25519","kid":"{kid}","x":"{x}"}}' for kid in kids)
    return f'{{{generation}"keys":[{keys}]}}'


def _make_test_pki(directory: Path) -> tuple[Path, Path, Path]:
    """Generate an ephemeral CA and localhost server cert using OpenSSL."""
    ca_key = directory / "ca.key"
    ca_pem = directory / "ca.pem"
    srv_key = directory / "server.key"
    srv_csr = directory / "server.csr"
    srv_pem = directory / "server.pem"
    ext_file = directory / "ext.cnf"
    ext_file.write_text(
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_pem),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=Oxi Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_pem),
            "-days",
            "1",
            "-extfile",
            str(ext_file),
        ],
        check=True,
        capture_output=True,
    )
    return ca_pem, srv_pem, srv_key


@contextmanager
def _tls_jwks_server(
    srv_pem: Path,
    srv_key: Path,
    *,
    min_version: ssl.TLSVersion,
    max_version: ssl.TLSVersion,
    body: bytes,
) -> Generator[tuple[str, list[int]]]:
    hits = [0]

    class _TlsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            hits[0] += 1
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        @override
        def log_message(self, format: str, *args: object) -> None:
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = min_version
    ctx.maximum_version = max_version
    ctx.load_cert_chain(certfile=str(srv_pem), keyfile=str(srv_key))

    class _SilentTlsServer(ThreadingHTTPServer):
        @override
        def handle_error(self, request: object, client_address: object) -> None:
            pass

    with _SilentTlsServer(("127.0.0.1", 0), _TlsHandler) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}/jwks.json", hits
        finally:
            server.shutdown()
            thread.join(timeout=2)


def _parse_client_hello_versions(record: bytes) -> list[int]:
    assert len(record) >= 9 and record[0] == 0x16 and record[5] == 0x01
    pos = 9 + 2 + 32
    pos += 1 + record[pos]
    cipher_len = int.from_bytes(record[pos : pos + 2], "big")
    pos += 2 + cipher_len
    pos += 1 + record[pos]
    ext_total = int.from_bytes(record[pos : pos + 2], "big")
    pos += 2
    ext_end = pos + ext_total
    versions: list[int] = []
    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(record[pos : pos + 2], "big")
        ext_len = int.from_bytes(record[pos + 2 : pos + 4], "big")
        pos += 4
        data = record[pos : pos + ext_len]
        pos += ext_len
        if ext_type == 0x002B:
            list_len = data[0]
            versions.extend(
                int.from_bytes(data[i : i + 2], "big") for i in range(1, 1 + list_len, 2)
            )
    return versions


class Server:
    """A key server with its own clock. It answers only when the test opens the gate."""

    def __init__(self, text: str | None) -> None:
        self.text = text
        self.error: Exception = OSError("down")
        self.loads = 0
        self.now = 1000.0
        self.gate = threading.Event()
        self.gate.set()
        self.source = KeySource(
            self._fetch, refresh_interval=300, hard_ttl=3600, cooldown=30, clock=lambda: self.now
        )

    def _fetch(self) -> bytes:
        self.gate.wait()
        self.loads += 1
        if self.text is None:
            raise self.error
        return self.text.encode()

    def settle(self) -> None:
        loader = self.source._loader
        if loader is not None:
            loader.join()

    def kids(self) -> set[str]:
        """Ask without waiting, then let the background load finish."""
        keys = self.source.usable()
        self.settle()
        return set(keys or ())


def test_first_callers_share_one_load() -> None:
    server = Server(published("a"))
    server.gate.clear()
    with ThreadPoolExecutor(50) as threads:
        answers = [threads.submit(server.source.wait) for _ in range(50)]
        time.sleep(0.05)
        server.gate.set()
        assert all(set(answer.result()) == {"a"} for answer in answers)
    assert server.loads == 1


def test_new_key_arrives_in_the_background() -> None:
    server = Server(published("a"))
    server.source.wait()
    server.text = published("a", "b")
    server.now += 299
    assert server.kids() == {"a"}
    assert server.loads == 1
    server.now += 1
    server.gate.clear()
    # The load has not finished, but nobody waits for it.
    start = time.monotonic()
    assert set(server.source.wait()) == {"a"}
    assert time.monotonic() - start < 1
    server.gate.set()
    server.settle()
    assert server.kids() == {"a", "b"}
    assert server.loads == 2

    server.text = published("b")
    server.now += 300
    server.kids()
    assert server.kids() == {"b"}


def test_slow_server_gets_one_request_at_a_time() -> None:
    server = Server(published("a"))
    server.gate.clear()
    for _ in range(5):
        server.source.refresh()
        server.now += 30
    server.gate.set()
    server.settle()
    assert server.loads == 1


def test_unknown_keys_do_not_flood_the_server() -> None:
    server = Server(published("a"))
    server.source.wait()
    for i in range(1000):  # in 100 seconds
        if i == 500:
            server.text = None
        assert server.kids() == {"a"}
        server.source.refresh()
        server.settle()
        server.now += 0.1
    assert server.loads == 4


def test_pause_after_failures_grows() -> None:
    server = Server(None)
    with pytest.raises(KeysUnavailable):
        server.source.wait()
    for loads, pause in enumerate([1, 2, 4, 8, 16, 30, 30], start=1):
        for _ in range(pause * 8):
            with pytest.raises(KeysUnavailable):
                server.source.wait()
            assert server.loads == loads
            server.now += 0.125
        server.now += pause * 0.2
        with pytest.raises(KeysUnavailable):
            server.source.wait()
        assert server.loads == loads + 1

    # A good load ends the row: the next failure starts again with one second.
    server.text = published("a")
    server.now += 36
    server.source.wait()
    server.text = None
    server.now += 300
    server.kids()
    server.now += 1.2
    server.kids()
    assert server.loads == 9 + 2


@pytest.mark.parametrize(
    ("failures", "least"),
    [(1, 1), (2, 2), (3, 4), (4, 8), (5, 16), (6, 30), (7, 30), (1000, 30)],
)
def test_pause_is_random_and_never_shorter(failures: int, least: int) -> None:
    pauses = {pause_after(failures) for _ in range(100)}
    assert least <= min(pauses) <= max(pauses) <= least * 1.2
    assert len(pauses) > 50


def test_token_with_unknown_key_starts_a_load() -> None:
    server = Server(published("a"))
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    verifier._source = server.source
    for loads in (1, 2):
        with pytest.raises(Refused) as refused:
            verifier.verify(TOKENS["tokens"][0]["token"])
        assert refused.value.reason == "key_unknown"
        server.settle()
        assert server.loads == loads
        server.now += 30


def test_server_is_down() -> None:
    server = Server(published("a"))
    server.source.wait()
    server.text = None
    server.now += 300
    for _ in range(3300):
        assert server.kids() == {"a"}
        server.now += 1
    with pytest.raises(KeysUnavailable):
        server.source.wait()

    server.text = published("a")
    server.now += 36
    assert set(server.source.wait()) == {"a"}


def test_no_keys_yet() -> None:
    server = Server(None)
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    verifier._source = server.source
    for _ in range(20):
        # Without keys nothing is said about the token, not even that it is no token.
        with pytest.raises(KeysUnavailable):
            verifier.verify("junk")
        with pytest.raises(KeysUnavailable):
            asyncio.run(verifier.verify_async("junk"))
    assert server.loads == 1


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_unexpected_error_leads_to_a_pause_too() -> None:
    server = Server(None)
    server.error = RuntimeError("a mistake in the code")
    for _ in range(20):
        with pytest.raises(KeysUnavailable):
            server.source.wait()
    assert server.loads == 1


@pytest.mark.parametrize(
    "following",
    [
        "<html>",
        '{"keys":[]}',
        published("b", generation='"generation":6,'),
        published("b"),
        published("b", generation='"generation":7,'),
    ],
    ids=["error page", "no keys", "lower", "generation is gone", "same number, new keys"],
)
def test_bad_or_older_set_does_not_replace_the_keys(following: str) -> None:
    server = Server(published("a", generation='"generation":7,'))
    server.source.wait()
    server.text = following
    server.now += 300
    server.kids()
    assert server.kids() == {"a"}
    server.text = published("b", generation='"generation":8,')
    server.now += 30
    server.kids()
    assert server.kids() == {"b"}


def test_https_tls13_custom_ca_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_pem, srv_pem, srv_key = _make_test_pki(tmp_path)
    monkeypatch.setattr("time.time", lambda: TOKENS["now"])
    by_name = {case["name"]: case["token"] for case in TOKENS["tokens"]}

    with _tls_jwks_server(
        srv_pem,
        srv_key,
        min_version=ssl.TLSVersion.TLSv1_3,
        max_version=ssl.TLSVersion.TLSv1_3,
        body=JWKS.encode(),
    ) as (url, hits):
        # Untrusted self-signed CA must fail.
        monkeypatch.delenv("AUTH_CA_CERT", raising=False)
        with pytest.raises(OSError):
            fetch_from(url, timeout=2.0)

        # Explicit ca_cert file path works for Ed25519, ML-DSA-44, and ML-DSA-65.
        v_file = Verifier(jwks_uri=url, ca_cert=str(ca_pem), **SETTINGS)
        assert v_file.verify(by_name["person"]).kid == "access-1"
        assert v_file.verify(by_name["person_mldsa44"]).kid == "mldsa44-1"
        assert v_file.verify(by_name["person_mldsa65"]).kid == "mldsa65-1"

        # Inline tls_ca_pem works.
        v_pem = Verifier(jwks_uri=url, tls_ca_pem=ca_pem.read_text(), **SETTINGS)
        assert v_pem.verify(by_name["person_mldsa65"]).kid == "mldsa65-1"

        # AUTH_CA_CERT environment variable works without explicit ca_cert parameter.
        monkeypatch.setenv("AUTH_CA_CERT", str(ca_pem))
        v_env = Verifier(jwks_uri=url, **SETTINGS)
        assert v_env.verify(by_name["person"]).kid == "access-1"
        assert hits[0] >= 3


def test_https_refuses_tls12_only_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ca_pem, srv_pem, srv_key = _make_test_pki(tmp_path)
    monkeypatch.setattr("time.time", lambda: TOKENS["now"])
    token = TOKENS["tokens"][0]["token"]

    with _tls_jwks_server(
        srv_pem,
        srv_key,
        min_version=ssl.TLSVersion.TLSv1_2,
        max_version=ssl.TLSVersion.TLSv1_2,
        body=JWKS.encode(),
    ) as (url, hits):
        with pytest.raises(OSError):
            fetch_from(url, timeout=2.0, ca_cert=str(ca_pem))
        verifier = Verifier(jwks_uri=url, ca_cert=str(ca_pem), **SETTINGS)
        with pytest.raises(KeysUnavailable):
            verifier.verify(token)
        assert hits[0] == 0, "HTTP handler must never be reached over TLS 1.2"


def test_https_wire_client_hello_offers_only_tls13() -> None:
    captured = bytearray()
    ready = threading.Event()
    port_holder = [0]

    def listen() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port_holder[0] = srv.getsockname()[1]
            ready.set()
            srv.settimeout(3.0)
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(2.0)
                header = conn.recv(5)
                if len(header) == 5:
                    captured.extend(header)
                    record_len = int.from_bytes(header[3:5], "big")
                    while len(captured) < 5 + record_len:
                        chunk = conn.recv(5 + record_len - len(captured))
                        if not chunk:
                            break
                        captured.extend(chunk)

    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    assert ready.wait(timeout=2.0)
    with pytest.raises(OSError):
        fetch_from(f"https://127.0.0.1:{port_holder[0]}/jwks.json", timeout=1.0)
    thread.join(timeout=2.0)
    assert _parse_client_hello_versions(bytes(captured)) == [0x0304]


class _Handler(BaseHTTPRequestHandler):
    redirect_target_hits = 0

    def do_GET(self) -> None:
        if self.path == "/secret-target":
            type(self).redirect_target_hits += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(JWKS.encode())
            return
        redirects = {"/r301": 301, "/moved": 302, "/r303": 303, "/r307": 307, "/r308": 308}
        if self.path in redirects:
            self.send_response(redirects[self.path])
            self.send_header("Location", "/secret-target")
            self.end_headers()
            return
        if self.path == "/giant-cl":
            self.send_response(200)
            self.send_header("Content-Length", str(2 * 1024 * 1024))
            self.end_headers()
            try:
                self.wfile.write(bytes(2 * 1024 * 1024))
            except OSError:
                self.close_connection = True
            return
        statuses = {"/e500": 500, "/broken": 502, "/e503": 503, "/empty": 204}
        self.send_response(statuses.get(self.path, 200))
        self.end_headers()
        try:
            match self.path:
                case "/keys":
                    self.wfile.write(JWKS.encode())
                case "/endless":
                    while True:
                        self.wfile.write(bytes(65536))
                case "/drops":
                    for _ in range(100):
                        self.wfile.write(b" ")
                        time.sleep(0.05)
                case "/stall-after-byte":
                    time.sleep(0.2)
                    self.wfile.write(b"{")
                    self.wfile.flush()
                    time.sleep(1.0)
                case "/silent":
                    time.sleep(1)
        except OSError:
            self.close_connection = True

    @override
    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def web() -> Iterator[str]:
    with ThreadingHTTPServer(("127.0.0.1", 0), _Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()


@pytest.mark.parametrize(
    "path",
    [
        "/r301",
        "/moved",
        "/r303",
        "/r307",
        "/r308",
        "/e500",
        "/broken",
        "/e503",
        "/empty",
        "/giant-cl",
        "/silent",
        "/drops",
        "/stall-after-byte",
    ],
)
def test_fetch_fails(web: str, path: str) -> None:
    _Handler.redirect_target_hits = 0
    start = time.monotonic()
    with pytest.raises(OSError):
        fetch_from(web + path, timeout=0.3)
    elapsed = time.monotonic() - start
    assert elapsed < 0.48, f"{path} took {elapsed:.3f}s"
    assert _Handler.redirect_target_hits == 0


def test_fetch(web: str) -> None:
    assert fetch_from(f"{web}/keys", timeout=5) == JWKS.encode()
    assert len(fetch_from(f"{web}/endless", timeout=5)) == MAX_KEY_SET_BYTES + 1


def test_verify_with_keys_from_the_network(web: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("time.time", lambda: TOKENS["now"])
    verifier = Verifier(jwks_uri=f"{web}/keys", **SETTINGS)
    cases = [case for case in TOKENS["tokens"] if case["policy"] == "default"]

    def accepted(token: str) -> bool:
        try:
            verifier.verify(token)
        except Refused:
            return False
        return True

    with ThreadPoolExecutor(8) as threads:
        answers = threads.map(accepted, [case["token"] for case in cases])
        assert list(answers) == [case["accept"] for case in cases]


def test_first_call_does_not_stop_the_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("time.time", lambda: TOKENS["now"])
    server = Server(JWKS)
    server.gate.clear()
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    verifier._source = server.source
    token = TOKENS["tokens"][0]["token"]

    async def run() -> None:
        first = asyncio.create_task(verifier.verify_async(token))
        await asyncio.sleep(0.05)
        assert not first.done()
        server.gate.set()  # reached only if the loop still runs
        assert (await first).kid == "access-1"
        assert (await verifier.verify_async(token)).kid == "access-1"

    asyncio.run(run())
    assert server.loads == 1


def test_key_rotation_overlap_verifies_real_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    x1 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
    x2 = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E"

    def jwks_of(generation: int, *pairs: tuple[str, str]) -> str:
        keys = ",".join(
            f'{{"kty":"OKP","crv":"Ed25519","kid":"{kid}","x":"{x}"}}' for kid, x in pairs
        )
        return f'{{"generation":{generation},"keys":[{keys}]}}'

    monkeypatch.setattr("time.time", lambda: TOKENS["now"])
    by_name = {case["name"]: case["token"] for case in TOKENS["tokens"]}
    v1_token = by_name["person"]
    v2_token = by_name["second_key"]

    server = Server(jwks_of(1, ("access-1", x1)))
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    verifier._source = server.source

    # Phase 1: only access-1 is published.
    assert verifier.verify(v1_token).kid == "access-1"
    with pytest.raises(Refused) as err:
        verifier.verify(v2_token)
    assert err.value.reason == "key_unknown"
    server.settle()

    # Phase 2: overlap publishes both access-1 and access-2.
    server.text = jwks_of(2, ("access-1", x1), ("access-2", x2))
    server.now += 31
    with pytest.raises(Refused) as err:
        verifier.verify(v2_token)
    assert err.value.reason == "key_unknown"
    server.settle()
    assert verifier.verify(v1_token).kid == "access-1"
    assert verifier.verify(v2_token).kid == "access-2"

    # Phase 3: cutover retires access-1, keeping only access-2.
    server.text = jwks_of(3, ("access-2", x2))
    server.now += 300
    assert verifier.verify(v2_token).kid == "access-2"
    server.settle()
    assert verifier.verify(v2_token).kid == "access-2"
    with pytest.raises(Refused) as err:
        verifier.verify(v1_token)
    assert err.value.reason == "key_unknown"


def test_concurrent_unknown_kids_coalesce_and_respect_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("time.time", lambda: TOKENS["now"])
    by_name = {case["name"]: case["token"] for case in TOKENS["tokens"]}
    v2_token = by_name["second_key"]
    server = Server(published("access-1"))
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    verifier._source = server.source
    server.source.wait()
    server.now += 31
    server.gate.clear()

    def ask(_: int) -> str:
        try:
            verifier.verify(v2_token)
        except Refused as err:
            return err.reason
        return "accepted"

    with ThreadPoolExecutor(64) as threads:
        reasons = list(threads.map(ask, range(100)))
    assert reasons == ["key_unknown"] * 100
    server.gate.set()
    server.settle()
    assert server.loads == 2

    # Failure backoff > cooldown must not be bypassed by unknown kid.
    server.source._failures = 6
    server.source._pause = 36.0
    server.source._finished_at = server.now
    server.now += 31
    assert ask(0) == "key_unknown"
    server.settle()
    assert server.loads == 2


def test_malformed_jwks_and_foreign_algorithms_keep_valid_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    x1 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
    monkeypatch.setattr("time.time", lambda: TOKENS["now"])
    by_name = {case["name"]: case["token"] for case in TOKENS["tokens"]}
    v1_token = by_name["person"]

    mixed = json.dumps(
        {
            "generation": 1,
            "keys": [
                {"kty": "RSA", "kid": "rsa-1", "n": "AQAB", "e": "AQAB"},
                {"kty": "EC", "crv": "P-256", "kid": "access-1", "x": "AA", "y": "AA"},
                {"kty": "OKP", "crv": "Ed448", "kid": "ed448-1", "x": x1},
                {"kty": "OKP", "crv": "Ed25519", "use": "enc", "kid": "enc-1", "x": x1},
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "use": "sig",
                    "key_ops": ["verify"],
                    "kid": "access-1",
                    "x": x1,
                },
            ],
        }
    )
    server = Server(mixed)
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    verifier._source = server.source
    assert verifier.verify(v1_token).kid == "access-1"

    broken_cases = [
        json.dumps(
            {
                "generation": 2,
                "keys": [
                    {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "kid": "access-1",
                        "x": "!!!not-base64url!!!",
                    }
                ],
            }
        ),
        json.dumps(
            {
                "generation": 2,
                "keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "access-1", "x": "AAAA"}],
            }
        ),
        json.dumps(
            {
                "generation": 2,
                "keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "access-1", "x": f"{x1}A"}],
            }
        ),
        json.dumps(
            {
                "generation": 2,
                "keys": [
                    {"kty": "OKP", "crv": "Ed25519", "kid": "access-1", "x": x1},
                    {"kty": "OKP", "crv": "Ed25519", "kid": "bad-2", "x": "short"},
                ],
            }
        ),
        '{"keys":[truncated',
    ]
    for broken in broken_cases:
        server.text = broken
        server.now += 300
        assert verifier.verify(v1_token).kid == "access-1"
        server.settle()
        assert verifier.verify(v1_token).kid == "access-1"
