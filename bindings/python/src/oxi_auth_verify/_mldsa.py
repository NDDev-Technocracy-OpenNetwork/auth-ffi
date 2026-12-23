"""Pure-Python FIPS 204 ML-DSA-44 and ML-DSA-65 signature verification (RFC 9964).

Implements ``ML-DSA.Verify`` in pure mode with an empty context string using only the
standard library (``hashlib.shake_128`` and ``hashlib.shake_256``).
"""

import hashlib
import hmac
import threading
from dataclasses import dataclass

_Q = 8380417
_N = 256
_D = 13
_ZETA = 1753
_INV_N = 8347681  # 256^(-1) mod _Q
_RHO_BYTES = 32
_TR_BYTES = 64
_MU_BYTES = 64
_T1_POLY_BYTES = 320
_T1_GROUP_BYTES = 5
_Z18_BITS = 18
_Z18_GROUP_BYTES = 9
_Z20_BITS = 20
_Z20_GROUP_BYTES = 5
_W1_6_BITS = 6
_W1_4_BITS = 4
_SIGN_BYTES = 8
_SHAKE128_INITIAL = 840  # 5 rate blocks (168 * 5), enough for almost all RejNTTPoly draws
_SHAKE256_INITIAL = 272  # 2 rate blocks (136 * 2), enough for almost all SampleInBall draws
_EMPTY_CTX_PREFIX = b"\x00\x00"
_MASK_2 = 0x03
_MASK_4 = 0x0F
_MASK_6 = 0x3F
_MASK_7 = 0x7F
_MASK_8 = 0xFF
_POLY_STRIDE = 4
_POLY_PAIR = 2
_REJ_STRIDE = 3
_BITS_PER_BYTE = 8


def _bit_rev8(value: int) -> int:
    out = 0
    for _ in range(_BITS_PER_BYTE):
        out = (out << 1) | (value & 1)
        value >>= 1
    return out


_ZETAS: tuple[int, ...] = tuple(pow(_ZETA, _bit_rev8(i), _Q) for i in range(_N))


@dataclass(frozen=True, slots=True)
class _Params:
    k: int
    l_dim: int
    tau: int
    c_tilde_bytes: int
    gamma1: int
    gamma2: int
    beta: int
    omega: int
    z_bits: int
    w1_bits: int
    pk_bytes: int
    sig_bytes: int


PARAMS: dict[str, _Params] = {
    "ML-DSA-44": _Params(
        k=4,
        l_dim=4,
        tau=39,
        c_tilde_bytes=32,
        gamma1=1 << 17,
        gamma2=(_Q - 1) // 88,
        beta=78,
        omega=80,
        z_bits=_Z18_BITS,
        w1_bits=_W1_6_BITS,
        pk_bytes=1312,
        sig_bytes=2420,
    ),
    "ML-DSA-65": _Params(
        k=6,
        l_dim=5,
        tau=49,
        c_tilde_bytes=48,
        gamma1=1 << 19,
        gamma2=(_Q - 1) // 32,
        beta=196,
        omega=55,
        z_bits=_Z20_BITS,
        w1_bits=_W1_4_BITS,
        pk_bytes=1952,
        sig_bytes=3309,
    ),
}


type _Expanded = tuple[bytes, list[list[list[int]]], list[list[int]]]


class MlDsaVerifier:
    """Thread-safe ML-DSA-44 / ML-DSA-65 public key verifier with lazy matrix expansion."""

    def __init__(self, algorithm: str, raw: bytes) -> None:
        """Create a verifier for raw FIPS 204 public key bytes."""
        params = PARAMS.get(algorithm)
        if params is None or len(raw) != params.pk_bytes:
            raise ValueError("invalid ML-DSA public key")
        self._params = params
        self._raw = raw
        self._lock = threading.Lock()
        self._expanded: _Expanded | None = None

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify ``signature`` over ``message`` in pure mode with empty context (FIPS 204)."""
        params = self._params
        if len(signature) != params.sig_bytes:
            return False

        decoded = _decode_signature(signature, params)
        if decoded is None:
            return False
        c_tilde, z_polys, hints = decoded

        bound = params.gamma1 - params.beta
        if any(abs(coeff) >= bound for poly in z_polys for coeff in poly):
            return False

        tr, a_hat, t1_hat = self._expand()
        mu = hashlib.shake_256(tr + _EMPTY_CTX_PREFIX + message).digest(_MU_BYTES)
        c_hat = _ntt([coeff % _Q for coeff in _sample_in_ball(c_tilde, params.tau)])
        z_hat = [_ntt([coeff % _Q for coeff in poly]) for poly in z_polys]

        w1: list[list[int]] = []
        for r in range(params.k):
            row = a_hat[r]
            t1_r = t1_hat[r]
            acc = [0] * _N
            for s in range(params.l_dim):
                a_rs = row[s]
                z_s = z_hat[s]
                for j in range(_N):
                    acc[j] = (acc[j] + a_rs[j] * z_s[j]) % _Q
            for j in range(_N):
                acc[j] = (acc[j] - c_hat[j] * t1_r[j]) % _Q
            w_approx = _inv_ntt(acc)
            h_r = hints[r]
            w1.append([_use_hint(h_r[j], w_approx[j], params.gamma2) for j in range(_N)])

        w1_encoded = _encode_w1(w1, params.w1_bits)
        c_prime = hashlib.shake_256(mu + w1_encoded).digest(params.c_tilde_bytes)
        return hmac.compare_digest(c_tilde, c_prime)

    def _expand(self) -> _Expanded:
        expanded = self._expanded
        if expanded is not None:
            return expanded
        with self._lock:
            if self._expanded is None:
                params = self._params
                rho = self._raw[:_RHO_BYTES]
                t1 = _unpack_t1(self._raw[_RHO_BYTES:], params.k)
                tr = hashlib.shake_256(self._raw).digest(_TR_BYTES)
                a_hat = _expand_a(rho, params.k, params.l_dim)
                t1_hat = [_ntt([coeff << _D for coeff in poly]) for poly in t1]
                self._expanded = (tr, a_hat, t1_hat)
            return self._expanded


def _decode_signature(
    signature: bytes, params: _Params
) -> tuple[bytes, list[list[int]], list[list[int]]] | None:
    c_end = params.c_tilde_bytes
    z_poly_bytes = (_N * params.z_bits) // _BITS_PER_BYTE
    z_end = c_end + params.l_dim * z_poly_bytes
    c_tilde = signature[:c_end]
    z_polys = _unpack_z(signature[c_end:z_end], params.l_dim, params.gamma1, params.z_bits)
    hints = _unpack_hints(signature[z_end:], params.k, params.omega)
    if hints is None:
        return None
    return c_tilde, z_polys, hints


def _unpack_t1(data: bytes, k: int) -> list[list[int]]:
    polys: list[list[int]] = []
    for r in range(k):
        offset = r * _T1_POLY_BYTES
        chunk = data[offset : offset + _T1_POLY_BYTES]
        poly: list[int] = []
        for i in range(0, _T1_POLY_BYTES, _T1_GROUP_BYTES):
            b0, b1, b2, b3, b4 = chunk[i : i + _T1_GROUP_BYTES]
            poly.append(b0 | ((b1 & _MASK_2) << 8))
            poly.append((b1 >> 2) | ((b2 & _MASK_4) << 6))
            poly.append((b2 >> 4) | ((b3 & _MASK_6) << 4))
            poly.append((b3 >> 6) | (b4 << 2))
        polys.append(poly)
    return polys


def _unpack_z(data: bytes, l_dim: int, gamma1: int, z_bits: int) -> list[list[int]]:
    poly_bytes = (_N * z_bits) // _BITS_PER_BYTE
    polys: list[list[int]] = []
    for s in range(l_dim):
        chunk = data[s * poly_bytes : (s + 1) * poly_bytes]
        if z_bits == _Z18_BITS:
            polys.append(_unpack_z18(chunk, gamma1))
        else:
            polys.append(_unpack_z20(chunk, gamma1))
    return polys


def _unpack_z18(chunk: bytes, gamma1: int) -> list[int]:
    poly: list[int] = []
    for i in range(0, len(chunk), _Z18_GROUP_BYTES):
        b0, b1, b2, b3, b4, b5, b6, b7, b8 = chunk[i : i + _Z18_GROUP_BYTES]
        poly.append(gamma1 - (b0 | (b1 << 8) | ((b2 & _MASK_2) << 16)))
        poly.append(gamma1 - ((b2 >> 2) | (b3 << 6) | ((b4 & _MASK_4) << 14)))
        poly.append(gamma1 - ((b4 >> 4) | (b5 << 4) | ((b6 & _MASK_6) << 12)))
        poly.append(gamma1 - ((b6 >> 6) | (b7 << 2) | (b8 << 10)))
    return poly


def _unpack_z20(chunk: bytes, gamma1: int) -> list[int]:
    poly: list[int] = []
    for i in range(0, len(chunk), _Z20_GROUP_BYTES):
        b0, b1, b2, b3, b4 = chunk[i : i + _Z20_GROUP_BYTES]
        poly.append(gamma1 - (b0 | (b1 << 8) | ((b2 & _MASK_4) << 16)))
        poly.append(gamma1 - ((b2 >> 4) | (b3 << 4) | (b4 << 12)))
    return poly


def _unpack_hints(data: bytes, k: int, omega: int) -> list[list[int]] | None:
    hints: list[list[int]] = [[0] * _N for _ in range(k)]
    index = 0
    for i in range(k):
        limit = data[omega + i]
        if limit < index or limit > omega:
            return None
        first = index
        while index < limit:
            if index > first and data[index - 1] >= data[index]:
                return None
            hints[i][data[index]] = 1
            index += 1
    if any(data[j] != 0 for j in range(index, omega)):
        return None
    return hints


def _sample_in_ball(seed: bytes, tau: int) -> list[int]:
    xof = hashlib.shake_256(seed)
    stream_len = _SHAKE256_INITIAL
    stream = xof.digest(stream_len)
    signs = int.from_bytes(stream[:_SIGN_BYTES], "little")
    pos = _SIGN_BYTES
    poly = [0] * _N
    for i in range(_N - tau, _N):
        while True:
            if pos >= stream_len:
                stream_len *= 2
                stream = xof.digest(stream_len)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        poly[i] = poly[j]
        poly[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return poly


def _expand_a(rho: bytes, k: int, l_dim: int) -> list[list[list[int]]]:
    return [[_rej_ntt_poly(rho + bytes((s, r))) for s in range(l_dim)] for r in range(k)]


def _rej_ntt_poly(seed: bytes) -> list[int]:
    xof = hashlib.shake_128(seed)
    stream_len = _SHAKE128_INITIAL
    stream = xof.digest(stream_len)
    pos = 0
    poly: list[int] = []
    while len(poly) < _N:
        if pos + _REJ_STRIDE > stream_len:
            stream_len *= 2
            stream = xof.digest(stream_len)
        b0 = stream[pos]
        b1 = stream[pos + 1]
        b2 = stream[pos + 2] & _MASK_7
        pos += _REJ_STRIDE
        coeff = b0 | (b1 << 8) | (b2 << 16)
        if coeff < _Q:
            poly.append(coeff)
    return poly


def _ntt(coeffs: list[int]) -> list[int]:
    w = list(coeffs)
    k = 0
    length = _N // 2
    while length >= 1:
        for start in range(0, _N, 2 * length):
            k += 1
            zeta = _ZETAS[k]
            for j in range(start, start + length):
                t = (zeta * w[j + length]) % _Q
                w[j + length] = (w[j] - t) % _Q
                w[j] = (w[j] + t) % _Q
        length >>= 1
    return w


def _inv_ntt(coeffs: list[int]) -> list[int]:
    w = list(coeffs)
    k = _N
    length = 1
    while length < _N:
        for start in range(0, _N, 2 * length):
            k -= 1
            neg_zeta = _Q - _ZETAS[k]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % _Q
                w[j + length] = (neg_zeta * (t - w[j + length])) % _Q
        length <<= 1
    return [(_INV_N * x) % _Q for x in w]


def _use_hint(hint: int, value: int, gamma2: int) -> int:
    two_g2 = 2 * gamma2
    r_plus = value % _Q
    r0 = r_plus % two_g2
    if r0 > gamma2:
        r0 -= two_g2
    if r_plus - r0 == _Q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (r_plus - r0) // two_g2
    if hint == 0:
        return r1
    modulus = (_Q - 1) // two_g2
    return (r1 + 1) % modulus if r0 > 0 else (r1 - 1) % modulus


def _encode_w1(w1: list[list[int]], w1_bits: int) -> bytes:
    out = bytearray()
    if w1_bits == _W1_6_BITS:
        for poly in w1:
            for i in range(0, _N, _POLY_STRIDE):
                v0, v1, v2, v3 = poly[i : i + _POLY_STRIDE]
                out.append((v0 | (v1 << 6)) & _MASK_8)
                out.append(((v1 >> 2) | (v2 << 4)) & _MASK_8)
                out.append(((v2 >> 4) | (v3 << 2)) & _MASK_8)
    else:
        for poly in w1:
            for i in range(0, _N, _POLY_PAIR):
                out.append(poly[i] | (poly[i + 1] << 4))
    return bytes(out)
