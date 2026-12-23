# Access token contract

Version 3.

An access token says **who** is calling: which person or service, in which organization and at which place. It does not say what the caller may do, and a verifier cannot know that the token was revoked or that the account was blocked a minute ago. Roles, permissions and revocation stay in your application. Treat an accepted token as an answer to "who is this?", then decide yourself.

This page is the whole contract. You can write a verifier from it without reading our code, and check your work against the test tokens in [`vectors/`](../vectors/README.md). Each rule has a short id, such as `H2`. The test tokens use the same ids.

## What a token looks like

A token is a signed JWT (RFC 7519) in compact form, signed with Ed25519 (RFC 8037, RFC 9864) or ML-DSA-44 / ML-DSA-65 (RFC 9964, FIPS 204). It follows the idea of RFC 9068, but it is stricter and has its own fields, so a general RFC 9068 library is not enough.

```text
base64url(header) . base64url(payload) . base64url(signature)
```

Header (Ed25519 or ML-DSA):

```json
{"alg":"EdDSA","typ":"at+jwt","kid":"access-1"}
```

```json
{"alg":"ML-DSA-65","typ":"at+jwt","kid":"mldsa65-1"}
```

Payload of a person's token (shown with line breaks for reading, a real token has none):

```json
{
  "iss": "https://issuer.example.test",
  "aud": "https://api.example.test",
  "sub": "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01",
  "client_id": "web",
  "jti": "01a29c49-73a1-711e-b277-d8afbb4b2522",
  "token_use": "access",
  "principal_kind": "interactive",
  "tenant_id": "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
  "place_id": "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01",
  "sid": "session-1",
  "membership_ver": 7,
  "auth_time": 1799999000,
  "iat": 1799999990,
  "nbf": 1799999990,
  "exp": 1800000900,
  "scopes": ["profile"],
  "amr": ["pwd", "totp"],
  "cnf": {"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
}
```

## Fields

"Required" means the token is refused without the field. "Optional" fields are checked whenever they are present, for every kind of principal.

| Field | Person (`interactive`) | Service | Value |
|---|---|---|---|
| `iss` | required | required | exactly the issuer from your policy |
| `aud` | required | required | exactly the audience from your policy, one string, never a list |
| `sub` | required | required | who this is, see `C6` |
| `client_id` | required | required | the application that asked for the token |
| `jti` | required | required | id of this token |
| `token_use` | required | required | `access` |
| `principal_kind` | required | required | `interactive` or `service` |
| `tenant_id` | required | required | UUID of the organization |
| `place_id` | required | optional | UUID of a place inside the organization. For work at the level of the whole organization it is the root place, which may equal `tenant_id` |
| `sid` | required | **forbidden** | id of the session |
| `membership_ver` | required | optional | version of the person's membership. The issuer only ever increases it. A verifier cannot check that, it passes the number on |
| `auth_time` | required | optional | when the person last proved who they are |
| `iat`, `nbf`, `exp` | required | required | issued, valid from, valid until |
| `scopes` | optional | required, may be empty | list of at most 64 scopes |
| `amr` | optional | optional | how the person signed in, list of strings |
| `cnf` | optional | optional | DPoP key confirmation object `{"jkt": "<thumbprint>"}` (RFC 9449), returned as `cnf_jkt` |

Value types:

- **Identifier** (`sub`, `client_id`, `jti`, `sid`, items of `amr`): a non-empty string without control characters (U+0000 to U+001F, U+007F) and without a space (U+0020) at the start or the end. There is no length limit per field, the limit on the whole token is enough.
- **UUID**: 36 characters, lowercase hexadecimal, `8-4-4-4-12` with hyphens. Any UUID version.
- **Time**: whole seconds since 1970-01-01 UTC.
- **Integer** (times and `membership_ver`): from 0 to 2^53 - 1, so that every language reads the same number.
- **Scope**: one or more printable ASCII characters except space, `"` and `\` (RFC 6749, section 3.3). Repeated scopes are not an error.
- **Thumbprint** (`cnf.jkt`): 43 characters of canonical unpadded base64url (as in `T3`), decoding to 32 bytes (SHA-256 JWK thumbprint, RFC 7638 / RFC 9449).
- `null` is a value of the wrong type. It never means "the field is absent".

Compare strings byte by byte. Do not normalize Unicode, letter case or URLs.

## Policy

A verifier needs these settings. None of them come from the token.

| Setting | Rule |
|---|---|
| issuer, audience | required, exact strings |
| allowed principal kinds | required, no default. An application that only serves people should not accept a service by accident |
| required organization | optional UUID |
| required place | optional UUID |
| clock tolerance | 0 to 300 seconds, 30 by default |
| maximum lifetime | 1 to 3600 seconds, 3600 by default. A policy can only make it shorter |
| keys | only the keys for access tokens, see [Keys](#keys) |

Refuse to start with a policy you do not understand: an unknown setting, an unknown kind (including the removed `guest` and `kiosk`), or `null` where an organization or a place is expected. A typing error must not switch a check off.

## Checks

Do the checks in this order and stop at the first failure. The order matters for two reasons: nothing from the payload is used before the signature is checked, and every verifier gives the same reason for the same token.

### 1. Text

| Id | Rule | Reason |
|---|---|---|
| `T1` | The token is 1 to 8192 bytes long. | `token_size` |
| `T2` | It has exactly three parts separated by `.`, and none is empty. | `token_format` |
| `T3` | Each part is base64url without padding (RFC 4648, section 5). No other characters, and the unused bits of the last character are zero. A simple test: decode, encode again, compare. | `token_encoding` |

### 2. Header

The header must be strict JSON, see [Strict JSON](#strict-json). Reason: `header_json`.

| Id | Rule | Reason |
|---|---|---|
| `H1` | The header has exactly three fields, `alg`, `typ` and `kid`, and all are strings. Anything else is refused, including `crit`, `b64`, `jwk`, `jku`, `x5u` and `x5c`. | `header_fields` |
| `H2` | `typ` is `at+jwt`, in exactly this form. | `header_typ` |
| `H3` | `alg` is `EdDSA`, `Ed25519`, `ML-DSA-44`, or `ML-DSA-65`. `EdDSA` and `Ed25519` both mean Ed25519, see [Changing the algorithm name](#changing-the-algorithm-name). | `header_alg` |
| `H4` | `kid` is 1 to 64 characters from `A-Z a-z 0-9 . _ -`. | `header_kid` |

### 3. Signature

| Id | Rule | Reason |
|---|---|---|
| `K1` | A key with this `kid` is among the access token keys you were given. | `key_unknown` |
| `K2` | The key's algorithm matches `alg` (`EdDSA` and `Ed25519` match only an Ed25519 key; `ML-DSA-44` and `ML-DSA-65` match only their exact parameter set). The third part is a valid raw signature of the exact length for that algorithm (64 bytes for Ed25519, 2420 bytes for ML-DSA-44, 3309 bytes for ML-DSA-65) over the bytes of the first two parts with the `.` between them, exactly as received. For Ed25519, its first half `R` is not a point of small order and its second half `S` is below the group order (RFC 8032, section 5.1.7). For ML-DSA, verify in pure mode with an empty context string (FIPS 204, RFC 9964). | `signature` |

Libraries disagree about Ed25519 `R`. Only the holder of the key can make a signature with an `R` of small order, but one verifier would accept that token and another would refuse it. If your library accepts it, compare `R` with the seven values in [Points of small order](#points-of-small-order).

### 4. Payload

The payload must be strict JSON. Reason: `payload_json`.

Then the fields, in this order. For each field: is it there, is its type right, is its value right.

| Id | Rule | Reasons |
|---|---|---|
| `C1` | `iss` is a string equal to the issuer in the policy. | `iss_missing`, `iss_invalid`, `iss_mismatch` |
| `C2` | `aud` is a string equal to the audience in the policy. | `aud_missing`, `aud_invalid`, `aud_mismatch` |
| `C3` | `token_use` is `access`. | `token_use_missing`, `token_use_invalid`, `token_use_mismatch` |
| `C4` | `principal_kind` is `interactive` or `service`. | `principal_kind_missing`, `principal_kind_invalid`, `principal_kind_unknown` |
| `C5` | `client_id`, then `jti`, then `sub` are identifiers. | `client_id_missing`, `client_id_invalid`, `jti_missing`, `jti_invalid`, `sub_missing`, `sub_invalid` |
| `C6` | `sub` fits the kind. For a service it is `service:` and then exactly the `client_id`. For a person it does not start with `service:`. | `sub_kind_mismatch` |
| `C7` | `tenant_id` is a UUID. | `tenant_id_missing`, `tenant_id_invalid` |
| `C8` | `place_id` is a UUID. Only a service may leave it out. | `place_id_missing`, `place_id_invalid` |
| `C9` | `sid` is an identifier. A service must not have it, whatever its value. | `sid_missing`, `sid_invalid`, `sid_forbidden` |
| `C10` | `membership_ver` is an integer. Required for a person. | `membership_ver_missing`, `membership_ver_invalid` |
| `C11` | `scopes` is a list of at most 64 scopes. Required for a service. | `scopes_missing`, `scopes_invalid` |
| `C12` | `amr` is a list of identifiers. | `amr_invalid` |
| `C13` | `auth_time` is an integer. Required for a person. | `auth_time_missing`, `auth_time_invalid` |
| `C14` | `iat`, then `nbf`, then `exp` are integers. | `iat_missing`, `iat_invalid`, `nbf_missing`, `nbf_invalid`, `exp_missing`, `exp_invalid` |
| `C15` | `cnf`, if present, is an object with only the field `jkt`, whose value is a 43-character canonical base64url (no padding, as in `T3`) encoding of a 32-byte SHA-256 thumbprint. | `cnf_invalid` |

"Missing" means the field is absent. "Invalid" means the field is there, but its type or form is wrong. For `iss`, `aud`, `token_use` and `principal_kind`, "invalid" only means "not a string".

### 5. Time

`now` is your clock, `tolerance` is the clock tolerance from the policy.

| Id | Rule | Reason |
|---|---|---|
| `D1` | `iat <= nbf` and `nbf < exp`. | `time_order` |
| `D2` | `exp - iat` is not more than the maximum lifetime. Count from `iat`, not from `nbf`. | `lifetime` |
| `D3` | `iat <= now + tolerance`. | `iat_in_future` |
| `D4` | `nbf <= now + tolerance`. | `nbf_in_future` |
| `D5` | `exp > now - tolerance`. | `expired` |
| `D6` | If `auth_time` is present, `auth_time <= now + tolerance`. | `auth_time_in_future` |

### 6. Policy

| Id | Rule | Reason |
|---|---|---|
| `P1` | The policy allows this `principal_kind`. | `principal_kind_not_allowed` |
| `P2` | If the policy requires an organization, `tenant_id` is equal to it. | `tenant_id_mismatch` |
| `P3` | If the policy requires a place, `place_id` is present and equal to it. | `place_id_mismatch` |

## Strict JSON

JSON libraries disagree about repeated names, large numbers and odd escapes. Two programs can then read two different callers from one signed token. The rules below leave one reading. They apply to the header and to the payload.

| Id | Rule |
|---|---|
| `J1` | The bytes are valid UTF-8 without a byte order mark and hold one JSON value with nothing after it. Strings hold valid Unicode: half of a surrogate pair, such as `"\ud800"`, is refused. |
| `J2` | That value is an object. |
| `J3` | No object, at any depth, has the same name twice. Compare names after decoding escapes: `"tenant_id"` and `"tenant\u005fid"` are the same name. |
| `J4` | Objects and arrays are nested at most 8 deep. The outer object is level 1. |
| `J5` | The JSON is compact, written the way common serializers write it. There is no whitespace between elements. Strings escape only what must be escaped, as in RFC 8785, section 3.2.2.2: `\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, and `\u00xx` in lowercase for the other characters below U+0020. |
| `J6` | Every number is an integer from -(2^53 - 1) to 2^53 - 1, without a fraction, an exponent or a negative zero. |

One token can break several of these rules. All of them give the same reason, `header_json` or `payload_json`, so it does not matter which one you find first.

If your JSON library hides repeated names, parse the text, write it again in compact form and compare the bytes. A difference means that `J3` or `J5` is broken. Check the depth, the numbers and the Unicode separately.

## Unknown things

- **An unknown field in the payload is ignored.** It is not an error, and it is not passed to the application. This is how the contract grows. It still has to be strict JSON. Fields of other token formats, such as `scope`, `nonce`, `roles` or `tenant`, are unknown fields here and give the caller nothing.
- **An unknown field in the header or inside `cnf` is refused.** It could change how the signature or proof-of-possession binding is meant to be read.
- **An unknown `principal_kind` or `token_use` is refused.** You cannot know what it is allowed to do.

## The answer

For an accepted token, give the application the fields from the table above and the `kid`, with `cnf.jkt` flattened as `cnf_jkt`. Leave out optional fields that were absent, except `scopes` and `amr`, which become empty lists. Do not pass on anything else.

For a refused token there are two different answers. This is not about a verifier without keys, see [Loading keys](#loading-keys).

- **To the sender:** only that the token is not valid, for example HTTP 401 with `invalid_token`. Do not say why. The reason helps someone who is trying to build a token.
- **To your log:** the reason from the tables above. Do not write the token or text taken from it to the log.

What has to be the same in every language: accepted or refused, the reason, and the names and values of the returned fields. What may differ: the order of the returned fields, the wording of messages, and how keys are downloaded and cached.

## Keys

Public keys are published as a JWK Set (RFC 7517, RFC 8037, RFC 9964). Ed25519 and ML-DSA keys may be published side by side in the same set, distinguished by `kid`:

```json
{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","key_ops":["verify"],"kid":"access-1","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"},{"kty":"AKP","alg":"ML-DSA-65","use":"sig","key_ops":["verify"],"kid":"mldsa65-1","pub":"..."}]}
```

**Keys for access tokens and keys for ID tokens are different and are published at different addresses. Give a verifier only the first set.** An ID token tells one application that a person signed in. It must never open an API. A verifier cannot notice that it was given the wrong set.

Check rule by rule in this order, each rule for all keys before the next rule. The reason then does not depend on the order of the keys.

| Id | Rule | Reason |
|---|---|---|
| `S1` | The set is at most 262144 bytes of JSON that follows `J1` to `J4`. It does not have to be compact, and `J6` only applies to `generation`: finite IEEE-754 double numbers in unknown fields are ignored, while unrepresentable or non-finite numbers (such as `1e400`, `-1e400`, `Infinity`, `-Infinity`, `NaN`) in any field are refused. | `jwks_json` |
| `S2` | It has a list `keys` with 1 to 64 objects. If `generation` is present, it is an integer from 0 to 2^53 - 1, written as in `J6`: `1.0`, `1e0` and `-0` are refused. | `jwks_structure` |
| `S3` | No key contains private or shared secret parts: `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, `priv`. | `jwks_private_key` |
| `S4` | Skip a key that is not for checking these tokens. A key is for these tokens if `use` is absent or `sig`, `key_ops` is absent or exactly `["verify"]`, and either: (a) `kty` is `OKP`, `crv` is `Ed25519`, and `alg` is absent, `EdDSA`, or `Ed25519`; or (b) `kty` is `AKP` and `alg` is `ML-DSA-44` or `ML-DSA-65`. `null` is not absent. | |
| `S5` | In every remaining key, `kid` follows `H4`. For an `OKP` Ed25519 key, `x` is base64url as in `T3` and 32 bytes long; without the highest bit of the last byte, `x` is a number (little endian) below 2^255 - 19, a valid point of the curve, and not a point of small order. For an `AKP` ML-DSA key, `pub` is base64url as in `T3` holding the exact raw public key bytes (1312 bytes for `ML-DSA-44`, 1952 bytes for `ML-DSA-65`; DER/SPKI encodings are refused). | `jwks_invalid_key` |
| `S6` | No two remaining keys have the same `kid`. | `jwks_duplicate_kid` |
| `S7` | At least one key remains. | `jwks_no_key` |
| `S8` | When a new set replaces the current one, and the current one has a `generation`: the new set has one too, it is not lower, and if it is equal, the keys are the same. | |

If any rule except `S4` is broken, refuse the whole set and keep using the current one. `S4` lets the issuer add a new type of key without breaking verifiers that do not know it yet. `S8` stops an old copy of the set from bringing back a key that was withdrawn.

### Points of small order

With an Ed25519 public key of small order anybody can produce a signature. Many libraries do not check for that. If yours does not, clear the highest bit of the last byte of `x` (rule `S5`) or of `R` (rule `K2`) and refuse these seven values (hexadecimal):

```text
0000000000000000000000000000000000000000000000000000000000000000
0100000000000000000000000000000000000000000000000000000000000000
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
```

The last two are also not below 2^255 - 19. Some libraries accept such numbers silently and subtract 2^255 - 19, so check this yourself.

### Loading keys

These rules are for a verifier that downloads its key set.

- **Use TLS 1.3 only.** Refuse TLS 1.2 servers and prefer hybrid post-quantum key exchange (`X25519MLKEM768`) when available.
- **A sender never waits for a download while you have usable keys.** Check every token with the keys you already have. Download new keys on the side: before the current ones become too old, and when a token names an unknown `kid`.
- **Only without any usable keys may a sender wait.** A verifier without a background task, for example a library that nobody used for an hour, starts a download that is due when the next token arrives. That token, and others that arrive meanwhile, may wait for this one download, at most 5 seconds. Waiting never starts another download, and it does not shorten the pauses below. If there are still no keys after that, answer `keys_unavailable`.
- **An unknown `kid` starts a download at most once in 30 seconds**, no matter whether the last download succeeded. Anybody can send tokens with invented ids. The token itself is refused with `key_unknown` at once.
- **After a failed download, pause before the next one.** The pause is at least 1 second after the first failure in a row, then at least 2, 4, 8 and 16 seconds, and at least 30 seconds after every further one. A success starts the count again. Add a random part of up to 20 percent, so that many verifiers do not come at the same moment. Incoming tokens do not shorten the pause. The only exception is an unknown `kid`, within its own limit of 30 seconds.
- **Having no keys is not a refusal.** If no set was loaded yet, or the current one is older than you allow, you cannot say anything about the token. Report a separate error, `keys_unavailable`, before you look at the token. Answer the sender with HTTP 503, not with 401: the token may be good, and the sender should try again later. The C ABI reports this as `NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE`, without a reason.

## Rules for the issuer

- Do not issue a token longer than 8192 bytes. Refuse to sign it instead: every verifier would reject it. An ML-DSA-65 signature is 4412 base64url characters on its own, and a service with 64 long scopes can reach the 8192-byte limit.
- Write compact JSON. Do not start a field name with a digit, at any depth: JavaScript moves such names to the front, and the comparison described under strict JSON would fail.
- Sign access tokens and ID tokens with different keys and publish them separately.
- Publish a new key before signing with it, and wait at least as long as verifiers may cache the key set. Keep an old key published until its last token has expired. Never use a `kid` again for another key.

### Changing the algorithm name

RFC 9864 replaces the name `EdDSA` with `Ed25519`. The signature is the same. Move in this order:

1. Every verifier accepts both names. This contract already requires it.
2. When all verifiers in use do so, the issuer starts to write `Ed25519`.

Until then the issuer writes `EdDSA`. In the other order, verifiers that only know the old name would refuse every token.

To migrate from Ed25519 to ML-DSA-44 or ML-DSA-65 (RFC 9964):

1. Upgrade verifiers to Version 3 so they accept `AKP` keys with `ML-DSA-44` and `ML-DSA-65`.
2. Publish the new `AKP` key alongside the existing `OKP` Ed25519 key under a new `kid`.
3. Wait for caches to refresh, then start signing with the ML-DSA key.

## How the contract changes

A token has no version field. What to do depends on the change:

| Change | How |
|---|---|
| A new optional field | Add it. Old verifiers ignore it. |
| A new `principal_kind` | Update the verifiers first, then issue. Old verifiers refuse it. |
| A new required field, or a new meaning of an existing one | A new `typ`. Verifiers accept both for a while, then drop the old one. |
| A stricter rule for existing fields | A new version of this contract. The issuer follows it first, then the verifiers. |

Every change comes with new test tokens. The ids of rules and the names of reasons are never used again for something else.

- Version 1 was the format of auth-ffi 0.1. It had `tenant` instead of `tenant_id` and no `principal_kind` or `token_use`. Its tokens are refused.
- Version 2 was the format of auth-ffi 0.2. It supported only Ed25519 and included `guest` and `kiosk` principal kinds.
- Version 3 (auth-ffi 0.3) adds `ML-DSA-44` and `ML-DSA-65` (RFC 9964), optional DPoP `cnf.jkt` (RFC 9449), removes `guest` and `kiosk`, refuses non-finite or overflowing numbers in any JWKS field, and requires TLS 1.3 for JWKS downloads.
