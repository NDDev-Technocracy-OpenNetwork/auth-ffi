# Test tokens

Use these files to check a verifier of the [access token contract](../docs/access-token.md), in any language. Every token has the expected answer. All keys, people and organizations are invented.

| File | What is in it |
|---|---|
| `tokens.json` | Tokens, the policies they are checked with, and the expected answers. |
| `jwks.json` | The key set for `tokens.json`: two Ed25519 keys, one ML-DSA-44 key and one ML-DSA-65 key. |
| `jwks-cases.json` | Other key sets, good and bad, to test how you read a key set. |
| `keys.json` | The private keys, in case you want to sign more tokens. They are public test data: never use them for anything else. |

## How to use the tokens

1. Read `jwks.json` once.
2. For every entry in `tokens` of `tokens.json`, verify `token` with the policy named in `policy`. Use the `now` of the file as the current time, not your clock.
3. If `accept` is `true`, your verifier must accept the token and return exactly the fields in `claims`. The order of the fields does not matter.
4. If `accept` is `false`, your verifier must refuse the token for exactly this `reason`.

A verifier that skips a token of the set does not follow the contract.

| Field | Meaning |
|---|---|
| `name` | Unique name of the case. |
| `class` | Who can make such a token. `valid`: a correct one. `forged`: anybody, without our keys. `misplaced`: a real token used in the wrong place or at the wrong time. `malformed`: only the holder of a signing key, so this is a second line of defence. |
| `rule` | The rule of the contract that decides. For an accepted token it is the rule whose limit is tested. |
| `why` | One sentence for the person who reads a failed test. |

`jwks-cases.json` works the same way. `jwks` is the key set as text, `kids` are the ids of the keys that remain after the others were skipped. `replacements` tests rule `S8`: `current` is the set you have, `next` is the one you downloaded, and `accept` says whether to take it.

## How the files are made

A small program writes them, and the same source always gives the same bytes:

```sh
cargo run -p auth-vectors             # write the files
cargo run -p auth-vectors -- --check  # compare them with what would be written

# The same tokens signed for the current time, for a program that cannot choose the time:
cargo run -p auth-vectors -- --live <directory>
```

Do not edit the JSON by hand. Change `crates/auth-vectors/` and run the program again. A test in CI fails if the files and the program differ, or if a rule or a reason of the contract has no token.
