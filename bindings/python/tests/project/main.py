"""A project that uses the packed verifier wheel.

The test token is good, only its time is fixed, so the project may get no other refusal than one
about the time.
"""

import json
from pathlib import Path

from oxi_auth_verify import Refused, Verifier

token = json.loads(Path("tokens.json").read_text())["tokens"][0]["token"]
verifier = Verifier(
    issuer="https://issuer.example.test",
    audience="https://api.example.test",
    allowed_principal_kinds=["interactive"],
    jwks=Path("jwks.json").read_text(),
)
try:
    verifier.verify(token)
except Refused as refused:
    if refused.reason not in ("iat_in_future", "expired"):
        raise SystemExit(refused.reason) from None
print("the packed verifier works in a new project")
