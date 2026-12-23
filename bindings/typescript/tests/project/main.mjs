// A project that uses the packed verifier. The test tokens are valid, only their time is fixed, so
// the project may get no other refusal than one about the time.
import { readFileSync } from "node:fs";
import { Refused, Verifier } from "oxi-auth-verify";

const { tokens } = JSON.parse(readFileSync("tokens.json", "utf8"));
const verifier = new Verifier({
  issuer: "https://issuer.example.test",
  audience: "https://api.example.test",
  allowed_principal_kinds: ["interactive"],
  jwks: readFileSync("jwks.json", "utf8"),
});
for (const name of ["person", "person_mldsa44", "person_mldsa65"]) {
  const entry = tokens.find((t) => t.name === name);
  if (!entry) throw new Error(`missing vector ${name}`);
  try {
    await verifier.verify(entry.token);
  } catch (error) {
    if (!(error instanceof Refused) || !["iat_in_future", "expired"].includes(error.reason)) {
      throw error;
    }
  }
}
console.log(`the packed verifier works in a new project, ${process.versions.bun ? "Bun" : "Node"}`);
