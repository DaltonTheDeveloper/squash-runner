// Signed request helper. HMAC-hex over the raw JSON body with RUNNER_SECRET, POST with
// X-Squash-Signature. Used ONLY by the trusted jobs (prepare/attest) — never by the job
// that runs untrusted coder code (that job has no RUNNER_SECRET in its env).
import { createHmac } from "node:crypto";
const [, , url, body] = process.argv;
const secret = process.env.RUNNER_SECRET;
if (!secret) { console.error("RUNNER_SECRET missing"); process.exit(1); }
const sig = createHmac("sha256", secret).update(body).digest("hex");
const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json", "X-Squash-Signature": sig }, body });
process.stdout.write(await r.text());
process.exit(r.ok ? 0 : 1);
