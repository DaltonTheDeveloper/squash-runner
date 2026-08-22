// TRUSTED attestation step. Runs NO untrusted code. It reads payee/head_sha/repo_id from the
// TRUSTED prepare contract (never from the sandbox), takes ONLY the exit code from the sandbox,
// independently verifies the commit author == payee, then signs the verdict with RUNNER_SECRET
// and posts it. Because only this job holds the secret and it never runs coder code, untrusted
// code can neither steal the key nor redirect the payee.
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

const CORE = process.env.CORE || "https://squash-core.apily-geocode.workers.dev";
const secret = process.env.RUNNER_SECRET;
const job = JSON.parse(readFileSync("contract/job.json", "utf8"));
const test = JSON.parse(readFileSync("contract/test.json", "utf8"));
const result = JSON.parse(readFileSync("result.json", "utf8"));

async function post(path, bodyObj) {
  const body = JSON.stringify(bodyObj);
  const sig = createHmac("sha256", secret).update(body).digest("hex");
  const r = await fetch(CORE + path, { method: "POST", headers: { "content-type": "application/json", "X-Squash-Signature": sig }, body });
  console.log(path, r.status, (await r.text()).slice(0, 200));
  return r.ok;
}

// The delivered commit must be AUTHORED by the payee, so a claimant can't be paid for a
// stranger's passing commit. GitHub gives a numeric author id; non-GitHub hosts degrade to
// commit-reachability (the run already proved the commit exists in the coder-supplied repo).
async function authoredByPayee() {
  const m = /github\.com\/([^/]+)\/([^/.]+)/.exec(job.repo_url || "");
  if (!m) return true; // non-GitHub host — best effort (see open questions)
  const r = await fetch(`https://api.github.com/repos/${m[1]}/${m[2]}/commits/${job.head_sha}`, {
    headers: { Accept: "application/vnd.github+json", "User-Agent": "squash-runner", Authorization: `Bearer ${process.env.GH_TOKEN}` } });
  if (!r.ok) return false;
  const c = await r.json();
  // Normal rule: the commit is authored by the payee. Machine lane: the worker already PROVED
  // (with the operator's own Cursor key) that this commit came from the payee's agent run, and
  // passed the allowlisted agent author id as job.agent_author_id — accept that author too.
  return c?.author?.id === job.payee_gh_id
    || (job.agent_author_id != null && c?.author?.id === job.agent_author_id);
}

const ts = Math.floor(Date.now() / 1000);
if (job.phase === "red") {
  // red = the frozen test FAILS at base (proves the test is real + not already solved).
  if (Number(result.exit_code) !== 0)
    await post("/webhooks/ci", { red: true, verdict: "fail", spec_id: job.spec_id, repo_id: job.repo_id, accept_hash: test.accept_hash, base_sha: job.base_sha ?? null, image_digest: result.image_digest ?? null, ts });
} else {
  const pass = Number(result.exit_code) === 0 && (await authoredByPayee());
  await post("/webhooks/ci", { spec_id: job.spec_id, verdict: pass ? "pass" : "fail", repo_id: job.repo_id, payee_gh_id: job.payee_gh_id, head_sha: job.head_sha, base_sha: job.base_sha ?? null, accept_hash: test.accept_hash, image_digest: result.image_digest ?? null, ts });
}
await post("/runner/jobs/ack", { ts, job_id: job.id });
