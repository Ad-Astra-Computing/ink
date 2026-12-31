import { execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

function github(path, input) {
  const args = input ? ["--input", "-"] : [];
  return JSON.parse(execFileSync("gh", ["api", path, ...args], {
    input: JSON.stringify(input), encoding: "utf8", maxBuffer: 4 * 1024 * 1024,
  }));
}

function candidate(pr, repo) {
  return pr.state === "open" && pr.user.login === "dependabot[bot]" &&
    pr.base.ref === "main" && pr.head.repo?.full_name === repo &&
    pr.head.ref.startsWith("dependabot/npm_and_yarn/") && /^[a-f0-9]{40}$/.test(pr.head.sha);
}

export function eligible(pr, repo, files) {
  return candidate(pr, repo) && files.some(f => f.filename === "package-lock.json") &&
    files.every(f => f.status === "modified" && ["package.json", "package-lock.json"].includes(f.filename));
}

function read(repo, sha, file, api) {
  const blob = api(`repos/${repo}/contents/${file}?ref=${sha}`);
  return Buffer.from(blob.content, "base64").toString("utf8");
}

export function validateLock(text) {
  const lock = JSON.parse(text);
  if (lock.lockfileVersion !== 3 || lock.dependencies) throw Error("Expected npm lockfile v3");
  for (const pkg of Object.values(lock.packages)) {
    if (pkg.resolved !== undefined && !/^https:\/\/registry\.npmjs\.org\//.test(pkg.resolved)) {
      throw Error("Unexpected package source");
    }
  }
}

export function update(flake, hash) {
  if (!/^sha256-[A-Za-z0-9+/]{43}=$/.test(hash)) throw Error("Invalid npm hash");
  const line = /^( *)npmDepsHash = "sha256-[A-Za-z0-9+/]{43}=";$/gm;
  if (flake.match(line)?.length !== 1) throw Error("Expected one npmDepsHash");
  return flake.replace(line, `$1npmDepsHash = "${hash}";`);
}

export function sync(repo, { number, sha, hash }, api = github) {
  if (!Number.isSafeInteger(number) || number < 1) throw Error("Invalid PR number");
  const path = `repos/${repo}/pulls/${number}`;
  const pr = api(path);
  if (pr.head.sha !== sha || !eligible(pr, repo, api(path + "/files"))) return;
  const before = read(repo, sha, "flake.nix", api);
  const after = update(before, hash);
  if (before === after) return;
  api("graphql", {
    query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }",
    variables: { input: {
      branch: { repositoryNameWithOwner: repo, branchName: pr.head.ref },
      expectedHeadOid: sha,
      message: { headline: "sync npmDepsHash after dependency update" },
      fileChanges: { additions: [{ path: "flake.nix", contents: Buffer.from(after).toString("base64") }] },
    } },
  });
}

function compute(repo, sha) {
  const lock = read(repo, sha, "package-lock.json", github);
  validateLock(lock);
  const dir = mkdtempSync(join(tmpdir(), "npm-hash-"));
  try {
    const file = join(dir, "package-lock.json");
    writeFileSync(file, lock);
    const env = { ...process.env };
    delete env.GH_TOKEN;
    const hash = execFileSync("nix", ["run", "--inputs-from", ".", "nixpkgs#prefetch-npm-deps", "--", file],
      { encoding: "utf8", env }).trim();
    const flake = read(repo, sha, "flake.nix", github);
    return update(flake, hash) === flake ? "" : hash;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { GITHUB_REPOSITORY: repo, GITHUB_OUTPUT: output, PRS, PR } = process.env;
  if (process.argv[2] === "discover") {
    const pulls = github(`repos/${repo}/pulls?base=main&state=open&per_page=100`);
    const prs = pulls.filter(p => candidate(p, repo) &&
      eligible(p, repo, github(`repos/${repo}/pulls/${p.number}/files`)))
      .map(p => ({ number: p.number, sha: p.head.sha }));
    appendFileSync(output, `prs=${JSON.stringify(prs)}\n`);
  } else if (process.argv[2] === "compute") {
    const updates = JSON.parse(PRS).map(pr => ({ ...pr, hash: compute(repo, pr.sha) }))
      .filter(pr => pr.hash);
    appendFileSync(output, `updates=${JSON.stringify(updates)}\n`);
  } else if (process.argv[2] === "sync") {
    sync(repo, JSON.parse(PR));
  } else throw Error("Unknown command");
}
