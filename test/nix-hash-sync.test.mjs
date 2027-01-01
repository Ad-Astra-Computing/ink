import { expect, test } from "vitest";
import { eligible, update, validateLock, sync } from "../scripts/nix-hash-sync.mjs";

const repo = "owner/repo";
const sha = "a".repeat(40);
const pr = {
  number: 7, state: "open", user: { login: "dependabot[bot]" },
  head: { ref: "dependabot/npm_and_yarn/example", repo: { full_name: repo }, sha },
  base: { ref: "main" },
};
const lock = { filename: "package-lock.json", status: "modified" };
const hash = "sha256-" + "A".repeat(43) + "=";
const flake = '  npmDepsHash = "' + hash + '";\n';

test("only same-repository bot updates to root npm files qualify", () => {
  expect(eligible(pr, repo, [lock])).toBe(true);
  for (const change of [
    { user: { login: "someone" } }, { state: "closed" }, { base: { ref: "other" } },
    { head: { ...pr.head, repo: { full_name: "fork/repo" } } },
    { head: { ...pr.head, ref: "main" } },
  ]) expect(eligible({ ...pr, ...change }, repo, [lock])).toBe(false);
  for (const files of [[], [{ ...lock, status: "removed" }], [lock, { ...lock, filename: "flake.nix" }]]) {
    expect(eligible(pr, repo, files)).toBe(false);
  }
});

test("prefetch only accepts npm registry sources", () => {
  const check = resolved => validateLock(JSON.stringify({ lockfileVersion: 3, packages: { x: { resolved } } }));
  check("https://registry.npmjs.org/example/-/example-1.tgz");
  for (const url of ["file:///tmp/foo", "https://registry.npmjs.org.example.org/x", "git+ssh://example.org"]) {
    expect(() => check(url)).toThrow();
  }
});

test("only a single hash assignment may change", () => {
  expect(update(flake, hash)).toBe(flake);
  expect(() => update(flake + flake, hash)).toThrow();
  expect(() => update(flake, hash + "\nother")).toThrow();
});

test("write pins the reviewed head and skips stale or unchanged updates", () => {
  let current = pr;
  const writes = [];
  const api = (path, input) => {
    if (path === "graphql") return writes.push(input.variables.input);
    if (path.endsWith("/files")) return [lock];
    if (path.endsWith("/7")) return current;
    if (path.endsWith("flake.nix?ref=" + sha)) return { content: Buffer.from(flake).toString("base64") };
    throw Error(path);
  };
  const next = hash.replace("A", "B");
  sync(repo, { number: 7, sha, hash }, api);
  current = { ...pr, head: { ...pr.head, sha: "b".repeat(40) } };
  sync(repo, { number: 7, sha, hash: next }, api);
  expect(writes).toHaveLength(0);
  current = pr;
  sync(repo, { number: 7, sha, hash: next }, api);
  expect(writes).toHaveLength(1);
  expect(writes[0].expectedHeadOid).toBe(sha);
  expect(writes[0].branch.branchName).toBe(pr.head.ref);
  const [file] = writes[0].fileChanges.additions;
  expect(file.path).toBe("flake.nix");
  expect(Buffer.from(file.contents, "base64").toString()).toBe(flake.replace(hash, next));
});
