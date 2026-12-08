import assert from "node:assert/strict";
import test from "node:test";
import { runCli } from "./cli.ts";

function fake(handler: (url: string, init: RequestInit | undefined) => Response): typeof fetch {
  return (async (url, init) => handler(String(url), init)) as typeof fetch;
}

test("help prints the commands and does not call the service", async () => {
  let called = false;
  const result = await runCli(["help"], {}, fake(() => {
    called = true;
    return new Response("");
  }));
  assert.equal(called, false);
  assert.equal(result.code, 0);
  assert.match(result.stdout, /ripae tools/);
  assert.match(result.stdout, /ripae find-party/);
  assert.match(result.stdout, /ripae verify/);
});

test("tools, find-party, and verify call the public room API", async () => {
  const seen: Array<{ url: string; method: string; body: string; auth: string }> = [];
  const fetchImpl = fake((url, init) => {
    seen.push({ url, method: init?.method ?? "GET", body: String(init?.body ?? ""), auth: String((init?.headers as Record<string, string> | undefined)?.authorization ?? "") });
    if (url.endsWith("/v1/tools")) return Response.json({ ok: true, data: { tools: ["ripae_find_party"] } });
    if (url.endsWith("/v1/find_party")) return Response.json({ ok: true, data: { listed: false, domain: "acme.com" } });
    return Response.json({ ok: true, data: { valid: true } });
  });
  const env = { RIPAE_URL: "https://record.example/", RIPAE_TOKEN: "party-bearer" };
  const tools = await runCli(["tools"], env, fetchImpl);
  assert.equal(tools.code, 0);
  assert.match(tools.stdout, /ripae_find_party/);
  assert.equal(seen[0]?.url, "https://record.example/v1/tools");
  assert.equal(seen[0]?.method, "GET");
  assert.equal(seen[0]?.auth, "Bearer party-bearer");
  const found = await runCli(["find-party", "acme.com"], env, fetchImpl);
  assert.equal(found.code, 0);
  assert.equal(seen[1]?.body, JSON.stringify({ domain: "acme.com" }));
  const verified = await runCli(["verify", "record-1"], env, fetchImpl);
  assert.equal(verified.code, 0);
  assert.equal(seen[2]?.url, "https://record.example/v1/verify_record");
  assert.equal(seen[2]?.body, JSON.stringify({ recordId: "record-1" }));
});

test("a missing argument and a refusal are not success", async () => {
  const missing = await runCli(["verify"], {}, fake(() => new Response("")));
  assert.equal(missing.code, 2);
  assert.match(missing.stderr, /usage: ripae verify/);
  const refused = await runCli(["tools"], { RIPAE_URL: "https://record.example" }, fake(() => Response.json({ ok: false, error: "rate_limited" }, { status: 429 })));
  assert.equal(refused.code, 1);
  assert.match(refused.stdout, /rate_limited/);
  const unknown = await runCli(["nope"], {}, fake(() => new Response("")));
  assert.equal(unknown.code, 2);
});
