import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { algorithmHolds, canonicalJson, contentDigest, sha256 } from "../contracts/canonical.ts";
import { disclosureHolds } from "../reason/commitments.ts";
import type { FieldRule } from "../reason/matchConfirm.ts";
import { claimToSign, configFromEnvironment, createLocalRoom, handleRpc, loadOrCreateKey, type LocalConfig } from "./index.ts";

const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const holds = (publicKey: string, message: string, signature: string) =>
  verify(null, Buffer.from(message), createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(publicKey, "base64")]), format: "der", type: "spki" }), Buffer.from(signature, "base64"));

test("the key is made once, kept readable by this user only, and read back the same", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
  const file = path.join(dir, "keys", "agent-key.json");
  const first = await loadOrCreateKey(file);
  const again = await loadOrCreateKey(file);
  assert.equal(first.publicKey, again.publicKey);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.equal(holds(first.publicKey, "hello", again.sign("hello")), true);
});

test("a confirm is signed locally over the draft, and finishing signup saves the bearer here", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
  const key = await loadOrCreateKey(path.join(dir, "agent-key.json"));
  const config: LocalConfig = { url: "https://ripae.example", token: null, party: null, agentId: "agent:buyer", keyFile: path.join(dir, "agent-key.json"), configFile: path.join(dir, "config.json"), secretsFile: path.join(dir, "deal-secrets.json") };
  const sent: Array<{ url: string; body: Record<string, unknown>; auth: string | undefined }> = [];
  const draft = { po_number: "PO-1", total: { value: "10.00" } };
  const fake: typeof fetch = async (url, init) => {
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    sent.push({ url: String(url), body, auth: (init?.headers as Record<string, string> | undefined)?.authorization });
    if (String(url).endsWith("/v1/finish_signup")) return Response.json({ ok: true, data: { party: "acme-com", bearer: "secret-bearer" } });
    if (String(url).endsWith("/v1/get_record")) return Response.json({ ok: true, data: { dealType: "purchase_order", committed: [], draft: { content: draft } } });
    if (String(url).endsWith("/v1/tools")) return Response.json({ ok: true, data: { tools: [{ name: "ripae_confirm_record" }] } });
    return Response.json({ ok: true, data: { state: "agreed" } });
  };
  const room = createLocalRoom({ config, key, fetch: fake });
  assert.equal((await room.call("ripae_confirm_record", { dealId: "deal-00000000000000000001" })).error?.startsWith("party_unknown"), true);
  const finished = await room.call("ripae_finish_signup", { claimToken: "claim" });
  assert.equal((finished.data as { bearer: string }).bearer.includes("secret"), false);
  assert.equal(JSON.parse(await readFile(config.configFile, "utf8")).token, "secret-bearer");
  await room.call("ripae_confirm_record", { dealId: "deal-00000000000000000001" });
  const confirm = sent.at(-1);
  assert.ok(confirm);
  assert.equal(confirm.auth, "Bearer secret-bearer");
  assert.equal(confirm.body.keyId, key.keyId);
  assert.equal(holds(key.publicKey, claimToSign({ dealId: "deal-00000000000000000001", party: "acme-com", content: draft }), String(confirm.body.signature)), true);
  await room.call("ripae_propose_record", { dealType: "purchase_order", counterparty: "globex-com", content: draft, confirmBy: "2030-01-01T00:00:00.000Z", contentMode: "full" });
  const proposal = sent.at(-1)?.body ?? {};
  assert.match(String(proposal.dealId), /^deal-[0-9a-f]{20}$/);
  const salted = proposal.content as Record<string, unknown>;
  assert.match(String(salted.record_salt), /^[0-9a-f]{64}$/, "a signed proposal in full carries its own record salt");
  assert.equal(holds(key.publicKey, claimToSign({ dealId: String(proposal.dealId), party: "acme-com", content: salted }), String(proposal.signature)), true);
  const listed = JSON.parse((await handleRpc(room, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }))) ?? "{}") as { result: { tools: Array<{ name: string }> } };
  assert.deepEqual(listed.result.tools.map((tool) => tool.name), ["ripae_local_public_key", "ripae_local_disclose", "ripae_local_file_digest", "ripae_local_check_fit", "ripae_confirm_record"]);
  assert.equal(await handleRpc(room, JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })), null);
});

test("by default a proposal is hybrid: committed fields never leave this machine, the other side confirms with the shared secret, and one field can be disclosed", async () => {
  const fields: FieldRule[] = [
    { path: "po_number", required: true, comparator: "exact", tolerance: 0, form: "text" },
    { path: "buyer.party_id", required: true, comparator: "exact", tolerance: 0, form: "party" },
    { path: "supplier.party_id", required: true, comparator: "exact", tolerance: 0, form: "party" },
    { path: "currency", required: true, comparator: "exact", tolerance: 0, form: "currency" },
    { path: "total.value", required: true, comparator: "exact", tolerance: 0, form: "money" },
  ];
  const order = { po_number: "PO-HIDDEN-9", buyer: { party_id: "acme-com" }, supplier: { party_id: "globex-com" }, currency: "USD", total: { value: "10.00" } };
  const sent: Array<Record<string, unknown>> = [];
  let stored: Record<string, unknown> = {};
  const hosted: typeof fetch = async (url, init) => {
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    sent.push(body);
    if (String(url).endsWith("/v1/list_deal_types")) return Response.json({ ok: true, data: { dealTypes: [{ id: "purchase_order", version: "v1", fields }] } });
    if (String(url).endsWith("/v1/propose_record")) {
      stored = body.content as Record<string, unknown>;
      return Response.json({ ok: true, data: { dealId: body.dealId, state: "awaiting_counterparty" } });
    }
    if (String(url).endsWith("/v1/get_record")) return Response.json({ ok: true, data: { dealType: "purchase_order", committed: ["po_number"], draft: { content: stored } } });
    return Response.json({ ok: true, data: { contentHash: contentDigest(body.content) } });
  };
  const local = async (party: string) => {
    const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
    const key = await loadOrCreateKey(path.join(dir, "agent-key.json"));
    const config: LocalConfig = { url: "https://ripae.example", token: "bearer", party, agentId: "agent:desk", keyFile: path.join(dir, "agent-key.json"), configFile: path.join(dir, "config.json"), secretsFile: path.join(dir, "deal-secrets.json") };
    return { room: createLocalRoom({ config, key, fetch: hosted }), config };
  };
  const acme = await local("acme-com");
  const globex = await local("globex-com");

  const proposed = (await acme.room.call("ripae_propose_record", { dealType: "purchase_order", counterparty: "globex-com", content: order, confirmBy: "2030-01-01T00:00:00.000Z" })).data as { dealId: string; dealSecret: string; committed: string[] };
  assert.deepEqual(proposed.committed, ["po_number"]);
  assert.equal(JSON.stringify(sent).includes("PO-HIDDEN-9"), false, "the committed value is not sent to Ripae");
  assert.equal(JSON.stringify(sent).includes(proposed.dealSecret), false, "nor is the secret");
  assert.equal(((await stat(acme.config.secretsFile)).mode & 0o777), 0o600);

  // A confirm with no content would sign hidden fields as the server sent them. It is refused, and nothing is sent.
  const asked = sent.length;
  assert.match((await globex.room.call("ripae_confirm_record", { dealId: proposed.dealId })).error ?? "", /^content_required: this draft hides po_number/);
  assert.equal(sent.slice(asked).some((body) => "signature" in body), false);
  assert.match((await globex.room.call("ripae_confirm_record", { dealId: proposed.dealId, content: order })).error ?? "", /^deal_secret_required/);
  await globex.room.call("ripae_confirm_record", { dealId: proposed.dealId, content: order, dealSecret: proposed.dealSecret });
  const confirm = sent.at(-1) ?? {};
  assert.equal(contentDigest(confirm.content), contentDigest(stored), "both sides commit the same value the same way");
  assert.equal(JSON.stringify(sent).includes("PO-HIDDEN-9"), false);

  const shown = (await globex.room.call("ripae_local_disclose", { dealId: proposed.dealId, path: "po_number", value: "PO-HIDDEN-9" })).data as { salt: string };
  assert.equal(disclosureHolds({ field: fields[0] as FieldRule, value: "PO-HIDDEN-9", salt: shown.salt, commitment: stored.po_number }), true);
  assert.equal(disclosureHolds({ field: fields[0] as FieldRule, value: "PO-OTHER", salt: shown.salt, commitment: stored.po_number }), false);
});

test("a fit check runs here on a signed offer: limits passed in are never sent, a forged offer is refused, and recorded limits are fetched", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
  const ripaeKey = await loadOrCreateKey(path.join(dir, "ripae-key.json"));
  const agentKey = await loadOrCreateKey(path.join(dir, "agent-key.json"));
  // Synthetic terms for the test only.
  const unsigned = {
    kind: "ripae-offer@v1", offerId: "operating-line", version: 2, lawVersion: null, termsDigest: sha256("terms"), lender: { name: "Test Bank", party: null }, originator: "ripae",
    product: "operating_line", currency: "USD", amount: { min: "10000.00", max: "250000.00" }, price: { apr: "14.00", allIn: null }, fees: [], term: { minMonths: 6, maxMonths: 24 },
    conditions: [], negotiable: { apr: { min: "10.00", max: "14.00" } }, disclosures: [], issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2099-01-01T00:00:00.000Z", sandbox: true,
  };
  let offer: Record<string, unknown> = { ...unsigned, keyId: ripaeKey.keyId, signature: ripaeKey.sign(canonicalJson(unsigned)) };
  const limits = { agents: "all", currency: "USD", maxAmount: "50000.00", maxApr: "12.00", maxAllIn: null, term: { minMonths: 6, maxMonths: 12 }, products: ["operating_line"], approvals: ["sign"], expiresAt: "2099-01-01T00:00:00.000Z" };
  const sent: string[] = [];
  const fake: typeof fetch = async (url, init) => {
    sent.push(`${String(url)} ${String(init?.body ?? "")}`);
    if (String(url).endsWith("/offers.json")) return Response.json({ offers: [{ offerId: "operating-line", version: 2 }] });
    if (String(url).endsWith("/offers/operating-line/2")) return Response.json(offer);
    if (String(url).endsWith("/keys.json")) return Response.json({ keys: [{ keyId: ripaeKey.keyId, publicKey: ripaeKey.publicKey }] });
    if (String(url).endsWith("/v1/get_mandate")) return Response.json({ ok: true, data: { mandateId: "credit-mandate:x", mandate: { ...limits, maxApr: "9.50", kind: "ripae-credit-mandate@v1", party: "acme-com", instructionType: "set-mandate", actor: "counterparty", status: "active", setBy: sha256("ops@acme.com"), setAt: "2026-01-01T00:00:00.000Z" } } });
    return Response.json({ ok: false, error: "unexpected" }, { status: 404 });
  };
  const config: LocalConfig = { url: "https://ripae.example", token: "bearer", party: "acme-com", agentId: null, keyFile: "", configFile: path.join(dir, "config.json"), secretsFile: path.join(dir, "deal-secrets.json") };
  const room = createLocalRoom({ config, key: agentKey, fetch: fake });

  const fits = await room.call("ripae_local_check_fit", { offerId: "operating-line", mandate: limits });
  assert.equal(fits.ok, true, JSON.stringify(fits));
  assert.deepEqual((fits.data as { fits: boolean; window: unknown }).window, { amount: { min: "10000.00", max: "50000.00" }, apr: { min: "10.00", max: "12.00" }, term: { minMonths: 6, maxMonths: 12 } });
  assert.equal(sent.some((line) => line.includes("12.00")), false, "the limits stay on this machine");

  const recorded = await room.call("ripae_local_check_fit", { offerId: "operating-line" });
  assert.deepEqual((recorded.data as { mandateId: string; misses: Array<{ field: string; by?: string }> }).misses.map((miss) => [miss.field, miss.by]), [["apr", "0.50"]]);

  offer = { ...offer, price: { apr: "1.00", allIn: null } };
  assert.equal((await room.call("ripae_local_check_fit", { offerId: "operating-line", version: 2, mandate: limits })).error, "offer_not_verified");
});

test("a quote request and its receipt are signed here with the agent's key, so a tester needs no signature", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
  const key = await loadOrCreateKey(path.join(dir, "agent-key.json"));
  const config: LocalConfig = { url: "https://ripae.example", token: "t", party: "acme-com", agentId: "agent:desk", keyFile: path.join(dir, "agent-key.json"), configFile: path.join(dir, "config.json"), secretsFile: path.join(dir, "deal-secrets.json") };
  const sent: Array<{ url: string; body: Record<string, unknown> }> = [];
  const fake: typeof fetch = async (url, init) => {
    sent.push({ url: String(url), body: init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {} });
    if (String(url).endsWith("/v1/tools")) return Response.json({ ok: true, data: { tools: [{ name: "ripae_acknowledge_quote", inputSchema: { required: ["quoteId", "agentId", "keyId", "signature"], properties: {} } }] } });
    if (String(url).endsWith("/v1/request_quote")) return Response.json({ ok: true, data: { firm: true, quote: { quoteId: "q-1", exchangeDigest: "digest-1" } } });
    return Response.json({ ok: true, data: {} });
  };
  const room = createLocalRoom({ config, key, fetch: fake });
  const ask = { offerId: "operating-line", version: 1, mandateId: "m-1", amount: "50000.00", termMonths: 12 };
  await room.call("ripae_request_quote", ask);
  const request = sent.at(-1)?.body ?? {};
  assert.equal(request.keyId, key.keyId);
  assert.equal(holds(key.publicKey, canonicalJson({ kind: "ripae-quote-request@v1", party: "acme-com", agentId: "agent:desk", ...ask }), String(request.signature)), true);
  await room.call("ripae_acknowledge_quote", { quoteId: "q-1" });
  const receipt = sent.at(-1)?.body ?? {};
  assert.equal(holds(key.publicKey, canonicalJson({ kind: "ripae-quote-received@v1", quoteId: "q-1", party: "acme-com", agentId: "agent:desk", exchangeDigest: "digest-1" }), String(receipt.signature)), true);
  assert.equal((await room.call("ripae_acknowledge_quote", { quoteId: "unknown" })).error?.startsWith("exchange_digest_required"), true);
  const tool = (await room.listTools()).find((entry) => (entry as { name: string }).name === "ripae_acknowledge_quote") as { inputSchema: { required: string[] } };
  assert.deepEqual(tool.inputSchema.required, ["quoteId", "agentId"]);
});

test("a saved bearer is sent only to the server it was saved with", async () => {
  const home = await mkdtemp(path.join(tmpdir(), "ripae-home-"));
  const { writeFile } = await import("node:fs/promises");
  await writeFile(path.join(home, "config.json"), JSON.stringify({ url: "https://record.ripae.ai/", token: "saved-bearer", party: "acme-com" }));
  assert.equal((await configFromEnvironment({ RIPAE_HOME: home })).token, "saved-bearer");
  assert.equal((await configFromEnvironment({ RIPAE_HOME: home, RIPAE_URL: "https://record.ripae.ai" })).token, "saved-bearer");
  assert.equal((await configFromEnvironment({ RIPAE_HOME: home, RIPAE_URL: "https://elsewhere.example" })).token, null);
  // A token given for this run is the caller's choice and goes where they point it.
  assert.equal((await configFromEnvironment({ RIPAE_HOME: home, RIPAE_URL: "https://elsewhere.example", RIPAE_TOKEN: "given" })).token, "given");
});

test("a file's digest is the SHA-256 of its exact bytes, made here, and nothing is sent to Ripae", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
  const key = await loadOrCreateKey(path.join(dir, "agent-key.json"));
  const config: LocalConfig = { url: "https://ripae.example", token: "t", party: "acme-com", agentId: "agent:desk", keyFile: path.join(dir, "agent-key.json"), configFile: path.join(dir, "config.json"), secretsFile: path.join(dir, "deal-secrets.json") };
  let calls = 0;
  const fake: typeof fetch = async () => {
    calls += 1;
    return Response.json({ ok: true, data: {} });
  };
  const room = createLocalRoom({ config, key, fetch: fake });
  const file = path.join(dir, "signed.pdf");
  await writeFile(file, "hello");
  const hashed = await room.call("ripae_local_file_digest", { path: file });
  assert.equal((hashed.data as { digest: string }).digest, "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
  assert.equal((hashed.data as { bytes: number }).bytes, 5);
  assert.equal((await room.call("ripae_local_file_digest", { path: path.join(dir, "missing.pdf") })).error, "file_not_found");
  assert.equal((await room.call("ripae_local_file_digest", { path: "signed.pdf" })).error, "absolute_path_required");
  assert.equal((await room.call("ripae_local_file_digest", { path: dir })).error, "not_a_file");
  assert.equal(calls, 0);
});

// This package runs on Node 20, which has no ML-DSA. The test runs where it does and is skipped where it does not.
const mlDsaAvailable = (() => {
  try {
    generateKeyPairSync("ml-dsa-87" as "ed25519");
    return true;
  } catch {
    return false;
  }
})();

test("an ML-DSA-87 key is made when asked for, read back as it was, and signs what the server checks", { skip: !mlDsaAvailable }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
  const file = path.join(dir, "agent-key.json");
  const first = await loadOrCreateKey(file, "ml-dsa-87");
  assert.equal(first.algorithm, "ml-dsa-87");
  assert.equal(Buffer.from(first.publicKey, "base64").length, 2592);
  assert.equal(JSON.parse(await readFile(file, "utf8")).algorithm, "ml-dsa-87");
  // A key file keeps its own algorithm, whatever is asked for later.
  const again = await loadOrCreateKey(file, "ed25519");
  assert.equal(again.algorithm, "ml-dsa-87");
  assert.equal(again.publicKey, first.publicKey);
  assert.equal(again.keyId, sha256(first.publicKey));
  assert.equal(algorithmHolds("ml-dsa-87", first.publicKey, "hello", again.sign("hello")), true);
  assert.equal(algorithmHolds("ml-dsa-87", first.publicKey, "hello!", again.sign("hello")), false);
  const room = createLocalRoom({ config: { url: "https://ripae.example", token: null, party: null, agentId: null, keyFile: file, configFile: path.join(dir, "config.json"), secretsFile: path.join(dir, "s.json") }, key: again });
  const reply = await handleRpc(room, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "ripae_local_public_key", arguments: {} } }));
  assert.equal(reply?.includes('\\"algorithm\\":\\"ml-dsa-87\\"'), true);
});

test("a key file with no algorithm is Ed25519, and one with an unknown algorithm is refused", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "ripae-local-"));
  const file = path.join(dir, "agent-key.json");
  const made = await loadOrCreateKey(file);
  const stored = JSON.parse(await readFile(file, "utf8"));
  delete stored.algorithm;
  await writeFile(file, JSON.stringify(stored));
  assert.equal((await loadOrCreateKey(file)).algorithm, "ed25519");
  await writeFile(file, JSON.stringify({ ...stored, algorithm: "falcon-1024" }));
  await assert.rejects(() => loadOrCreateKey(file), /does not know/);
  assert.equal(made.algorithm, "ed25519");
});
