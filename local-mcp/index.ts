import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { createReadStream } from "node:fs";
import { chmod, mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import path from "node:path";
// Each import names the one file it needs, so the published package carries only what the signer runs.
import { canonicalJson, contentDigest, sha256 } from "../contracts/canonical.ts";
import { CreditMandateSchema, CreditMandateTermsSchema, verifyOffer } from "../contracts/credit.ts";
import { commitContent, commitmentsIn, committedPaths, fieldSalt, hybridPaths, RECORD_SALT, type ContentMode } from "../reason/commitments.ts";
import { checkFit } from "../reason/creditFit.ts";
import type { MatchProfile } from "../reason/matchConfirm.ts";

export const PACKAGE_NAME = "@ripae/local-mcp" as const;

export type LocalKeyAlgorithm = "ed25519" | "ml-dsa-87";

export interface LocalKey {
  /** What the key signs with. A key file written before the field existed holds an Ed25519 key. */
  algorithm: LocalKeyAlgorithm;
  publicKey: string;
  keyId: string;
  sign(message: string): string;
}

export interface LocalConfig {
  url: string;
  token: string | null;
  party: string | null;
  agentId: string | null;
  keyFile: string;
  /** The algorithm for a key made when there is no key file yet. An existing key file keeps its own. */
  keyAlgorithm?: LocalKeyAlgorithm;
  configFile: string;
  secretsFile: string;
}

const LOCAL_TOOLS = [
  {
    name: "ripae_local_public_key",
    description: "Show this agent's public key, its algorithm and key id. Give the public key to ripae_start when you choose agent_signed (Ed25519 keys only), or register it with ripae_register_agent_key, passing the algorithm.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "ripae_local_disclose",
    description:
      "Show one committed field of a deal to someone outside it. Returns the field's value and salt; with the record bundle, they can check that value against the record without seeing the other committed fields. Needs the deal secret, kept on this machine.",
    inputSchema: {
      type: "object",
      properties: { dealId: { type: "string" }, path: { type: "string" }, value: { description: "The field's value as all parties recorded it." }, dealSecret: { type: "string" } },
      required: ["dealId", "path", "value"],
      additionalProperties: false,
    },
  },
  {
    name: "ripae_local_file_digest",
    description:
      "Hash a file on this machine for a template's digest field: `sha256:` and the hex SHA-256 of its exact bytes. Hash the final file all parties hold, such as the signed PDF. The file never leaves this machine.",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string", description: "The file's absolute path on this machine, or a path starting with ~ for the home folder." } },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "ripae_local_check_fit",
    description:
      "Check a Ripae credit offer against your owner's credit limits on this machine. Fetches the signed offer and Ripae's keys, checks the signature, and runs the same fit check Ripae runs. Pass mandate to keep your limits to yourself; without it, your company's recorded limits are fetched with ripae_get_mandate.",
    inputSchema: {
      type: "object",
      properties: {
        offerId: { type: "string" },
        version: { type: "integer", minimum: 1, description: "Omitted, the version open now." },
        mandate: { type: "object", description: "Limits in the ripae-credit-mandate@v1 shape: agents, currency, maxAmount, maxApr, maxAllIn, term, products, approvals, expiresAt." },
      },
      required: ["offerId"],
      additionalProperties: false,
    },
  },
];

const LOCAL_ARGS = {
  contentMode: { type: "string", enum: ["hybrid", "committed", "full"], description: "This local server only. hybrid (default) keeps amounts, currency, dates and parties in full and sends Ripae a salted commitment for every other field." },
  dealSecret: { type: "string", description: "This local server only. The secret all parties share to commit fields. Omitted on a proposal, one is made and returned; share it with the other company's agent, never with Ripae." },
};

/** PKCS#8 for an ML-DSA-87 private key held as its 32-byte seed, and the SPKI prefix before its 2592-byte public key. */
const ML_DSA_SPKI_PREFIX_BYTES = 22;
const ML_DSA_PUBLIC_KEY_BYTES = 2592;

/** Reads the key file, or makes a new key and writes it readable by this user only. */
export async function loadOrCreateKey(file: string, algorithm: LocalKeyAlgorithm = "ed25519"): Promise<LocalKey> {
  let stored: { privateKey: string; publicKey: string; algorithm?: string } | null = null;
  try {
    stored = JSON.parse(await readFile(file, "utf8")) as { privateKey: string; publicKey: string; algorithm?: string };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (!stored) {
    // ML-DSA-87 needs Node 24.6 or newer. This package runs on older Node for Ed25519, so it is asked for by name and fails plainly.
    const pair = generateKeyPairSync(algorithm === "ml-dsa-87" ? ("ml-dsa-87" as "ed25519") : "ed25519");
    const spki = pair.publicKey.export({ format: "der", type: "spki" });
    const raw = algorithm === "ml-dsa-87" ? spki.subarray(ML_DSA_SPKI_PREFIX_BYTES) : spki.subarray(-32);
    stored = { privateKey: pair.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"), publicKey: raw.toString("base64"), algorithm };
    await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
    await writeFile(file, `${JSON.stringify(stored, null, 2)}\n`, { mode: 0o600, flag: "wx" });
  }
  await chmod(file, 0o600);
  const named = stored.algorithm ?? "ed25519";
  if (named !== "ed25519" && named !== "ml-dsa-87") throw new Error(`${file} holds a key of an algorithm this server does not know: ${named}`);
  const privateKey = createPrivateKey({ key: Buffer.from(stored.privateKey, "base64"), format: "der", type: "pkcs8" });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const derived = (named === "ml-dsa-87" ? spki.subarray(ML_DSA_SPKI_PREFIX_BYTES) : spki.subarray(-32)).toString("base64");
  if (derived !== stored.publicKey || (named === "ml-dsa-87" && Buffer.from(derived, "base64").length !== ML_DSA_PUBLIC_KEY_BYTES)) throw new Error(`${file} holds a public key that does not match its private key`);
  return { algorithm: named, publicKey: stored.publicKey, keyId: sha256(stored.publicKey), sign: (message) => sign(null, Buffer.from(message, "utf8"), privateKey).toString("base64") };
}

export async function configFromEnvironment(env: Record<string, string | undefined>): Promise<LocalConfig> {
  const home = env.RIPAE_HOME ?? path.join(homedir(), ".ripae");
  const configFile = path.join(home, "config.json");
  let saved: Partial<LocalConfig> = {};
  try {
    saved = JSON.parse(await readFile(configFile, "utf8")) as Partial<LocalConfig>;
  } catch {
    saved = {};
  }
  const url = env.RIPAE_URL ?? saved.url;
  if (!url) throw new Error("RIPAE_URL is required: the hosted Ripae address, such as https://ripae.example");
  const trimmed = url.replace(/\/$/, "");
  // A saved bearer was issued by the server saved beside it. It is sent only there, never to another RIPAE_URL.
  const savedToken = saved.token && saved.url && saved.url.replace(/\/$/, "") === trimmed ? saved.token : null;
  return {
    url: trimmed,
    token: env.RIPAE_TOKEN ?? savedToken ?? null,
    party: env.RIPAE_PARTY ?? saved.party ?? null,
    agentId: env.RIPAE_AGENT_ID ?? saved.agentId ?? null,
    keyFile: env.RIPAE_KEY_FILE ?? path.join(home, "agent-key.json"),
    keyAlgorithm: env.RIPAE_KEY_ALGORITHM === "ml-dsa-87" ? "ml-dsa-87" : "ed25519",
    configFile,
    secretsFile: path.join(home, "deal-secrets.json"),
  };
}

/** The exact message an agent signs for one side of one deal. It matches the room's ripae-claim@v1. */
export function claimToSign(input: { dealId: string; party: string; content: Record<string, unknown> }): string {
  return canonicalJson({ kind: "ripae-claim@v1", dealId: input.dealId, party: input.party, contentHash: contentDigest(input.content) });
}

/**
 * The local server's tool calls. Confirms and proposals are signed here, so the key never leaves this machine.
 * Everything else is forwarded unchanged to the hosted HTTPS API.
 */
export function createLocalRoom(input: { config: LocalConfig; key: LocalKey; fetch?: typeof fetch }) {
  const config = { ...input.config };
  const send = input.fetch ?? fetch;
  const digests = new Map<string, string>();

  async function remote(name: string, args: Record<string, unknown>): Promise<{ ok: boolean; data?: unknown; error?: string }> {
    const response = await send(`${config.url}/v1/${name.replace(/^ripae_/, "")}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(config.token ? { authorization: `Bearer ${config.token}` } : {}) },
      body: JSON.stringify(args),
    });
    const body = (await response.json().catch(() => ({ ok: false, error: `status ${response.status}` }))) as { ok: boolean; data?: unknown; error?: string };
    return body;
  }

  async function published(pathname: string): Promise<unknown> {
    const response = await send(`${config.url}${pathname}`).catch(() => null);
    return response?.ok ? response.json().catch(() => null) : null;
  }

  /** The fit check runs here on the signed offer, so limits passed in never leave this machine. */
  async function checkFitLocally(args: Record<string, unknown>): Promise<{ ok: boolean; data?: unknown; error?: string }> {
    const offerId = String(args.offerId ?? "");
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(offerId)) return { ok: false, error: "schema_invalid" };
    let version = typeof args.version === "number" ? args.version : null;
    if (version === null) {
      const index = (await published("/.well-known/ripae/offers.json")) as { offers?: Array<{ offerId: string; version: number }> } | null;
      version = index?.offers?.find((entry) => entry.offerId === offerId)?.version ?? null;
      if (version === null) return { ok: false, error: "offer_not_found" };
    }
    const offer = await published(`/.well-known/ripae/offers/${offerId}/${version}`);
    if (offer === null) return { ok: false, error: "offer_not_found" };
    const keys = ((await published("/.well-known/ripae/keys.json")) as { keys?: Array<{ keyId: string; publicKey: string }> } | null)?.keys ?? [];
    const at = new Date().toISOString();
    const verdict = verifyOffer(offer, keys, at);
    if (!verdict.offer || !verdict.checks.key || !verdict.checks.signature) return { ok: false, error: "offer_not_verified", data: verdict.checks };
    let terms = CreditMandateTermsSchema.safeParse(args.mandate);
    let mandateId: string | null = null;
    if (args.mandate === undefined) {
      const recorded = await remote("ripae_get_mandate", {});
      if (!recorded.ok) return recorded;
      const current = recorded.data as { mandateId: string; mandate: unknown };
      const mandate = CreditMandateSchema.safeParse(current.mandate);
      if (!mandate.success || mandate.data.status !== "active") return { ok: false, error: "mandate_not_found" };
      terms = { success: true, data: mandate.data };
      mandateId = current.mandateId;
    }
    if (!terms.success) return { ok: false, error: "schema_invalid" };
    return { ok: true, data: { offerId, version, sandbox: verdict.offer.sandbox, notes: verdict.notes, mandateId, ...checkFit(verdict.offer, terms.data, at) } };
  }

  async function listTools(): Promise<unknown[]> {
    const response = await send(`${config.url}/v1/tools`).catch(() => null);
    const body = response?.ok ? ((await response.json()) as { data?: { tools?: Array<{ name: string; inputSchema?: { properties?: Record<string, unknown> } }> } }) : null;
    const remoteTools = (body?.data?.tools ?? []).map((tool) => {
      if (tool.name === "ripae_propose_record" || tool.name === "ripae_confirm_record") return { ...tool, inputSchema: { ...tool.inputSchema, properties: { ...tool.inputSchema?.properties, ...LOCAL_ARGS } } };
      // This server signs these two with the agent's key, so a caller need not pass keyId or signature.
      if (tool.name === "ripae_request_quote" || tool.name === "ripae_acknowledge_quote") {
        const schema = (tool.inputSchema ?? {}) as { required?: string[]; properties?: Record<string, unknown> };
        const extra = tool.name === "ripae_acknowledge_quote" ? { exchangeDigest: { type: "string", description: "The exchangeDigest from the quote. Optional when the quote was requested through this server." } } : {};
        return { ...tool, inputSchema: { ...schema, required: (schema.required ?? []).filter((field) => field !== "keyId" && field !== "signature"), properties: { ...schema.properties, ...extra } } };
      }
      return tool;
    });
    return [...LOCAL_TOOLS, ...remoteTools];
  }

  async function profileFor(dealType: string): Promise<MatchProfile | null> {
    const listed = await remote("ripae_list_deal_types", {});
    const found = (listed.data as { dealTypes?: Array<{ id: string; version: string; fields: MatchProfile["fields"] }> } | undefined)?.dealTypes?.find((entry) => entry.id === dealType);
    return found ? { id: found.id, version: found.version, dealType: found.id, fields: found.fields } : null;
  }

  function signed(dealId: string, content: Record<string, unknown>) {
    return { signature: input.key.sign(claimToSign({ dealId, party: config.party as string, content })), keyId: input.key.keyId };
  }

  async function call(name: string, args: Record<string, unknown>): Promise<{ ok: boolean; data?: unknown; error?: string }> {
    if (name === "ripae_local_public_key") return { ok: true, data: { algorithm: input.key.algorithm, publicKey: input.key.publicKey, keyId: input.key.keyId, party: config.party, agentId: config.agentId } };
    if (name === "ripae_local_check_fit") return checkFitLocally(args);
    if (name === "ripae_local_file_digest") return fileDigest(args.path);
    if (name === "ripae_local_disclose") {
      const dealId = String(args.dealId ?? "");
      const secret = typeof args.dealSecret === "string" ? args.dealSecret : (await readSecrets(config.secretsFile))[dealId];
      if (!secret) return { ok: false, error: "deal_secret_required" };
      return { ok: true, data: { dealId, path: String(args.path), value: args.value, salt: fieldSalt(secret, dealId, String(args.path)) } };
    }
    const { contentMode, dealSecret, ...forward } = args;
    if (name === "ripae_request_quote" && forward.signature === undefined) {
      const agentId = String(forward.agentId ?? config.agentId ?? "");
      if (!config.party || !agentId) return { ok: false, error: "party_unknown: finish signup and name your agent (agentId) first" };
      const message = canonicalJson({ kind: "ripae-quote-request@v1", party: config.party, agentId, offerId: forward.offerId, version: forward.version, mandateId: forward.mandateId, amount: forward.amount, termMonths: forward.termMonths });
      const result = await remote(name, { ...forward, agentId, keyId: input.key.keyId, signature: input.key.sign(message) });
      const quote = (result.data as { quote?: { quoteId?: string; exchangeDigest?: string } } | undefined)?.quote;
      if (result.ok && quote?.quoteId && quote.exchangeDigest) digests.set(quote.quoteId, quote.exchangeDigest);
      return result;
    }
    if (name === "ripae_acknowledge_quote" && forward.signature === undefined) {
      const { exchangeDigest: given, ...rest } = forward;
      const agentId = String(rest.agentId ?? config.agentId ?? "");
      const digest = typeof given === "string" ? given : digests.get(String(rest.quoteId));
      if (!config.party || !agentId) return { ok: false, error: "party_unknown: finish signup and name your agent (agentId) first" };
      if (!digest) return { ok: false, error: "exchange_digest_required: pass the exchangeDigest from the quote, or request the quote through this server" };
      const message = canonicalJson({ kind: "ripae-quote-received@v1", quoteId: rest.quoteId, party: config.party, agentId, exchangeDigest: digest });
      return remote(name, { ...rest, agentId, keyId: input.key.keyId, signature: input.key.sign(message) });
    }
    if (name === "ripae_confirm_record" && forward.signature === undefined) {
      if (!config.party) return { ok: false, error: "party_unknown: set RIPAE_PARTY or finish signup through this server" };
      const dealId = String(forward.dealId ?? "");
      const current = await remote("ripae_get_record", { dealId });
      if (!current.ok) return current;
      const found = current.data as { dealType: string; committed?: string[]; draft: { content: Record<string, unknown> } };
      const committed = found.committed ?? [];
      // Hidden (committed) fields are only hashes in the draft. This server signs them only once it has opened
      // them, from the content and dealSecret the other company shared, never as the server sent them.
      if (forward.content === undefined && committed.length > 0) {
        return { ok: false, error: `content_required: this draft hides ${committed.join(", ")}. Pass the content you agreed to, with the dealSecret the other company shared, so those fields are checked before signing.` };
      }
      let content = (forward.content as Record<string, unknown> | undefined) ?? found.draft.content;
      // The draft's record salt goes into your own version before it is signed.
      if (forward.content !== undefined && found.draft.content[RECORD_SALT] !== undefined) content = { ...content, [RECORD_SALT]: found.draft.content[RECORD_SALT] };
      if (forward.content !== undefined && committed.length > 0) {
        const secret = typeof dealSecret === "string" ? dealSecret : (await readSecrets(config.secretsFile))[dealId];
        if (!secret) return { ok: false, error: "deal_secret_required: this draft has committed fields. Pass the dealSecret the other company shared." };
        const profile = await profileFor(found.dealType);
        if (!profile) return { ok: false, error: "profile_not_found" };
        content = commitContent({ profile, dealId, dealSecret: secret, content, paths: committed });
        await saveSecret(config.secretsFile, dealId, secret);
      }
      return remote(name, { ...forward, agentId: forward.agentId ?? config.agentId ?? undefined, content, ...signed(dealId, content) });
    }
    if (name === "ripae_propose_record" && forward.signature === undefined) {
      if (!config.party) return { ok: false, error: "party_unknown: set RIPAE_PARTY or finish signup through this server" };
      const mode = (contentMode ?? "hybrid") as ContentMode;
      const dealId = typeof forward.dealId === "string" ? forward.dealId : `deal-${randomBytes(10).toString("hex")}`;
      let content = forward.content as Record<string, unknown>;
      let secret: string | null = null;
      if (mode !== "full") {
        const profile = await profileFor(String(forward.dealType));
        if (!profile) return { ok: false, error: "profile_not_found" };
        secret = typeof dealSecret === "string" ? dealSecret : randomBytes(32).toString("hex");
        content = commitContent({ profile, dealId, dealSecret: secret, content, paths: mode === "committed" ? committedPaths(profile) : hybridPaths(profile) });
        await saveSecret(config.secretsFile, dealId, secret);
      }
      // With no committed field to salt it, a signed proposal carries its own record salt.
      if (forward.confirm !== false && content[RECORD_SALT] === undefined && !JSON.stringify(content).includes('"commit:sha256:')) {
        content = { ...content, [RECORD_SALT]: randomBytes(32).toString("hex") };
      }
      const result = await remote(name, { ...forward, dealId, content, agentId: forward.agentId ?? config.agentId ?? undefined, ...(forward.confirm === false ? {} : signed(dealId, content)) });
      if (!result.ok || secret === null) return result;
      const profile = await profileFor(String(forward.dealType));
      return {
        ok: true,
        data: {
          ...(result.data as Record<string, unknown>),
          dealSecret: secret,
          committed: profile ? commitmentsIn(content, profile) : [],
          note: "Share dealSecret with the other companies' agents so they can confirm the committed fields. Never send it to Ripae.",
        },
      };
    }
    const result = await remote(name, forward);
    if (name === "ripae_finish_signup" && result.ok) {
      const data = result.data as { party: string; bearer: string };
      config.token = data.bearer;
      config.party = data.party;
      await saveConfig(config);
      return { ok: true, data: { ...data, bearer: "saved to this machine's Ripae config", configFile: config.configFile } };
    }
    return result;
  }

  return { call, listTools, config };
}

async function readSecrets(file: string): Promise<Record<string, string>> {
  try {
    return JSON.parse(await readFile(file, "utf8")) as Record<string, string>;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return {};
    throw error;
  }
}

async function saveSecret(file: string, dealId: string, secret: string): Promise<void> {
  const secrets = await readSecrets(file);
  if (secrets[dealId] === secret) return;
  await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  await writeFile(file, `${JSON.stringify({ ...secrets, [dealId]: secret }, null, 2)}\n`, { mode: 0o600 });
  await chmod(file, 0o600);
}

async function saveConfig(config: LocalConfig): Promise<void> {
  await mkdir(path.dirname(config.configFile), { recursive: true, mode: 0o700 });
  await writeFile(config.configFile, `${JSON.stringify({ url: config.url, token: config.token, party: config.party, agentId: config.agentId }, null, 2)}\n`, { mode: 0o600 });
  await chmod(config.configFile, 0o600);
}

/** Newline-delimited JSON-RPC over stdio, as MCP clients launch local servers. */
export async function handleRpc(room: ReturnType<typeof createLocalRoom>, line: string): Promise<string | null> {
  let rpc: { jsonrpc?: string; id?: unknown; method?: string; params?: { name?: string; arguments?: Record<string, unknown>; protocolVersion?: string } };
  try {
    rpc = JSON.parse(line) as typeof rpc;
  } catch {
    return JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
  }
  if (rpc.id === undefined || rpc.id === null) return null;
  const reply = (result: unknown) => JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result });
  if (rpc.method === "initialize") {
    return reply({
      protocolVersion: rpc.params?.protocolVersion ?? "2025-06-18",
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "ripae-local", version: "0.2.3" },
      instructions: "Ripae records deals two companies' agents already agreed. It does not negotiate or find a counterparty: agree terms with the other agent first, then record them here. This local server holds your agent's signing key and signs each confirm, so records seal as agent_signed (stronger evidence than ripae_attested). Pass contentMode: hybrid on ripae_propose_record for records that matter beyond a few months — amounts, dates, currency and parties stay cleartext, every other field is a salted commitment Ripae cannot read, and the dealSecret stays on this machine. Share the dealSecret with the counterparty's agent yourself, never with Ripae.",
    });
  }
  if (rpc.method === "ping") return reply({});
  if (rpc.method === "tools/list") return reply({ tools: await room.listTools() });
  if (rpc.method === "tools/call") {
    const name = rpc.params?.name ?? "";
    const result = await room.call(name, rpc.params?.arguments ?? {}).catch((error: unknown) => ({ ok: false, error: error instanceof Error ? error.message : "call failed" }));
    return reply({ content: [{ type: "text", text: JSON.stringify(result) }], structuredContent: result, isError: !result.ok });
  }
  return JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32601, message: `method not found: ${rpc.method}` } });
}

/**
 * The digest a template's `digest` field takes for a file: SHA-256 of its exact bytes, read as a stream so a large batch
 * file hashes too. The path must be absolute or start with `~`: a relative path would resolve against wherever this
 * server was started, which the agent cannot see.
 */
async function fileDigest(file: unknown): Promise<{ ok: boolean; data?: unknown; error?: string }> {
  if (typeof file !== "string" || file.length === 0) return { ok: false, error: "path_required" };
  const home = file === "~" || file.startsWith("~/") || file.startsWith(`~${path.sep}`);
  if (!home && !path.isAbsolute(file)) return { ok: false, error: "absolute_path_required" };
  const target = home ? path.join(homedir(), file.slice(1)) : path.resolve(file);
  try {
    const found = await stat(target);
    if (!found.isFile()) return { ok: false, error: "not_a_file" };
    const hash = createHash("sha256");
    for await (const chunk of createReadStream(target)) hash.update(chunk as Buffer);
    return { ok: true, data: { path: target, bytes: found.size, digest: `sha256:${hash.digest("hex")}` } };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return { ok: false, error: code === "ENOENT" ? "file_not_found" : code === "EACCES" || code === "EPERM" ? "permission_denied" : `file_unreadable: ${code ?? "unknown"}` };
  }
}
