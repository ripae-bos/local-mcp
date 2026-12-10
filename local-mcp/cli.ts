#!/usr/bin/env node

/** The Ripae CLI. It calls the room API. It does not hold a signing key; ripae-local-mcp does that. */

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const DEFAULT_URL = "https://record.ripae.ai";

export const CLI_HELP = `ripae — call the Ripae room API

Usage:
  ripae tools
  ripae find-party <domain>
  ripae verify <recordId>
  ripae help

RIPAE_URL is the service. The default is https://record.ripae.ai.
RIPAE_TOKEN is sent as a bearer when it is set. tools, find-party, and verify do not need one.

The ripae-local-mcp command in the same package is the local signer, not this CLI.
`;

export async function runCli(
  argv: readonly string[],
  env: Record<string, string | undefined>,
  fetchImpl: typeof fetch,
): Promise<{ code: number; stdout: string; stderr: string }> {
  const [command, ...rest] = argv;
  const base = String(env.RIPAE_URL ?? DEFAULT_URL).trim().replace(/\/+$/, "");
  if (!command || command === "help" || command === "--help" || command === "-h") return { code: 0, stdout: CLI_HELP, stderr: "" };
  if (command === "tools") return print(await call(fetchImpl, `${base}/v1/tools`, "GET", undefined, env.RIPAE_TOKEN));
  if (command === "find-party") {
    const domain = rest[0];
    if (!domain) return { code: 2, stdout: "", stderr: "usage: ripae find-party <domain>\n" };
    return print(await call(fetchImpl, `${base}/v1/find_party`, "POST", { domain }, env.RIPAE_TOKEN));
  }
  if (command === "verify") {
    const recordId = rest[0];
    if (!recordId) return { code: 2, stdout: "", stderr: "usage: ripae verify <recordId>\n" };
    return print(await call(fetchImpl, `${base}/v1/verify_record`, "POST", { recordId }, env.RIPAE_TOKEN));
  }
  return { code: 2, stdout: "", stderr: `unknown command: ${command}\n${CLI_HELP}` };
}

async function call(fetchImpl: typeof fetch, url: string, method: "GET" | "POST", body: unknown, token: string | undefined): Promise<Response> {
  const headers: Record<string, string> = { accept: "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  return fetchImpl(url, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
}

async function print(response: Response): Promise<{ code: number; stdout: string; stderr: string }> {
  const text = await response.text();
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    parsed = null;
  }
  const stdout = `${parsed === null ? text : JSON.stringify(parsed, null, 2)}\n`;
  const refused = parsed !== null && typeof parsed === "object" && "ok" in parsed && (parsed as { ok: unknown }).ok === false;
  if (!response.ok || refused) return { code: 1, stdout, stderr: "" };
  return { code: 0, stdout, stderr: "" };
}

/**
 * True when this file is the program being run, not an import. npm runs a bin through a link named for the command
 * (`ripae`), so the link is followed to the file before the two are compared.
 */
function isEntry(argument: string | undefined): boolean {
  if (!argument) return false;
  try {
    return realpathSync(argument) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntry(process.argv[1])) {
  const result = await runCli(process.argv.slice(2), process.env, globalThis.fetch);
  process.stdout.write(result.stdout);
  process.stderr.write(result.stderr);
  process.exit(result.code);
}
