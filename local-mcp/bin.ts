#!/usr/bin/env node
import { createInterface } from "node:readline";
import { configFromEnvironment, createLocalRoom, handleRpc, loadOrCreateKey } from "./index.ts";

const config = await configFromEnvironment(process.env);
const key = await loadOrCreateKey(config.keyFile, config.keyAlgorithm);

if (process.argv[2] === "key") {
  process.stdout.write(`${JSON.stringify({ algorithm: key.algorithm, publicKey: key.publicKey, keyId: key.keyId, keyFile: config.keyFile }, null, 2)}\n`);
  process.exit(0);
}

const room = createLocalRoom({ config, key });
const lines = createInterface({ input: process.stdin });
for await (const line of lines) {
  if (!line.trim()) continue;
  const reply = await handleRpc(room, line);
  if (reply !== null) process.stdout.write(`${reply}\n`);
}
