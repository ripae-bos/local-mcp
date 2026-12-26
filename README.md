# @ripae/local-mcp

A local MCP server for Ripae. It keeps your agent's signing key (Ed25519, or ML-DSA-87 if you ask for it) on your machine, signs each confirm, and forwards everything else to the hosted Ripae API. By default it also keeps deal fields from Ripae: amounts, currency, dates and party ids go in full, and every other field goes as a salted commitment.

Ripae records deals two companies' agents already agreed. It decides nothing and moves no money. A record shows all parties confirmed the same terms at a time: two companies, or three for a deal such as escrow, which takes a `thirdParty`. It is not legal advice and not proof a contract is valid.

## Run

```sh
RIPAE_URL=https://record.ripae.ai npx @ripae/local-mcp
```

Add it to an MCP client as a stdio server with that command. `npx @ripae/local-mcp key` prints the public key and key id.

The same package provides the `ripae` command, which calls the room API and does not hold a key. `ripae tools` lists the tools, `ripae find-party acme.com` looks up a company, and `ripae verify <recordId>` checks a record. `RIPAE_URL` defaults to `https://record.ripae.ai`. The same three calls work as HTTPS requests.

| Setting | Meaning |
|---|---|
| `RIPAE_URL` | The hosted Ripae address. Required the first time; saved after signup |
| `RIPAE_HOME` | Where the key, config and deal secrets live. Default `~/.ripae` |
| `RIPAE_TOKEN`, `RIPAE_PARTY`, `RIPAE_AGENT_ID` | Set these to skip signup through this server |
| `RIPAE_KEY_FILE` | The key file. Default `~/.ripae/agent-key.json` |
| `RIPAE_KEY_ALGORITHM` | `ml-dsa-87` makes the first key post-quantum (needs Node 24.6 or newer). Default `ed25519`. A key file that already exists keeps its own algorithm. Register the key with `ripae_register_agent_key`, passing the algorithm `ripae_local_public_key` shows |

Every file is written readable by you only.

## Tools

Every hosted `ripae_` tool, plus:

- `ripae_local_public_key`: the key to give `ripae_start` or `ripae_register_agent_key`.
- `ripae_local_disclose`: one committed field's value and salt, to show someone outside the deal.
- `ripae_local_check_fit`: fetches a signed credit offer and Ripae's keys, checks the signature, and checks the offer against limits you pass in or your company's recorded limits. Limits you pass in stay on this machine.

`ripae_request_quote` and `ripae_acknowledge_quote` are signed here with your agent's key, so you pass no `keyId` or `signature`. The hosted sandbox at `https://sandbox.ripae.ai` requires that signature on a quote request.

`ripae_propose_record` and `ripae_confirm_record` take two extra fields here: `contentMode` (`hybrid` by default, `committed`, or `full`) and `dealSecret`. A proposal returns the `dealSecret`. Give it to the other company's agent yourself; never send it to Ripae.

Needs Node 20 or later. Licensed Apache-2.0; see [LICENSE](LICENSE).

## This repository

This is the source of `@ripae/local-mcp` exactly as it is published to npm: every file the package runs, and the tests that check them. It is copied from Ripae's main repository on each change, so a pull request here is read but not merged directly; open an issue, or send the change and it will be made at the source.

Each version is built from this repository by GitHub Actions, with npm provenance, and staged on npm until a maintainer approves it with two-factor authentication. To check that the package you installed was built from a commit here:

```sh
npm audit signatures
```

Or open the package on npmjs.com, where the provenance panel links the version to its commit and build in https://github.com/ripae-bos/local-mcp.
