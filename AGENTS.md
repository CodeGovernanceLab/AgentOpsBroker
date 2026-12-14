# AGENTS.md

Rules for AI agents and maintainers working in `CodeGovernanceLab/AgentOpsBroker`.
`CLAUDE.md` and `GEMINI.md` contain only `@AGENTS.md`.

## What this repository is

Public Cloudflare Worker broker (`index.mjs`) and workstation CLI (`client`) that
mint short-lived, single-repository GitHub App tokens for development hosts
without storing Builder PEM keys on workstations.

## Local checks

```sh
node tests.mjs
```

## Rules

- Public repository: never commit real `policy.json`, device tokens, GitHub App
  private keys, private repository names, account IDs, or personal details.
- Never push directly to `main`; always open a pull request on a topic branch.
- Private policy lives in the owner's private records repository and is deployed
  to the Worker `POLICY` secret via its protected GitHub Actions workflow
  (`broker-production` environment, single-account Cloudflare Account API Token);
  manual `wrangler secret put POLICY` is break-glass only.
