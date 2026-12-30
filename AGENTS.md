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
node test-readonly-session.mjs
node test-catalog.mjs
node test-ci.mjs
node test-ops.mjs
node test-pr-close.mjs
node test-relay.mjs
node test-single.mjs
node test-workflow.mjs
python3 -m unittest test_client_ops.py -v
python3 -m unittest discover -s vps-proxy -p 'test_*.py' -v
python3 -m unittest discover -s deploy -p 'test_*.py' -v
```

## Rules

- Public repository: never commit real `policy.json`, device tokens, GitHub App
  private keys, private repository names, account IDs, or personal details.
- Never push directly to `main`; always open a pull request on a topic branch.
- Private policy lives in the owner's private records repository. `deploy-policy.yml`
  uploads it after `deploy/records.py` verified the Owner's approval; manual
  `wrangler secret put POLICY` is break-glass only. Deployment logs are public: print
  no private repository name, address or payload content.
