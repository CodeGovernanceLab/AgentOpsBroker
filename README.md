# AgentOpsBroker

Credential-free GitHub App token broker (Cloudflare Worker + workstation CLI) for
[CodeGovernanceLab/AgentOps](https://github.com/CodeGovernanceLab/AgentOps).

Development hosts never hold the Builder GitHub App private key. Each host holds
only a revocable device token (or connects through a local Unix proxy socket) and
requests short-lived, single-repository, minimum-permission installation tokens
from the broker Worker.

## Components

- `index.mjs` — Cloudflare Worker validating device tokens, repository rulesets,
  and per-repository scopes before minting short-lived GitHub App tokens. Also
  handles scoped server-side relays (`relay-ops`, `relay-pr`, `relay-push`) so
  development hosts never hold broad `issues: write` or direct private-repo
  credentials.
- `client` — workstation helper installed as `~/.local/bin/agentops-builder`
  (supports `gh` wrapping, `check <owner/repo> [scope]`, and allowlisted
  `ops run|enable|disable <workflow.yml> -R <owner/repo>` via `relay-ops`).
  Reads optional relay-only repositories from `AGENTOPS_BROKER_RELAY_REPOS` or
  `~/.config/agentops/broker/relay-repos` (one `owner/repo` per line).
- `policy/policy.example.json` — schema example for the Worker `POLICY` secret.
  Real device and repository policies stay in the owner's private records
  repository and are synced via its protected GitHub Actions policy-deploy
  workflow (`broker-production` environment with a single-account Cloudflare
  Account API Token; manual `wrangler secret put POLICY` is break-glass only).
- `tests.mjs`, `test-*.mjs` — offline unit tests.
- `.github/workflows/broker-deploy.yml` — deploys Worker code on Owner-approved merges to `main` via the `broker-production` environment (`CLOUDFLARE_API_TOKEN` Account API Token, `CLOUDFLARE_ACCOUNT_ID`), preserving existing Worker secrets.

## Local checks

```sh
node tests.mjs
```

## License

MIT License. See [LICENSE](LICENSE).
