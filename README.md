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
  handles scoped server-side relays (`relay-ops`, `relay-pr`, `relay-pr-close`,
  `relay-push`) and
  short-lived HMAC `readonly-session` cookies (`<= 300s`, origin-bound,
  `readonly_verify` GET-only role) for allowlisted interactive verification
  targets. `readonly-session` is separated from write-capable roles: it requires
  the dedicated `verifier` role (`readonlyTargets` only, zero write/relay/ops
  grants) granted as a separate device capability, verifiable write-guard `403`
  evidence (default 30-day max age, or `evidenceMaxAgeDays: null` to pin
  verification to target `head_sha` changes without calendar expiry), and a
  per-device mint cap (`<= 12` per hour). Each device token supports either a
  Unix epoch `expires` timestamp or `expires: null` for revocable long-lived
  workstations (revoked immediately by removing the device hash from policy).
  Sites can instead verify `ed1.` tokens with a public key: the Worker signs with
  one Ed25519 key (`READONLY_SIGNING_KEY`) and reads these sites from
  `READONLY_TARGETS` (`{"<target>":{"origin","ttl","data"}}`). A verifier device may
  request any target listed there. The token names its key id, so a site can accept
  two public keys during rotation.
  Workflow pushes go to topic branches only. With `noWorkflows` in a role, every
  repository in `write` accepts them except the listed ones; without it, only the
  repositories in `workflows` do. A pushed workflow runs before anyone approves it,
  so list repositories whose repo-level secrets or runners it could reach.
- `client` — workstation helper installed as `~/.local/bin/agentops-builder`
  (supports `catalog`, which prints every repository of the readable owners as JSON,
  private and archived ones included; `gh` wrapping including scoped `gh pr close` via `relay-pr-close`
  for open Builder-authored pull requests, `check <owner/repo> [scope]`, allowlisted
  `ops run|enable|disable <workflow.yml> -R <owner/repo>` via `relay-ops`, which
  waits up to `--wait` seconds (120) for the coordinator's answer and exits
  non-zero when the request is refused, and
  `readonly-session <target>` which prints the ephemeral cookie to stdout only
  for piping into a local Playwright session). Prefer
  `readonly-session <target> --exec <command>`: it prints nothing and passes the
  session in `READONLY_VERIFY_ORIGIN`, `READONLY_VERIFY_COOKIE_NAME` and
  `READONLY_VERIFY_COOKIE`.
  Reads optional relay-only repositories from `AGENTOPS_BROKER_RELAY_REPOS` or
  `~/.config/agentops/broker/relay-repos` (one `owner/repo` per line).
- `policy/policy.example.json` — schema example for the Worker `POLICY` secret.
  Real device and repository policies stay in the owner's private records
  repository; `deploy-policy.yml` uploads them (see [Deployments](#deployments)).
  Manual `wrangler secret put POLICY` is break-glass only.
- `vps-proxy/` — credential-isolated Linux Unix-socket proxy
  (`agentops-broker-proxy.py`), hardened `systemd` unit
  (`agentops-broker-proxy.service`), install/upgrade guide, and header-parity
  tests (`test_proxy_headers.py`) ensuring every header sent by `client` and
  read by `index.mjs` is allowlisted.
- `deploy/` — checks and helpers for the deployments below.
- `tests.mjs`, `test-*.mjs` — offline unit tests.
- `.github/workflows/broker-deploy.yml` — deploys Worker code on Owner-approved merges to `main` via the `broker-production` environment (`CLOUDFLARE_API_TOKEN` Account API Token, `CLOUDFLARE_ACCOUNT_ID`), preserving existing Worker secrets.

## Deployments

The private records repository has no branch protection on its plan, so the
deployments that need its data run from this protected repository.

| Workflow | Environment | What it does |
| --- | --- | --- |
| `broker-deploy.yml` | `broker-production` | Worker code, on merge |
| `deploy-policy.yml` | `broker-policy` | device policy, repository ids and read-only targets |
| `rotate-readonly-key.yml` | `broker-policy` | a new read-only signing key |
| `deploy-gateway.yml` | `gateway-production` | the approved AiTaskService release with the private callers |

`deploy/records.py` reads named JSON files from the private repository and runs none of
its code. It refuses a payload unless every change since a fixed baseline came from a
pull request that the Owner approved after its last push, and unless `main` was never
rewritten. Move the baseline forward only to a commit that was deployed.

`broker-policy` and `gateway-production` accept only `main` and need the Owner's review
for each run. Logs are public: names that must stay private are environment secrets, and
`deploy/quiet.sh` hides command output.

| Environment secret | `broker-policy` | `gateway-production` |
| --- | --- | --- |
| `RECORDS_REPOSITORY` (`owner/name`) | yes | yes |
| `RECORDS_READ_TOKEN`, a fine-grained token for that repository only: contents, issues and pull requests, read | yes | yes |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | yes | yes |
| `GATEWAY_WORKER_NAME`, `GATEWAY_ACTIVE_KID`, `AI_GATEWAY_URL` | no | yes |
| vendor keys, `GATEWAY_SIGNING_KEYS`, caller `machine_secret` env vars (e.g. `LEGAL_ADVISOR_GATEWAY_SECRET`) | no | only to rotate them; the workflow must hand over the secret of every caller |

## Local checks

```sh
node tests.mjs
node test-readonly-session.mjs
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

## License

MIT License. See [LICENSE](LICENSE).
