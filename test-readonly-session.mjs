import w from './index.mjs'
import assert from 'node:assert/strict'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
const execFileAsync = promisify(execFile)
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'

const auth = randomBytes(32).toString('hex')
const id = createHash('sha256').update(auth).digest('base64url')
const signingSecret = 'broker-only-readonly-secret-key-32b!'
const targetId = 'qsl-strategy-switch-console'
const origin = 'https://console.example.com'

function makeEnv(targetOverrides = {}, roleTargets = [targetId], extraEnv = {}) {
  const targetCfg = {
    origin,
    cookieName: '__readonly_verify',
    secretEnv: 'READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE',
    maxTtlSeconds: 300,
    getOnlyEnforced: true,
    writeGuardPath: '/api/ux1/draft',
    writeGuardVerified: true,
    writeGuardEvidence: 'POST /api/ux1/draft -> 403 verified',
    ...targetOverrides,
  }
  return {
    LIMIT: { limit: async () => ({ success: true }) },
    READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE: signingSecret,
    POLICY: JSON.stringify({
      devices: { [id]: { label: 'coord-vps', role: 'developer', expires: Date.now() / 1000 + 600 } },
      roles: {
        developer: {
          readOwners: [],
          read: [],
          diagnose: [],
          write: {},
          workflows: [],
          readonlyTargets: roleTargets,
        },
      },
      readonlyTargets: { [targetId]: targetCfg },
    }),
    ...extraEnv,
  }
}

async function callBroker(env, headers = {}) {
  const req = new Request('https://agentops-builder.example.workers.dev/v1/token', {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + auth,
      'X-Operation': 'readonly-session',
      'X-Target': targetId,
      ...headers,
    },
  })
  return w.fetch(req, env)
}

// 1. Successful mint: verifies HMAC signature, origin binding, role=readonly_verify, TTL <= 300, no-store, and redacted audit log.
const logs = []
const origLog = console.log
console.log = (...a) => logs.push(a.join(' '))
let okRes
try {
  okRes = await callBroker(makeEnv(), { 'X-TTL': '180' })
} finally {
  console.log = origLog
}
assert.equal(okRes.status, 200)
assert.equal(okRes.headers.get('Cache-Control'), 'no-store')
const data = await okRes.json()
assert.equal(data.scope, 'readonly-session')
assert.equal(data.target, targetId)
assert.equal(data.origin, origin)
assert.equal(data.cookieName, '__readonly_verify')
assert.equal(data.ttlSeconds, 180)
assert.equal(data.cookie, `__readonly_verify=${data.token}`)

const [bodyPart, sigPart] = data.token.split('.')
const expectedSig = createHmac('sha256', signingSecret).update(bodyPart).digest('base64url')
assert.equal(sigPart, expectedSig)
const payload = JSON.parse(Buffer.from(bodyPart, 'base64url').toString('utf8'))
assert.equal(payload.iss, 'cloud-deploy-kit')
assert.equal(payload.role, 'readonly_verify')
assert.equal(payload.aud, origin)
assert.equal(payload.exp - payload.iat, 180)
assert.equal(payload.exp, data.expires)

// Audit log records device, target, expiry, and NEVER leaks cookie/token/secret.
assert.equal(logs.length, 1)
const audit = JSON.parse(logs[0])
assert.equal(audit.device, 'coord-vps')
assert.equal(audit.target, targetId)
assert.equal(audit.operation, 'readonly-session')
assert.equal(audit.status, 200)
assert.equal(audit.expires, data.expires)
assert.equal(logs[0].includes(data.token), false)
assert.equal(logs[0].includes(signingSecret), false)

// 2. Refuses targets without verified write-guard 403 or GET-only enforcement on record.
assert.equal((await callBroker(makeEnv({ writeGuardVerified: false }))).status, 403)
assert.equal((await callBroker(makeEnv({ getOnlyEnforced: false }))).status, 403)
assert.equal((await callBroker(makeEnv({ writeGuardPath: '' }))).status, 403)
assert.equal((await callBroker(makeEnv({ writeGuardEvidence: '' }))).status, 403)

// 3. Refuses unlisted target, non-HTTPS origin, TTL > 300, or missing/short signing secret.
assert.equal((await callBroker(makeEnv({}, []))).status, 403)
assert.equal((await callBroker(makeEnv({ origin: 'http://console.example.com' }))).status, 403)
assert.equal((await callBroker(makeEnv({ maxTtlSeconds: 600 }))).status, 403)
assert.equal((await callBroker(makeEnv(), { 'X-TTL': '301' })).status, 403)
assert.equal((await callBroker(makeEnv(), { 'X-TTL': '15' })).status, 403)
assert.equal((await callBroker(makeEnv({}, [targetId], { READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE: '' }))).status, 403)
assert.equal((await callBroker(makeEnv({}, [targetId], { READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE: 'too-short' }))).status, 403)

// 4. Workstation CLI (`client readonly-session <target>`) prints ONLY cookie to stdout over Unix socket.
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'broker-ro-'))
const sockPath = path.join(tmpDir, 'proxy.sock')
const server = http.createServer(async (req, res) => {
  const out = await callBroker(makeEnv(), {
    'X-Operation': req.headers['x-operation'] || '',
    'X-Target': req.headers['x-target'] || '',
    ...(req.headers['x-ttl'] ? { 'X-TTL': req.headers['x-ttl'] } : {}),
  })
  res.statusCode = out.status
  res.setHeader('Content-Type', 'application/json')
  res.end(await out.text())
})
await new Promise((resolve) => server.listen(sockPath, resolve))
try {
  const { stdout: rawOut, stderr: rawErr } = await execFileAsync(
    'python3',
    [path.resolve('./client'), 'readonly-session', targetId, '--ttl', '120'],
    { env: { ...process.env, AGENTOPS_BROKER_SOCK: sockPath }, encoding: 'utf8' },
  )
  const stdout = rawOut.trim()
  assert.equal(rawErr, '')
  assert.match(stdout, /^__readonly_verify=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)
  assert.equal(stdout.includes('\n'), false)
} finally {
  server.close()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}

console.log('Readonly-session broker and CLI checks passed')
