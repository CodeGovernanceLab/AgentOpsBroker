import w, { resetReadonlyMintBuckets } from './index.mjs'
import assert from 'node:assert/strict'
import { createHash, createHmac, generateKeyPairSync, randomBytes, timingSafeEqual, verify } from 'node:crypto'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'

const execFileAsync = promisify(execFile)

const auth = randomBytes(32).toString('hex')
const id = createHash('sha256').update(auth).digest('base64url')
const signingSecret = 'broker-only-readonly-secret-key-32b!'
const targetId = 'qsl-strategy-switch-console'
const origin = 'https://console.example.com'
const recentCheckedAt = new Date(Date.now() - 3600 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')

function makeEvidence(overrides = {}) {
  return {
    workflow: 'QuantStrategyLab/QuantRuntimeSettings/.github/workflows/live-readonly-verify.yml',
    run_id: 49352671461,
    head_sha: '3a55dd5f6626c74a9eacdc7bbb82e8ff8ec01a33',
    path: '/api/ux1/draft',
    method: 'POST',
    status: 403,
    checked_at: recentCheckedAt,
    ...overrides,
  }
}

function makeEnv({
  targetOverrides = {},
  verifierTargets = [targetId],
  verifierExtra = {},
  deviceOverrides = {},
  developerOverrides = {},
  extraEnv = {},
} = {}) {
  const targetCfg = {
    origin,
    cookieName: '__readonly_verify',
    secretEnv: 'READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE',
    maxTtlSeconds: 300,
    getOnlyEnforced: true,
    writeGuardPath: '/api/ux1/draft',
    writeGuardVerified: true,
    writeGuardEvidence: makeEvidence(),
    ...targetOverrides,
  }
  return {
    LIMIT: { limit: async () => ({ success: true }) },
    READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE: signingSecret,
    POLICY: JSON.stringify({
      devices: {
        [id]: {
          label: 'coord-vps',
          role: 'developer',
          verifier: true,
          expires: Date.now() / 1000 + 600,
          ...deviceOverrides,
        },
      },
      roles: {
        developer: {
          readOwners: [],
          read: [],
          diagnose: [],
          write: {},
          workflows: [],
          ...developerOverrides,
        },
        verifier: {
          readonlyTargets: verifierTargets,
          ...verifierExtra,
        },
      },
      readonlyTargets: { [targetId]: targetCfg },
    }),
    ...extraEnv,
  }
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a), 'utf8')
  const bb = Buffer.from(String(b), 'utf8')
  return ab.length === bb.length && timingSafeEqual(ab, bb)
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

// 1. Successful mint via dedicated verifier capability: verifies HMAC, origin, TTL, no-store, and redacted audit log.
resetReadonlyMintBuckets()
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
assert.ok(safeEqual(data.cookie, `__readonly_verify=${data.token}`), 'cookie string must match cookieName=token')

const parts = String(data.token || '').split('.')
assert.equal(parts.length, 2)
const [bodyPart, sigPart] = parts
const expectedSig = createHmac('sha256', signingSecret).update(bodyPart).digest('base64url')
assert.ok(safeEqual(sigPart, expectedSig), 'HMAC signature verification failed')
const payload = JSON.parse(Buffer.from(bodyPart, 'base64url').toString('utf8'))
assert.equal(payload.iss, 'cloud-deploy-kit')
assert.equal(payload.role, 'readonly_verify')
assert.equal(payload.aud, origin)
assert.equal(payload.exp - payload.iat, 180)
assert.equal(payload.exp, data.expires)

assert.equal(logs.length, 1)
const audit = JSON.parse(logs[0])
assert.equal(audit.device, 'coord-vps')
assert.equal(audit.target, targetId)
assert.equal(audit.operation, 'readonly-session')
assert.equal(audit.status, 200)
assert.equal(audit.expires, data.expires)
assert.ok(!logs[0].includes(data.token), 'audit log must never include session token')
assert.ok(!logs[0].includes(signingSecret), 'audit log must never include signing secret')

// 2. Role separation (A1): developer without verifier capability is refused even if developer lists readonlyTargets;
//    contaminated verifier role is refused; pure verifier device cannot perform GitHub repo ops.
resetReadonlyMintBuckets()
assert.equal((await callBroker(makeEnv({ deviceOverrides: { verifier: false }, developerOverrides: { readonlyTargets: [targetId] } }))).status, 403)
assert.equal((await callBroker(makeEnv({ verifierExtra: { write: { 'Org/Repo': [1] } } }))).status, 403)
assert.equal((await callBroker(makeEnv({ verifierExtra: { read: ['Org/Repo'] } }))).status, 403)
assert.equal((await callBroker(makeEnv({ deviceOverrides: { role: 'verifier', verifier: undefined } }))).status, 200)
assert.equal((await callBroker(makeEnv({ deviceOverrides: { role: 'verifier', verifier: undefined } }), { 'X-Operation': 'read', 'X-Repository': 'Org/Repo' })).status, 403)

// 3. Per-device rolling 1-hour cap (<= 12 per hour -> 429 on 13th).
resetReadonlyMintBuckets()
for (let i = 0; i < 12; i += 1) {
  assert.equal((await callBroker(makeEnv())).status, 200)
}
assert.equal((await callBroker(makeEnv())).status, 429)
resetReadonlyMintBuckets()
assert.equal((await callBroker(makeEnv({ extraEnv: { READONLY_LIMIT: { limit: async () => ({ success: false }) } } }))).status, 429)

// 4. Structured writeGuardEvidence & staleness (> 30 days) enforcement (A2).
resetReadonlyMintBuckets()
const staleAt = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')
const futureAt = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardVerified: false } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { getOnlyEnforced: false } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardPath: '' } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardEvidence: 'plain prose' } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardEvidence: makeEvidence({ path: '/api/other' }) } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardEvidence: makeEvidence({ method: 'GET' }) } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardEvidence: makeEvidence({ status: 200 }) } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardEvidence: makeEvidence({ workflow: 'Org/Repo/.github/workflows/ci.yml' }) } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardEvidence: makeEvidence({ checked_at: staleAt }) } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { writeGuardEvidence: makeEvidence({ checked_at: futureAt }) } }))).status, 403)

// 5. Unlisted target, bad origin (http, creds, path, query), TTL bounds, and missing/short secret.
assert.equal((await callBroker(makeEnv({ verifierTargets: [] }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { origin: 'http://console.example.com' } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { origin: 'https://user:pass@console.example.com' } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { origin: 'https://console.example.com/v2' } }))).status, 403)
assert.equal((await callBroker(makeEnv({ targetOverrides: { maxTtlSeconds: 600 } }))).status, 403)
assert.equal((await callBroker(makeEnv(), { 'X-TTL': '301' })).status, 403)
assert.equal((await callBroker(makeEnv(), { 'X-TTL': '15' })).status, 403)
assert.equal((await callBroker(makeEnv({ extraEnv: { READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE: '' } }))).status, 403)
assert.equal((await callBroker(makeEnv({ extraEnv: { READONLY_VERIFY_SECRET_QSL_STRATEGY_SWITCH_CONSOLE: 'too-short' } }))).status, 403)

// 6. Workstation CLI (`client readonly-session <target>`): success + failure paths never leak cookie/token/signature (A3).
resetReadonlyMintBuckets()
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'broker-ro-'))
const sockPath = path.join(tmpDir, 'proxy.sock')
const leakedCookie = '__readonly_verify=eyJyb2xlIjoicmVhZG9ubHlfdmVyaWZ5In0.SuperSecretSignatureValue999'
const leakedSig = 'SuperSecretSignatureValue999'
let mockMode = 'live'
const server = http.createServer(async (req, res) => {
  if (mockMode === 'live') {
    const out = await callBroker(makeEnv(), {
      'X-Operation': req.headers['x-operation'] || '',
      'X-Target': req.headers['x-target'] || '',
      ...(req.headers['x-ttl'] ? { 'X-TTL': req.headers['x-ttl'] } : {}),
    })
    res.statusCode = out.status
    res.setHeader('Content-Type', 'application/json')
    res.end(await out.text())
    return
  }
  if (mockMode === 'bad-json') {
    res.statusCode = 200
    res.end(`{broken ${leakedCookie}`)
    return
  }
  if (mockMode === 'missing-fields') {
    res.statusCode = 200
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify({ scope: 'readonly-session', cookie: leakedCookie }))
    return
  }
  if (mockMode === 'http-500') {
    res.statusCode = 500
    res.end(JSON.stringify({ error: leakedCookie }))
    return
  }
  if (mockMode === 'http-429') {
    res.statusCode = 429
    res.end(JSON.stringify({ error: leakedCookie }))
  }
})
await new Promise((resolve) => server.listen(sockPath, resolve))
try {
  let rawOut = ''
  let rawErr = ''
  try {
    const res = await execFileAsync(
      'python3',
      [path.resolve('./client'), 'readonly-session', targetId, '--ttl', '120'],
      { env: { ...process.env, AGENTOPS_BROKER_SOCK: sockPath }, encoding: 'utf8' },
    )
    rawOut = res.stdout
    rawErr = res.stderr
  } catch {
    assert.fail('CLI readonly-session exited non-zero on valid request')
  }
  const stdout = rawOut.trim()
  assert.ok(rawErr === '', 'CLI stderr must be empty on success')
  assert.ok(/^__readonly_verify=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(stdout), 'CLI stdout must be a single cookie token')
  assert.ok(!stdout.includes('\n'), 'CLI stdout must be single-line')

  // --exec hands the session to a command through its environment and prints nothing itself.
  const execRun = await execFileAsync(
    'python3',
    [path.resolve('./client'), 'readonly-session', targetId, '--exec', process.execPath, '-e',
      "const e=process.env;console.log(e.READONLY_VERIFY_ORIGIN, e.READONLY_VERIFY_COOKIE_NAME, e.READONLY_VERIFY_COOKIE.startsWith(e.READONLY_VERIFY_COOKIE_NAME+'='))"],
    { env: { ...process.env, AGENTOPS_BROKER_SOCK: sockPath }, encoding: 'utf8' },
  )
  assert.equal(execRun.stdout.trim(), `${origin} __readonly_verify true`)
  assert.equal(execRun.stderr, '')

  for (const mode of ['bad-json', 'missing-fields', 'http-500', 'http-429']) {
    mockMode = mode
    for (const extraArgs of [[], ['--json']]) {
      let failed = false
      try {
        await execFileAsync(
          'python3',
          [path.resolve('./client'), 'readonly-session', targetId, ...extraArgs],
          { env: { ...process.env, AGENTOPS_BROKER_SOCK: sockPath }, encoding: 'utf8' },
        )
      } catch (err) {
        failed = true
        const combined = `${err.stdout || ''}\n${err.stderr || ''}`
        assert.ok(!combined.includes(leakedCookie), `failure output leaked cookie in mode=${mode}`)
        assert.ok(!combined.includes(leakedSig), `failure output leaked signature in mode=${mode}`)
        assert.ok(!combined.includes('Traceback'), `failure output exposed traceback in mode=${mode}`)
      }
      assert.ok(failed, `expected CLI failure for mode=${mode}`)
    }
  }
} finally {
  server.close()
  fs.rmSync(tmpDir, { recursive: true, force: true })
}

// 8. Revocable non-expiring device token (expires: null) and pin-only evidenceMaxAgeDays: null
resetReadonlyMintBuckets()
const nonExpiringRes = await callBroker(makeEnv({
  deviceOverrides: { expires: null },
  targetOverrides: {
    evidenceMaxAgeDays: null,
    writeGuardEvidence: makeEvidence({ checked_at: '2025-01-01T00:00:00Z' }),
  },
}))
assert.equal(nonExpiringRes.status, 200, 'expires: null and evidenceMaxAgeDays: null should be accepted')

resetReadonlyMintBuckets()
const missingExpiresRes = await callBroker(makeEnv({ deviceOverrides: { expires: undefined } }))
assert.equal(missingExpiresRes.status, 401, 'omitted expires must fail closed')

resetReadonlyMintBuckets()
const invalidMaxAgeRes = await callBroker(makeEnv({ targetOverrides: { evidenceMaxAgeDays: 0 } }))
assert.equal(invalidMaxAgeRes.status, 403, 'invalid evidenceMaxAgeDays must fail closed')

// 9. Public-key sites: Ed25519 token bound to one origin, separate catalog, fail closed.
resetReadonlyMintBuckets()
const pair = generateKeyPairSync('ed25519')
const signingKey = JSON.stringify({ kid: 'k1', pkcs8: pair.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') })
const siteOrigin = 'https://photos.example.com'
const site = { origin: siteOrigin, ttl: 240, data: 'personal' }
const siteCall = (extraEnv = {}, headers = {}, rest = {}) => callBroker(
  makeEnv({ ...rest, extraEnv: { READONLY_SIGNING_KEY: signingKey, READONLY_TARGETS: JSON.stringify({ 'pb-photos': site }), ...extraEnv } }),
  { 'X-Target': 'pb-photos', ...headers },
)
const siteRes = await siteCall()
assert.equal(siteRes.status, 200)
const siteData = await siteRes.json()
assert.equal(siteData.origin, siteOrigin)
assert.equal(siteData.ttlSeconds, 240)
const [prefix, siteBody, siteSig, ...restParts] = siteData.token.split('.')
assert.deepEqual([prefix, restParts.length], ['ed1', 0])
assert.ok(verify(null, Buffer.from(`ed1.${siteBody}`), pair.publicKey, Buffer.from(siteSig, 'base64url')), 'Ed25519 signature must cover the prefix')
const siteClaims = JSON.parse(Buffer.from(siteBody, 'base64url').toString('utf8'))
assert.deepEqual({ ...siteClaims, iat: 0, exp: siteClaims.exp - siteClaims.iat }, { aud: siteOrigin, exp: 240, iat: 0, iss: 'agentops-broker', kid: 'k1', role: 'readonly_verify' })

assert.equal((await siteCall({}, { 'X-TTL': '241' })).status, 403, 'site lifetime limit applies')
assert.equal((await siteCall({}, { 'X-Target': 'pb-other' })).status, 403)
assert.equal((await siteCall({}, {}, { deviceOverrides: { verifier: false } })).status, 403, 'verifier capability still required')
assert.equal((await siteCall({ READONLY_SIGNING_KEY: undefined })).status, 403)
for (const bad of ['{broken', JSON.stringify({ kid: 'BAD KID', pkcs8: 'AAAA' }), JSON.stringify({ kid: 'k1', pkcs8: 'AAAA' })]) {
  assert.equal((await siteCall({ READONLY_SIGNING_KEY: bad })).status, 403)
}
for (const bad of [{ origin: 'http://photos.example.com' }, { ttl: 301 }, { ttl: '240' }, { data: undefined }, { data: 'other' }]) {
  assert.equal((await siteCall({ READONLY_TARGETS: JSON.stringify({ 'pb-photos': { ...site, ...bad } }) })).status, 403)
}
assert.equal((await siteCall({ READONLY_TARGETS: '{broken' })).status, 403)
assert.equal((await callBroker(makeEnv({ extraEnv: { READONLY_TARGETS: JSON.stringify({ 'pb-photos': site }) } }))).status, 200, 'HMAC targets keep working')

// 10. `ops run` waits for the coordinator's answer.
await execFileAsync('python3', [path.resolve('./test_client_ops.py')], { encoding: 'utf8' })

console.log('Readonly-session broker and CLI checks passed')
