const enc = new TextEncoder()
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
const json64 = obj => b64(enc.encode(JSON.stringify(obj)))
const reply = (status, body = {}) => Response.json(body, {status, headers:{'Cache-Control':'no-store'}})
const READONLY_MAX_TTL = 300
const READONLY_MIN_TTL = 30
const READONLY_HOURLY_CAP = 12
const READONLY_HOURLY_WINDOW_MS = 3600 * 1000
const READONLY_EVIDENCE_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000
const READONLY_FUTURE_SKEW_MS = 5 * 60 * 1000
const TARGET_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/
const COOKIE_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/
const SECRET_ENV_RE = /^READONLY_VERIFY_SECRET_[A-Z0-9_]+$/
const AUDIT_WORKFLOW_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/\.github\/workflows\/(?:live-readonly-verify|live-ui-audit)\.ya?ml$/
const KEY_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/
const READONLY_DATA_CLASSES = new Set(['public', 'internal', 'personal'])
const SHA40_RE = /^[0-9a-f]{40}$/
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/

const readonlyMintTimestamps = new Map()

export function resetReadonlyMintBuckets() {
  readonlyMintTimestamps.clear()
}

function consumeReadonlyMintSlot(label, nowMs = Date.now()) {
  const cutoff = nowMs - READONLY_HOURLY_WINDOW_MS
  const prev = readonlyMintTimestamps.get(label) || []
  const recent = prev.filter((ts) => ts > cutoff)
  if (recent.length >= READONLY_HOURLY_CAP) {
    readonlyMintTimestamps.set(label, recent)
    return false
  }
  recent.push(nowMs)
  readonlyMintTimestamps.set(label, recent)
  return true
}

function validHttpsOrigin(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('https://')) return ''
  try {
    const u = new URL(raw)
    if (u.protocol !== 'https:' || !u.hostname || u.username || u.password) return ''
    if (u.pathname !== '/' || u.search || u.hash) return ''
    return u.origin === raw ? u.origin : ''
  } catch {
    return ''
  }
}

function isPureVerifierRole(roleObj) {
  if (!roleObj || typeof roleObj !== 'object' || Array.isArray(roleObj)) return false
  const keys = Object.keys(roleObj)
  if (!keys.includes('readonlyTargets') || keys.some((k) => k !== 'readonlyTargets')) return false
  return Array.isArray(roleObj.readonlyTargets) && roleObj.readonlyTargets.every((t) => typeof t === 'string' && TARGET_ID_RE.test(t))
}

function isDeviceActive(device, nowSec = Date.now() / 1000) {
  if (!device || !device.label) return false
  if (device.expires === null) return true
  return typeof device.expires === 'number' && Number.isFinite(device.expires) && nowSec < device.expires
}

function validateWriteGuardEvidence(cfg, nowMs = Date.now()) {
  if (cfg.getOnlyEnforced !== true || cfg.writeGuardVerified !== true) return { ok: false, reason: 'policy-guard' }
  if (typeof cfg.writeGuardPath !== 'string' || !cfg.writeGuardPath.startsWith('/')) return { ok: false, reason: 'policy-guard' }
  let maxAgeMs = READONLY_EVIDENCE_MAX_AGE_MS
  if (Object.hasOwn(cfg, 'evidenceMaxAgeDays')) {
    if (cfg.evidenceMaxAgeDays === null) {
      maxAgeMs = null
    } else if (Number.isSafeInteger(cfg.evidenceMaxAgeDays) && cfg.evidenceMaxAgeDays >= 1 && cfg.evidenceMaxAgeDays <= 3650) {
      maxAgeMs = cfg.evidenceMaxAgeDays * 24 * 60 * 60 * 1000
    } else {
      return { ok: false, reason: 'policy-guard' }
    }
  }
  const ev = cfg.writeGuardEvidence
  if (!ev || typeof ev !== 'object' || Array.isArray(ev)) return { ok: false, reason: 'evidence-invalid' }
  if (typeof ev.workflow !== 'string' || !AUDIT_WORKFLOW_RE.test(ev.workflow)) return { ok: false, reason: 'evidence-invalid' }
  if (!Number.isSafeInteger(ev.run_id) || ev.run_id <= 0) return { ok: false, reason: 'evidence-invalid' }
  if (typeof ev.head_sha !== 'string' || !SHA40_RE.test(ev.head_sha)) return { ok: false, reason: 'evidence-invalid' }
  if (ev.path !== cfg.writeGuardPath) return { ok: false, reason: 'evidence-mismatch' }
  if (ev.method !== 'POST' || ev.status !== 403) return { ok: false, reason: 'evidence-invalid' }
  if (typeof ev.checked_at !== 'string' || !ISO_UTC_RE.test(ev.checked_at)) return { ok: false, reason: 'evidence-invalid' }
  const checkedMs = Date.parse(ev.checked_at)
  if (!Number.isFinite(checkedMs)) return { ok: false, reason: 'evidence-invalid' }
  if (checkedMs > nowMs + READONLY_FUTURE_SKEW_MS) return { ok: false, reason: 'evidence-invalid' }
  if (maxAgeMs !== null && nowMs - checkedMs > maxAgeMs) return { ok: false, reason: 'evidence-stale' }
  return { ok: true, reason: null }
}

async function signReadonlySession(secret, origin, ttlSeconds, nowSec = Math.floor(Date.now() / 1000)) {
  const payload = {
    aud: origin,
    exp: nowSec + ttlSeconds,
    iat: nowSec,
    iss: 'cloud-deploy-kit',
    role: 'readonly_verify',
  }
  const body = json64(payload)
  const key = await crypto.subtle.importKey('raw', enc.encode(secret.trim()), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const sig = b64(await crypto.subtle.sign('HMAC', key, enc.encode(body)))
  return { token: `${body}.${sig}`, exp: payload.exp, iat: payload.iat }
}

// Sites that verify with a public key are listed in READONLY_TARGETS, outside the
// size-limited POLICY secret: {"<target>":{"origin":"https://...","ttl":300,"data":"personal"}}.
// Write-guard evidence for them is verified in the records repository before deploy.
function publicKeyTarget(env, targetId) {
  let catalog
  try {
    catalog = JSON.parse(env?.READONLY_TARGETS || '{}')
  } catch {
    return { invalid: true }
  }
  if (!catalog || typeof catalog !== 'object' || Array.isArray(catalog) || !Object.hasOwn(catalog, targetId)) return null
  const cfg = catalog[targetId]
  const origin = validHttpsOrigin(cfg?.origin)
  const ttlOk = Number.isSafeInteger(cfg?.ttl) && cfg.ttl >= READONLY_MIN_TTL && cfg.ttl <= READONLY_MAX_TTL
  if (!origin || !ttlOk || !READONLY_DATA_CLASSES.has(cfg.data)) return { invalid: true }
  return { origin, maxTtl: cfg.ttl, data: cfg.data }
}

// READONLY_SIGNING_KEY: {"kid":"...","pkcs8":"<base64 Ed25519 private key>"}. Sites hold the
// public key only. The prefix is signed and keeps these tokens apart from HMAC ones.
async function signEd25519Session(env, origin, ttlSeconds, nowSec = Math.floor(Date.now() / 1000)) {
  const { kid, pkcs8 } = JSON.parse(env.READONLY_SIGNING_KEY)
  if (typeof kid !== 'string' || !KEY_ID_RE.test(kid)) throw Error('signing-key')
  const der = Uint8Array.from(atob(pkcs8), (c) => c.charCodeAt(0))
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign'])
  const exp = nowSec + ttlSeconds
  const signed = `ed1.${json64({ aud: origin, exp, iat: nowSec, iss: 'agentops-broker', kid, role: 'readonly_verify' })}`
  return { token: `${signed}.${b64(await crypto.subtle.sign('Ed25519', key, enc.encode(signed)))}`, exp }
}

function resolveReadonlySecret(env, targetId, secretEnv) {
  if (typeof secretEnv === 'string' && SECRET_ENV_RE.test(secretEnv)) {
    const direct = String(env?.[secretEnv] || '').trim()
    if (direct.length >= 16) return direct
  }
  const rawMap = String(env?.READONLY_VERIFY_SECRETS || '').trim()
  if (rawMap) {
    try {
      const parsed = JSON.parse(rawMap)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Object.hasOwn(parsed, targetId)) {
        const mapped = String(parsed[targetId] || '').trim()
        if (mapped.length >= 16) return mapped
      }
    } catch {
      return ''
    }
  }
  return ''
}

async function handleReadonlySession(req, env, policy, device, label) {
  const logAudit = (status, extra = {}) => {
    console.log(JSON.stringify({ device: label, operation: 'readonly-session', status, stage: 'readonly-session', ...extra }))
  }
  const hasVerifierCapability = device.verifier === true || device.role === 'verifier'
  const verifierRole = policy.roles?.verifier
  if (!hasVerifierCapability || !isPureVerifierRole(verifierRole)) {
    logAudit(403, { target: 'unlisted', reason: 'verifier-role-required' })
    return reply(403)
  }
  const targetId = String(req.headers.get('X-Target') || '').trim()
  if (!TARGET_ID_RE.test(targetId)) {
    logAudit(403, { target: 'invalid' })
    return reply(403)
  }
  const siteKey = publicKeyTarget(env, targetId)
  if (siteKey?.invalid) {
    logAudit(403, { target: targetId, reason: 'catalog-invalid' })
    return reply(403)
  }
  const allowedTargets = verifierRole.readonlyTargets
  const catalog = policy.readonlyTargets
  if (!siteKey && (!allowedTargets.includes(targetId) || !catalog || typeof catalog !== 'object' || !Object.hasOwn(catalog, targetId))) {
    logAudit(403, { target: targetId })
    return reply(403)
  }
  const cfg = siteKey || catalog[targetId]
  if (!cfg || typeof cfg !== 'object') {
    logAudit(403, { target: targetId })
    return reply(403)
  }
  const origin = validHttpsOrigin(cfg.origin)
  const cookieName = String(cfg.cookieName || '__readonly_verify').trim()
  const maxTtl = siteKey ? siteKey.maxTtl : cfg.maxTtlSeconds
  const evidenceCheck = siteKey ? { ok: true, reason: null } : validateWriteGuardEvidence(cfg)
  if (
    !origin
    || !COOKIE_NAME_RE.test(cookieName)
    || !evidenceCheck.ok
    || !Number.isSafeInteger(maxTtl)
    || maxTtl < READONLY_MIN_TTL
    || maxTtl > READONLY_MAX_TTL
  ) {
    logAudit(403, { target: targetId, reason: evidenceCheck.ok ? 'policy-guard' : evidenceCheck.reason })
    return reply(403)
  }
  let requestedTtl = maxTtl
  const ttlHdr = req.headers.get('X-TTL')
  if (ttlHdr !== null && ttlHdr.trim() !== '') {
    if (!/^\d+$/.test(ttlHdr.trim())) {
      logAudit(403, { target: targetId, reason: 'invalid-ttl' })
      return reply(403)
    }
    requestedTtl = Number(ttlHdr.trim())
  }
  if (!Number.isSafeInteger(requestedTtl) || requestedTtl < READONLY_MIN_TTL || requestedTtl > Math.min(READONLY_MAX_TTL, maxTtl)) {
    logAudit(403, { target: targetId, reason: 'ttl-out-of-bounds' })
    return reply(403)
  }
  const secret = siteKey ? env.READONLY_SIGNING_KEY : resolveReadonlySecret(env, targetId, cfg.secretEnv)
  if (!secret) {
    logAudit(403, { target: targetId, reason: 'secret-unconfigured' })
    return reply(403)
  }
  if (env.READONLY_LIMIT && !(await env.READONLY_LIMIT.limit({ key: `readonly:${label}` })).success) {
    logAudit(429, { target: targetId, reason: 'rate-limit' })
    return reply(429)
  }
  if (!consumeReadonlyMintSlot(label)) {
    logAudit(429, { target: targetId, reason: 'rate-limit' })
    return reply(429)
  }
  let signed
  try {
    signed = siteKey ? await signEd25519Session(env, origin, requestedTtl) : await signReadonlySession(secret, origin, requestedTtl)
  } catch {
    logAudit(403, { target: targetId, reason: 'signing-key-invalid' })
    return reply(403)
  }
  const { token, exp } = signed
  logAudit(200, { target: targetId, expires: exp, ttlSeconds: requestedTtl })
  return reply(200, {
    scope: 'readonly-session',
    target: targetId,
    origin,
    cookieName,
    token,
    cookie: `${cookieName}=${token}`,
    expires: exp,
    ttlSeconds: requestedTtl,
  })
}
async function github(path, auth, payload, method) {
  const r = await fetch('https://api.github.com/'+path, {
    redirect:'manual', method:method || (payload ? 'POST':'GET'),
    headers:{'User-Agent':'agentops-builder','Authorization':'Bearer '+auth,'Accept':'application/vnd.github+json','Content-Type':'application/json'},
    body:payload ? JSON.stringify(payload) : undefined
  })
  if (!r.ok) throw Error('github-'+r.status)
  return r.json()
}
async function jwt(env) {
  const key = await crypto.subtle.importKey('pkcs8',Uint8Array.from(atob(env.SIGNING_KEY),c=>c.charCodeAt(0)),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign'])
  const now=Math.floor(Date.now()/1000)
  const msg=json64({alg:'RS256',typ:'JWT'})+'.'+json64({iss:env.APP_ID,iat:now-60,exp:now+240})
  return msg+'.'+b64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,enc.encode(msg)))
}
function validTopic(ref) {
 return typeof ref==='string' && ref.length<=200 &&
  /^(feat|fix|docs|chore|refactor|test|ci|build|perf|style|revert|release|hotfix)\/[A-Za-z0-9_][A-Za-z0-9._/-]*$/.test(ref) &&
  !ref.includes('..') && ref.split('/').every(s=>s && !s.startsWith('.') && !s.endsWith('.lock') && !s.endsWith('.'))
}
async function revoke(token){
 const r=await fetch('https://api.github.com/installation/token',{
  method:'DELETE',redirect:'manual',headers:{'User-Agent':'agentops-builder',Authorization:'Bearer '+token}
 })
 if(r.status!==204)throw Error('revocation')
}
// A token that was just issued can be unknown to GitHub's Git servers for a moment. Such an
// answer means that nothing was received, so the same request may be sent again.
async function gitRequest(env,url,options){
 for(const wait of [1000,2000]){
  const r=await fetch(url,options)
  if(![401,403,404].includes(r.status))return r
  await r.body?.cancel()
  await new Promise(done=>setTimeout(done,env.RETRY_WAIT ?? wait))
 }
 return fetch(url,options)
}
async function receive(env,repo,token,cmd){
 const url='https://github.com/'+repo+'.git/'
 const headers={'User-Agent':'git/2.47.0',Authorization:'Basic '+btoa('x-access-token:'+token)}
 const ad=await gitRequest(env,url+'info/refs?service=git-receive-pack',{headers,redirect:'manual'})
 if(!ad.ok)throw Error('discovery-'+ad.status)
 if(!ad.headers.get('Content-Type')?.includes('application/x-git-receive-pack-advertisement'))throw Error('discovery')
 const refs=await ad.text()
 if(!refs.includes('report-status'))throw Error('protocol')
 if(!cmd)return
 const ref='refs/heads/'+cmd.branch
 const previous=refs.split('\n').map(line=>line.slice(4).split('\0')[0].split(' ')).find(pair=>pair[1]===ref)
 if((previous?.[0] || '0'.repeat(40))!==cmd.old)throw Error('ref changed')
 // Construct one command server-side. Never pass through Git commands from the client.
 const line=cmd.old+' '+cmd.head+' '+ref+'\0report-status\n'
 const prefix=(line.length+4).toString(16).padStart(4,'0')+line+'0000'
 const r=await gitRequest(env,url+'git-receive-pack',{method:'POST',redirect:'manual',
  headers:{...headers,'Content-Type':'application/x-git-receive-pack-request',Accept:'application/x-git-receive-pack-result'},
  body:new Blob([prefix,cmd.pack])})
 if(!r.ok)throw Error('git-'+r.status)
 const report=await r.text()
 if(!report.includes('unpack ok\n') || !report.includes('ok '+ref+'\n'))throw Error('rejected')
}
async function closeRequest(req) {
 let parsed
 try{ parsed=await req.json() }catch{ return }
 const {number,comment}=parsed || {}
 if(!Number.isSafeInteger(number) || number<1) return
 const body=comment===undefined || comment===null ? '' : comment
 if(typeof body!=='string' || body.trim().length>2000) return
 return {number,comment:body.trim()}
}
// Every repository of the readable owners, archived ones included, so that an audit misses none.
// The token spans whole installations: metadata only, revoked here, never returned.
async function catalog(env,role) {
 const app=await jwt(env),found=await github('app/installations?per_page=100',app),repositories=[]
 const installations=found.filter(i=>role.readOwners.includes(i.account.login))
 for(const i of installations){
  const grant=await github('app/installations/'+i.id+'/access_tokens',app,{permissions:{metadata:'read'}})
  try{
   for(let page=1;;page++){
    const batch=(await github('installation/repositories?per_page=100&page='+page,grant.token)).repositories
    for(const r of batch)repositories.push({name:r.full_name,private:r.private,archived:r.archived,default_branch:r.default_branch})
    if(batch.length<100)break
   }
  }finally{ await revoke(grant.token) }
 }
 const seen=new Set(installations.map(i=>i.account.login))
 return {repositories:repositories.sort((a,b)=>a.name<b.name ? -1 : 1),missing_owners:role.readOwners.filter(o=>!seen.has(o))}
}
async function opsRequest(req) {
 let parsed
 try{ parsed=await req.json() }catch{ return }
 const {action,workflow,note}=parsed || {}
 if(!['run','enable','disable'].includes(action)) return
 if(typeof workflow!=='string' || workflow.length>128 || !/^[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml$/.test(workflow) || workflow.includes('..')) return
 const text=note===undefined || note===null ? '' : note
 if(typeof text!=='string' || text.trim().length>1000 || /^\s*agentops-workflow\s*:/im.test(text)) return
 return {action,workflow,note:text.trim()}
}
async function relayRequest(req,meta,scope) {
 if(scope==='pr'){
  const {head,title,body,draft,base}=await req.json()
  if(!validTopic(head) || head===meta.default_branch || (base && base!==meta.default_branch) ||
     typeof title!=='string' || !title.trim() || typeof body!=='string' || typeof draft!=='boolean')return
  return {head,title,body,draft,base:meta.default_branch}
 }
 const branch=req.headers.get('X-Topic'),head=req.headers.get('X-Head'),old=req.headers.get('X-Old')
 if(!validTopic(branch) || branch===meta.default_branch || !/^[a-f0-9]{40}$/.test(head) ||
    /^0+$/.test(head) || !/^[a-f0-9]{40}$/.test(old) || !(Number(req.headers.get('Content-Length'))<=24*1024*1024))return
 const pack=new Uint8Array(await req.arrayBuffer())
 if(pack.length<32 || pack.length>24*1024*1024 || String.fromCharCode(...pack.subarray(0,4))!=='PACK')return
 return {branch,head,old,pack}
}
export default {
 async fetch(req,env) {
  let stage="request", label="unknown", target="unlisted", operation="read"
  function result(status, body={}, detail) {
   if (label !== 'unknown') console.log(JSON.stringify({device:label,repository:target,operation,status,stage,...(detail ? {detail} : {})}))
   return reply(status,body)
  }
  try {
   const url=new URL(req.url)
   if(url.protocol!=='https:' || req.method!=='POST' || url.pathname!=='/v1/token' || url.search) return reply(404)
   const auth=req.headers.get('Authorization')||''
   if(!/^Bearer [a-f0-9]{64}$/.test(auth) || !env.POLICY) return reply(401)
   const id=b64(await crypto.subtle.digest('SHA-256',enc.encode(auth.slice(7))))
   const policy=JSON.parse(env.POLICY)
   if(!Object.hasOwn(policy.devices,id)) return reply(401)
   const device=policy.devices[id]
   if (!isDeviceActive(device)) return reply(401)
   label=device.label
   if(!(await env.LIMIT.limit({key:label})).success) return result(429)
   const role=policy.roles?.[device.role]
   if(!role) return result(403)
   const action=req.headers.get('X-Operation') || 'read'
   if(action==='readonly-session') return handleReadonlySession(req,env,policy,device,label)
   if(device.role==='verifier') return result(403)
   if(action==='catalog'){
    operation=stage=action
    if(!role.readOwners.length) return result(403)
    return result(200,{scope:action,...await catalog(env,role)})
   }
   const repo=req.headers.get('X-Repository')||''
   if(!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(repo) || /\/\.{1,2}$/.test(repo)) return result(403)
   const [owner,name]=repo.split('/')
   const ownerRead=role.readOwners.includes(owner)
   const listed=role.read.includes(repo)
   if(!listed && !ownerRead) return result(403)
   target=repo
   const scope=({'relay-approved':'push','relay-approved-check':'push','relay-push':'push','relay-pr':'pr','relay-pr-close':'pr','relay-ops':'ops','relay-ops-check':'ops','workflow-check':'workflow-push','push-check':'push','pr-check':'pr'})[action] || action
   const workflow=scope==='workflow-push'
   if(!['read','diagnose','push','pr','workflow-push','ops'].includes(scope)) return result(403)
   operation=action
   const ops=action==='relay-ops' || action==='relay-ops-check'
   if(scope==='ops' && !ops) return result(403)
   const opsAllowed=Array.isArray(role.opsDispatch) && role.opsDispatch.includes(repo)
   if(ops && !opsAllowed) return result(403)
   if(action==='diagnose' && !ownerRead && !role.diagnose.includes(repo)) return result(403)
   const relay=role.relay?.includes(repo)
   const ids=JSON.parse(env.REPO_IDS)
   const repoId=ids[repo]
   // New repositories in a trusted account can still be read. Existing
   // developer grants, including both relay-only repositories, must be pinned.
   const registered=relay || Object.hasOwn(role.write || {},repo) || Boolean(role.workflows?.includes(repo)) || opsAllowed
   if((registered || repoId!==undefined) && !(Number.isSafeInteger(repoId) && repoId>0))return result(403)
   const once=action==='relay-approved' || action==='relay-approved-check'
   const permit=once && env.APPROVED_PUSH ? JSON.parse(env.APPROVED_PUSH) : null
   if(once && (!permit || permit.repo!==repo || permit.id!==repoId || permit.device!==label ||
      !device.workflowBuilder || relay || !Number.isSafeInteger(permit.expires) || Date.now()>=permit.expires*1000))return result(403)
   const closePr=action==='relay-pr-close'
   const delegated=action==='relay-push' || action==='relay-pr'
   if(delegated && !relay) return result(403)
   if(relay && (action==='push' || action==='pr' || workflow)) return result(403)
   const required=role.write?.[repo]?.map(i=>role.checkNames[i])
   if((workflow || scope==='push' || scope==='pr') && !relay && !required?.length) return result(403)
   const branch=req.headers.get('X-Workflow-Branch') || ''
   const head=req.headers.get('X-Workflow-Head') || ''
   const window=device.workflowPush?.[repo]
   // With noWorkflows, every writable repository accepts topic workflow pushes except the listed ones.
   const topicWorkflows=Array.isArray(role.noWorkflows) ?
      Object.hasOwn(role.write || {},repo) && !role.noWorkflows.includes(repo) : Boolean(role.workflows?.includes(repo))
   const shared=workflow && device.workflowBuilder===true && topicWorkflows
   if(workflow && !shared && (!window || !(Date.now()/1000 < window.expires) || window.branch!==branch || window.head!==head)) return result(403)
   if(workflow && (action==='workflow-push' || !shared || branch || head) &&
      (!/^[a-f0-9]{40}$/.test(head) || !/^(feat|fix|docs|chore|refactor|test|ci)\/[A-Za-z0-9._/-]+$/.test(branch))) return result(403)
   stage="sign"
   const app=await jwt(env)
   stage="installation"
   const installation=await github('repos/'+repo+'/installation',app)
   if(installation.account.login!==owner || String(installation.app_id)!==env.APP_ID) return reply(403)
   async function issue(scope) {
    const permissions=scope==='diagnose' ? {contents:'read',pull_requests:'read',actions:'read',checks:'read',statuses:'read'} :
      scope==='read' ? {contents:'read',pull_requests:'read'} :
      scope==='workflow-push' ? {contents:'write',workflows:'write'} :
      scope==='push' ? {contents:'write',pull_requests:'read'} :
      scope==='ops' ? {issues:'write'} : {contents:'read',pull_requests:'write'}
    const t=await github('app/installations/'+installation.id+'/access_tokens',app,{
      ...(repoId ? {repository_ids:[repoId]} : {repositories:[name]}),permissions
    })
    if(t.repositories?.length!==1 || t.repositories[0].full_name!==repo || !t.token) throw Error('scope')
    const actual=t.repositories[0].id
    if(repoId ? actual!==repoId : Object.values(ids).includes(actual)){
     await revoke(t.token)
     throw Error('repository identity mismatch')
    }
    for(const [k,v] of Object.entries(t.permissions)) {
      if((k==='metadata'?'read':permissions[k])!==v) throw Error('permissions')
    }
    if(Object.keys(permissions).some(k=>t.permissions[k]!==permissions[k])) throw Error('permissions')
    return t
   }
   stage=action==='diagnose' ? 'diagnose' : 'read'
   const read=await issue(stage)
   if(action===stage) return result(200,{token:read.token,scope:action,permissions:read.permissions})
   stage='protection'
   const base='repos/'+repo
   const meta=await github(base,read.token)
   if((workflow && branch===meta.default_branch) || meta.archived || meta.disabled || meta.full_name!==repo || !repoId || meta.id!==repoId) return result(403)
   if(closePr){
    if(relay && !meta.private) return result(403)
    const cmd=await closeRequest(req)
    if(!cmd) return result(403)
    stage='verify-pr'
    const appMeta=await github('app',app)
    const expectedAuthor=typeof appMeta?.slug==='string' && appMeta.slug ? (appMeta.slug+'[bot]').toLowerCase() : ''
    if(!expectedAuthor) return result(403)
    const pr=await github(base+'/pulls/'+cmd.number,read.token)
    if(pr.state!=='open' || pr.user?.type!=='Bot' || String(pr.user?.login||'').toLowerCase()!==expectedAuthor) return result(403)
    stage='issue'
    const grant=await issue('pr')
    try{
     if(cmd.comment){
      stage='comment'
      await github(base+'/pulls/'+cmd.number+'/reviews',grant.token,{body:cmd.comment,event:'COMMENT'},'POST')
     }
     stage='close'
     await github(base+'/pulls/'+cmd.number,grant.token,{state:'closed'},'PATCH')
    }finally{
     await revoke(grant.token)
    }
    return result(200,{scope:action,relay:true,revoked:true,number:cmd.number,closed:true,commented:Boolean(cmd.comment),permissions:grant.permissions})
   }
   if(ops){
    if(meta.has_issues===false) return result(403)
    const cmd=action==='relay-ops' ? await opsRequest(req) : null
    if(action==='relay-ops' && !cmd) return result(403)
    stage='issue'
    const grant=await issue('ops')
    let number
    try{
     if(action==='relay-ops'){
      stage='create'
      const body='agentops-workflow: '+cmd.workflow+(cmd.note ? '\n\n'+cmd.note : '')
      const created=await github(base+'/issues',grant.token,{
       title:'AgentOps '+cmd.action+': '+cmd.workflow,
       body,
       labels:['agentops:'+cmd.action],
      },'POST')
      if(!Number.isInteger(created.number))throw Error('issue')
      number=created.number
     }
    }finally{
     await revoke(grant.token)
    }
    return result(200,{scope:action,relay:true,revoked:true,number,action:cmd?.action,workflow:cmd?.workflow,permissions:grant.permissions})
   }
   if(relay){
    if(!meta.private || !['push','pr'].includes(scope))return result(403)
    const cmd=delegated ? await relayRequest(req,meta,scope) : null
    if(delegated && !cmd)return result(403)
    stage='issue'
    const grant=await issue(scope)
    let number
    try{
     if(scope==='push'){
      stage='receive'
      await receive(env,repo,grant.token,cmd)
     }else if(delegated){
      stage='create'
      const pr=await github(base+'/pulls',grant.token,cmd)
      if(!Number.isInteger(pr.number))throw Error('pr')
      number=pr.number
     }
    }finally{
     await revoke(grant.token)
    }
    return result(200,{scope:action,relay:true,revoked:true,number,permissions:grant.permissions})
   }
   const rules=await github(base+'/rules/branches/'+encodeURIComponent(meta.default_branch),read.token)
   const types=new Set(rules.map(r=>r.type))
   if(!['update','pull_request','required_status_checks','non_fast_forward','deletion'].every(t=>types.has(t))) return result(403)
   const checks=rules.filter(r=>r.type==='required_status_checks').flatMap(r=>r.parameters?.required_status_checks||[]).map(c=>c.context)
   if(!required.every(c=>checks.includes(c))) return result(403)
   if(once){
    stage='approval'
    const cmd=await relayRequest(req,meta,'push')
    if(!cmd || !meta.private || permit.base!==meta.default_branch || cmd.branch!==permit.branch ||
       cmd.head!==permit.head || cmd.old!=='0'.repeat(40))return result(403)
    const parent=await github(base+'/commits/'+encodeURIComponent(meta.default_branch),read.token)
    if(!/^[0-9a-f]{40}$/.test(permit.parent) || parent.sha!==permit.parent || Date.now()>=permit.expires*1000)return result(403)
    stage='workflow-grant'
    const grant=await issue('workflow-push')
    try{
     if(Date.now()>=permit.expires*1000)return result(403)
     stage='receive'
     if(action==='relay-approved')await receive(env,repo,grant.token,cmd)
    } finally {
     await revoke(grant.token)
    }
    return result(200,{scope:action,revoked:true,head:cmd.head})
   }
   stage='issue'
   if(workflow && !shared && !(Date.now()/1000 < window.expires)) return result(403)
   const grant=await issue(scope)
   if(action!==scope){
    stage='revoke'
    await revoke(grant.token)
    return result(200,{scope:action,permissions:grant.permissions,until:workflow && !shared ? window.expires : undefined,revoked:true})
   }
   return result(200,{token:grant.token,scope:action,permissions:grant.permissions})
  } catch (e) {
   const detail = typeof e?.message === 'string' && /^((github|discovery|git)-\d{3}|scope|permissions|revocation|discovery|protocol|ref changed|rejected|pr|issue|repository identity mismatch)$/.test(e.message) ? e.message : undefined
   return result(502,{stage,...(detail ? {detail} : {})},detail)
  }
 }
}
