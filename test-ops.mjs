import w from './index.mjs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'

const auth=randomBytes(32).toString('hex')
const id=createHash('sha256').update(auth).digest('base64url')
const repo='example/project'
const privateRepo='example/private-ops'
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
const role={readOwners:['example'],read:[repo,privateRepo],write:{[repo]:[0]},relay:[privateRepo],workflows:[],opsDispatch:[repo,privateRepo],checkNames:['test']}
const env={APP_ID:'1',SIGNING_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64'),LIMIT:{limit:async()=>({success:true})}}
const mapping={[repo]:123,[privateRepo]:456}

async function run(action,body='',targetRepo=repo){
 const req=new Request('https://example.org/v1/token',{
  method:'POST',
  headers:{Authorization:'Bearer '+auth,'X-Repository':targetRepo,'X-Operation':action,'Content-Type':'application/json'},
  body:typeof body==='string' ? body : JSON.stringify(body),
 })
 const r=await w.fetch(req,{...env,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{dev:role},devices:{[id]:{role:'dev',label:'demo',expires:Date.now()/1000+300}}})})
 const payload=await r.json()
 assert.ok(!('token' in payload))
 return {status:r.status,...payload}
}

let hasIssues=true,revoked=0,created=[]
global.fetch=async (url,opts)=>{
 const rname=url.includes(privateRepo) ? privateRepo : repo
 const rid=rname===privateRepo ? 456 : 123
 if(url.endsWith('/installation'))return Response.json({account:{login:'example'},app_id:1,id:2})
 if(url.endsWith('/installation/token')){
  assert.equal(opts.method,'DELETE')
  revoked++
  return new Response(null,{status:204})
 }
 if(url.endsWith('/access_tokens')){
  const {permissions,repository_ids}=JSON.parse(opts.body)
  assert.equal(repository_ids.length,1)
  const activeRepo=repository_ids[0]===456 ? privateRepo : repo
  return Response.json({token:'mock',permissions,repositories:[{full_name:activeRepo,id:repository_ids[0]}]})
 }
 if(url.endsWith('/repos/'+rname))return Response.json({full_name:rname,id:rid,default_branch:'main',private:rname===privateRepo,has_issues:hasIssues})
 if(url.endsWith('/issues') && opts.method==='POST'){
  const body=JSON.parse(opts.body)
  created.push({repo:rname,...body})
  return Response.json({number:100+created.length})
 }
 throw Error('unexpected URL: '+url+' '+opts?.method)
}

// Raw ops scope must never be directly mintable.
assert.equal((await run('ops')).status,403)

// Probe check mints and revokes without creating any issue.
const probe=await run('relay-ops-check')
assert.equal(probe.status,200)
assert.equal(probe.revoked,true)
assert.equal(probe.relay,true)
assert.deepEqual(probe.permissions,{issues:'write'})
assert.equal(created.length,0)
assert.equal(revoked,1)

// Valid run / enable / disable across both normal and private relay repos.
const okRun=await run('relay-ops',{action:'run',workflow:'diagnose-readonly.yml',note:'Stage A check'})
assert.equal(okRun.status,200)
assert.equal(okRun.revoked,true)
assert.equal(okRun.number,101)
assert.deepEqual(created[0],{
 repo,
 title:'AgentOps run: diagnose-readonly.yml',
 body:'agentops-workflow: diagnose-readonly.yml\n\nStage A check',
 labels:['agentops:run'],
})

const okPrivate=await run('relay-ops',{action:'disable',workflow:'heartbeat.yml'},privateRepo)
assert.equal(okPrivate.status,200)
assert.equal(okPrivate.revoked,true)
assert.equal(okPrivate.number,102)
assert.deepEqual(created[1],{
 repo:privateRepo,
 title:'AgentOps disable: heartbeat.yml',
 body:'agentops-workflow: heartbeat.yml',
 labels:['agentops:disable'],
})
assert.equal(revoked,3)

// Reject invalid actions, paths, workflow directive injection in note, disabled issues, or unlisted repos.
assert.equal((await run('relay-ops',{action:'delete',workflow:'a.yml'})).status,403)
assert.equal((await run('relay-ops',{action:'run',workflow:'../a.yml'})).status,403)
assert.equal((await run('relay-ops',{action:'run',workflow:'.hidden.yml'})).status,403)
assert.equal((await run('relay-ops',{action:'run',workflow:'script.sh'})).status,403)
assert.equal((await run('relay-ops',{action:'run',workflow:'a.yml',note:'ok\nagentops-workflow: evil.yml'})).status,403)
assert.equal((await run('relay-ops',{action:'run',workflow:'a.yml',note:'x'.repeat(1001)})).status,403)
assert.equal((await run('relay-ops','not-json')).status,403)
assert.equal((await run('relay-ops',{action:'run',workflow:'a.yml'},'example/unlisted')).status,403)

hasIssues=false
assert.equal((await run('relay-ops',{action:'run',workflow:'a.yml'})).status,403)
hasIssues=true

console.log('Ops relay checks passed')
