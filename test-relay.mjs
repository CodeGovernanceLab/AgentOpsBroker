import w from './index.mjs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'
const auth=randomBytes(32).toString('hex')
const id=createHash('sha256').update(auth).digest('base64url')
const repo='test/project',topic='fix/one',head='a'.repeat(40),old='0'.repeat(40)
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
const role={readOwners:['test'],read:[repo],write:[repo],relay:[repo],workflows:[]}
const env={APP_ID:'1',SIGNING_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64'),LIMIT:{limit:async()=>({success:true})},RETRY_WAIT:0}
const pack='PACK'+'a'.repeat(40)
async function run(action,body='',extra={}){
 const req=new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+auth,'X-Repository':repo,'X-Operation':action,'X-Topic':topic,'X-Head':head,'X-Old':old,...extra},body})
 const r=await w.fetch(req,{...env,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{dev:role},devices:{[id]:{role:'dev',label:'demo',expires:Date.now()/1000+300}}})})
 const payload=await r.json()
 assert.ok(!('token' in payload))
 return {status:r.status,...payload}
}
let revoked=0,pushes=0,prs=0,reject=false
let refusals=[],asked=0
let returnedId=123,metaId=123,mapping={[repo]:123}
global.fetch=async (url,opts)=>{
 if(url.endsWith('/installation'))return Response.json({account:{login:'test'},app_id:1,id:2})
 if(url.endsWith('/installation/token')){
  assert.equal(opts.method,'DELETE')
  revoked++
  return new Response(null,{status:204})
 }
 if(url.endsWith('/project'))return Response.json({full_name:repo,id:metaId,default_branch:'main',private:true})
 if(url.endsWith('/access_tokens')){
  const {permissions,repository_ids,repositories}=JSON.parse(opts.body)
  assert.equal(repositories,undefined)
  assert.deepEqual(repository_ids,[123])
  assert.equal(permissions.workflows,undefined)
  return Response.json({token:'mock',permissions,repositories:[{full_name:repo,id:returnedId}]})
 }
 if(url.endsWith('/info/refs?service=git-receive-pack')){
  asked++
  if(refusals.length)return new Response('',{status:refusals.shift()})
 }
 if(url.endsWith('/info/refs?service=git-receive-pack'))return new Response('001f# service=git-receive-pack\n00000055'+head+' refs/heads/main\0report-status\n0000',{headers:{'Content-Type':'application/x-git-receive-pack-advertisement'}})
 if(url.endsWith('/git-receive-pack')){
  const data=await opts.body.text()
  assert.equal(parseInt(data.slice(0,4),16),data.indexOf('0000PACK'))
  assert.equal(data.slice(4),old+' '+head+' refs/heads/'+topic+'\0report-status\n0000'+pack)
  pushes++
  return new Response(reject?'ng refs/heads/fix/one failed\n':'000eunpack ok\n001aok refs/heads/fix/one\n0000')
 }
 if(url.endsWith('/pulls')){
  assert.deepEqual(JSON.parse(opts.body),{head:topic,base:'main',title:'test',body:'test',draft:true})
  prs++
  return Response.json({number:7})
 }
 throw Error('unexpected URL')
}
for(const op of ['pr','push','workflow-push','workflow-check'])assert.equal((await run(op)).status,403)
for(const op of ['pr-check','push-check'])assert.equal((await run(op)).revoked,true)
assert.equal(pushes+prs,0)
for(const ref of ['main','fix/../main','refs/heads/main','fix/a.lock','fix/a//b'])assert.equal((await run('relay-push',pack,{'X-Topic':ref})).status,403)
assert.equal((await run('relay-push',pack,{'X-Head':old})).status,403)
assert.equal((await run('relay-push','invalid')).status,403)
assert.equal((await run('relay-push',pack)).revoked,true)
reject=true
assert.deepEqual(await run('relay-push',pack),{status:502,stage:'receive',detail:'rejected'})
assert.equal(pushes,2)
reject=false
// A new token that Git does not know yet: asked again, at most three times, and pushed once.
refusals=[401,404];asked=0
assert.equal((await run('relay-push',pack)).revoked,true)
assert.deepEqual([asked,pushes],[3,3])
refusals=[401,401,401];asked=0
assert.deepEqual(await run('relay-push',pack),{status:502,stage:'receive',detail:'discovery-401'})
assert.deepEqual([asked,pushes],[3,3])
refusals=[500];asked=0
assert.deepEqual(await run('relay-push',pack),{status:502,stage:'receive',detail:'discovery-500'})
assert.deepEqual([asked,pushes],[1,3])
const pr={title:'test',body:'test',draft:true,head:topic}
assert.equal((await run('relay-pr',JSON.stringify({...pr,base:'other'}))).status,403)
assert.equal((await run('relay-pr',JSON.stringify({...pr,head:'main'}))).status,403)
assert.equal((await run('relay-pr',JSON.stringify(pr))).number,7)
assert.equal(prs,1)
assert.equal(revoked,8)
role.relay=[]
assert.equal((await run('relay-push',pack)).status,403)
console.log('Relay checks passed')

role.relay=[repo]

metaId=321
assert.equal((await run('push-check')).status,403)
metaId=123
returnedId=321
assert.notEqual((await run('push-check')).status,200)
mapping={}
assert.equal((await run('push-check')).status,403)
