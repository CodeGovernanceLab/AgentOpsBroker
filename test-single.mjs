import w from './index.mjs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'
const auth=randomBytes(32).toString('hex')
const id=createHash('sha256').update(auth).digest('base64url')
const repo='test/project',topic='fix/one',head='a'.repeat(40),old='0'.repeat(40)
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
const role={readOwners:['test'],read:[repo],write:{[repo]:[0]},checkNames:['test'],relay:[],workflows:[]}
const env={APP_ID:'1',SIGNING_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64'),LIMIT:{limit:async()=>({success:true})}}
const pack='PACK'+'a'.repeat(40)
async function run(action,body='',extra={}){
 const req=new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+auth,'X-Repository':repo,'X-Operation':action,'X-Topic':topic,'X-Head':head,'X-Old':old,...extra},body})
 const r=await w.fetch(req,{...env,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{dev:role},devices:{[id]:{role:'dev',label:'demo',workflowBuilder:true,expires:Date.now()/1000+300}}})})
 const payload=await r.json()
 assert.ok(!('token' in payload))
 return {status:r.status,...payload}
}
let revoked=0,pushes=0,prs=0,reject=false
let returnedId=123,metaId=123,mapping={[repo]:123}
global.fetch=async (url,opts)=>{
 if(url.endsWith('/commits/main'))return Response.json({sha:'b'.repeat(40)})
 if(url.endsWith('/rules/branches/main'))return Response.json(['update','pull_request','non_fast_forward','deletion','required_status_checks'].map(type=>({type,parameters:{required_status_checks:[{context:'test'}]}})))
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
  if(permissions.contents==='write')assert.equal(permissions.workflows,'write')
  return Response.json({token:'mock',permissions,repositories:[{full_name:repo,id:returnedId}]})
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

const plan={repo,id:123,head,device:'demo',parent:'b'.repeat(40),branch:topic,base:'main',expires:Math.floor(Date.now()/1000)+450}
const op='relay-approved'
assert.equal((await run(op,pack)).status,403)
for (const p of [{device:'other'},{id:678},{repo:'other/repo'},{head:old},{branch:'fix/other'},{expires:2},{base:'trunk'},{parent:head}]) {
 env.APPROVED_PUSH=JSON.stringify({...plan,...p})
 assert.equal((await run(op,pack)).status,403)
}
env.APPROVED_PUSH=JSON.stringify(plan)
for(const h of [{'X-Head':old},{'X-Topic':'main'},{'X-Old':head}]){
 assert.equal((await run(op,pack,h)).status,403)
}
assert.equal((await run('workflow-push',pack)).status,403)
assert.equal((await run('relay-approved-check',pack)).revoked,true)
assert.equal(pushes,0)
assert.deepEqual(await run(op,pack),{scope:op,revoked:true,status:200,head})
reject=true
assert.equal((await run(op,pack)).status,502)
assert.equal(pushes,2)
assert.equal(revoked,3)
console.log('Exact approved branch only, revoke after success and rejection')
