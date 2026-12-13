let mapping={},returnedId=123
import worker from './index.mjs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'
const token=randomBytes(32).toString('hex')
const digest=createHash('sha256').update(token).digest('base64url')
const repo='demo/repo'
const dev={label:'mac',expires:Date.now()/1000+600,read:[repo],write:[]}
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
const secret=Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64')
async function check(operation,target=repo){
 const req=new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+token,'X-Repository':target,'X-Operation':operation}})
 return worker.fetch(req,{LIMIT:{limit:async()=>({success:true})},APP_ID:'1',SIGNING_KEY:secret,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{developer:{readOwners:[],diagnose:[],workflows:[],...dev}},devices:{[digest]:{role:'developer',...dev}}})})
}
const read={contents:'read',pull_requests:'read'}
const ci={...read,actions:'read',checks:'read',statuses:'read'}
let extra={},grants=[]
global.fetch=async (url,opts)=>{
 if(url.endsWith('/installation'))return Response.json({account:{login:'demo'},app_id:1,id:2})
 assert.ok(url.endsWith('/installations/2/access_tokens'))
 const {repositories,permissions,repository_ids}=JSON.parse(opts.body)
 if(mapping[repo])assert.deepEqual(repository_ids,[123]);else assert.deepEqual(repositories,['repo'])
 grants.push(permissions)
 return Response.json({permissions:{...permissions,metadata:'read',...extra},repositories:[{full_name:repo,id:returnedId}],token:'synthetic'})
}
assert.equal((await check('read')).status,200)
assert.deepEqual(grants,[read])
assert.equal((await check('diagnose','demo/other')).status,403)
assert.equal((await check('push')).status,403)
assert.equal((await check('pr')).status,403)
assert.equal((await check('diagnose')).status,403)
dev.diagnose=[repo]
const result=await check('diagnose')
assert.equal(result.status,200)
assert.equal((await result.json()).scope,'diagnose')
assert.deepEqual(grants,[read,ci])
extra={actions:'write'}
assert.equal((await check('diagnose')).status,502)
extra={workflows:'write'}
assert.equal((await check('diagnose')).status,502)
extra={checks:undefined}
assert.equal((await check('diagnose')).status,502)
dev.read=[]
assert.equal((await check('diagnose')).status,403)
console.log('CI grants verified')
extra={}
dev.diagnose=[]
dev.readOwners=['demo']
assert.equal((await check('read')).status,200)
assert.equal((await check('diagnose')).status,200)
assert.equal((await check('diagnose','demo-other/repo')).status,403)
assert.equal((await check('read','other/demo')).status,403)
assert.equal((await check('read','demo/repo/extra')).status,403)
assert.equal((await check('read','demo/..')).status,403)
assert.equal((await check('pr')).status,403)
assert.equal((await check('push')).status,403)
dev.write={}
assert.equal((await check('push')).status,403)
assert.equal((await check('pr')).status,403)
assert.equal((await check('pr','demo/AgentOps')).status,403)
console.log('owner allowlist checked')

mapping={[repo]:123}
assert.equal((await check('read')).status,200)
returnedId=987
for(const op of ['read','diagnose']){
 const res=await check(op)
 assert.notEqual(res.status,200)
 assert.ok(!('token' in await res.json()))
}
mapping={}
dev.relay=[repo]
assert.equal((await check('read')).status,403)
assert.equal((await check('pr-check')).status,403)
