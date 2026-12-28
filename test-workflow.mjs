import worker from './index.mjs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'
const token=randomBytes(32).toString('hex')
const digest=createHash('sha256').update(token).digest('base64url')
const repo='demo/project',branch='fix/one',head='a'.repeat(40)
const entry={branch,head,expires:Date.now()/1000+500}
const dev={checkNames:['ai-review','risk-gate','pr-template','Gitleaks','missing-check'],label:'test',expires:entry.expires,read:[repo],write:{[repo]:[0,1,2,3]}}
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
const secret=Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64')
async function run(op='workflow-push',ref=branch,sha=head){
 const req=new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+token,'X-Repository':repo,'X-Operation':op,'X-Workflow-Branch':ref,'X-Workflow-Head':sha}})
 return worker.fetch(req,{LIMIT:{limit:async()=>({success:true})},APP_ID:'1',SIGNING_KEY:secret,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{developer:{readOwners:[],diagnose:[],workflows:[],...dev}},devices:{[digest]:{role:'developer',...dev}}})})
}
let revoked=0,removePermission=false,protectedBranch=true
let returnedId=123,metaId=123,mapping={[repo]:123}
global.fetch=async(url,opts)=>{
 if(url.endsWith('/installation'))return Response.json({account:{login:'demo'},app_id:1,id:2})
 if(url.endsWith('/installation/token')){
  assert.equal(opts.method,'DELETE')
  assert.equal(opts.headers.Authorization,'Bearer test-write')
  revoked++
  return new Response(null,{status:204})
 }
 if(url.endsWith('/project'))return Response.json({full_name:repo,id:metaId,default_branch:'main'})
 if(url.endsWith('/rules/branches/main'))return Response.json(protectedBranch?['update','pull_request','required_status_checks','non_fast_forward','deletion'].map(type=>({type,parameters:{required_status_checks:['ai-review','risk-gate','pr-template','Gitleaks'].map(context=>({context}))}})):[])
 const {repository_ids,repositories,permissions}=JSON.parse(opts.body)
 assert.equal(repositories,undefined)
  assert.deepEqual(repository_ids,[123])
 if(removePermission)delete permissions.workflows
 return Response.json({permissions,repositories:[{full_name:repo,id:returnedId}],token:'test-'+permissions.contents})
}
assert.equal((await run()).status,403)
dev.workflowPush={[repo]:entry}
dev.write[repo].push(4)
assert.equal((await run('push')).status,403)
dev.write[repo].pop()
assert.equal((await run('workflow-push','fix/other')).status,403)
assert.equal((await run('workflow-check',branch,'b'.repeat(40))).status,403)
dev.write=[]
assert.equal((await run()).status,403)
dev.write={[repo]:[0,1,2,3]}
entry.expires=0
assert.equal((await run()).status,403)
entry.expires=dev.expires
protectedBranch=false
assert.equal((await run()).status,403)
protectedBranch=true
assert.deepEqual((await (await run('push')).json()).permissions,{contents:'write',pull_requests:'read'})
const permissions={contents:'write',workflows:'write'}
assert.deepEqual(await (await run('workflow-check')).json(),{scope:'workflow-check',permissions,revoked:true,until:entry.expires})
assert.equal(revoked,1)
assert.deepEqual(await (await run()).json(),{scope:'workflow-push',token:'test-write',permissions})
removePermission=true
assert.equal((await run()).status,502)
removePermission=false
delete dev.workflowPush
dev.workflows=[repo]
assert.equal((await run()).status,403)
dev.workflowBuilder=true
assert.equal((await run('workflow-push','fix/next','b'.repeat(40))).status,200)
assert.equal((await run('workflow-push','main')).status,403)
assert.equal((await run('workflow-push','','')).status,403)
assert.equal((await run('workflow-check','','')).status,200)
protectedBranch=false
assert.equal((await run()).status,403)
protectedBranch=true
// noWorkflows replaces the allowlist: writable repositories are open unless listed.
dev.workflows=[]
assert.equal((await run()).status,403)
dev.noWorkflows=[]
assert.equal((await run()).status,200)
assert.equal((await run('workflow-push','main')).status,403)
dev.noWorkflows=[repo]
assert.equal((await run()).status,403)
assert.equal((await run('workflow-check','','')).status,403)
dev.noWorkflows=[]
dev.write={}
assert.equal((await run()).status,403)
dev.write={[repo]:[0,1,2,3]}
dev.workflowBuilder=false
assert.equal((await run()).status,403)
dev.workflowBuilder=true
assert.equal((await run('push-check')).status,200)
assert.equal(revoked,3)
// Omitting legacy workflows entirely still works for both writable and unlisted readOwners repos.
const noLegacyReq=new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+token,'X-Repository':'demo/other','X-Operation':'push'}})
const noLegacyRes=await worker.fetch(noLegacyReq,{LIMIT:{limit:async()=>({success:true})},APP_ID:'1',SIGNING_KEY:secret,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{developer:{readOwners:['demo'],read:[],diagnose:[],write:{[repo]:[0,1,2,3]},noWorkflows:[],checkNames:dev.checkNames}},devices:{[digest]:{role:'developer',label:'test',expires:entry.expires,workflowBuilder:true}}})})
assert.equal(noLegacyRes.status,403)
const noLegacyWfReq=new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+token,'X-Repository':repo,'X-Operation':'workflow-push','X-Workflow-Branch':branch,'X-Workflow-Head':head}})
const noLegacyWfRes=await worker.fetch(noLegacyWfReq,{LIMIT:{limit:async()=>({success:true})},APP_ID:'1',SIGNING_KEY:secret,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{developer:{readOwners:[],read:[repo],diagnose:[],write:{[repo]:[0,1,2,3]},noWorkflows:[],checkNames:dev.checkNames}},devices:{[digest]:{role:'developer',label:'test',expires:entry.expires,workflowBuilder:true}}})})
assert.equal(noLegacyWfRes.status,200)
console.log('Workflow grants and revocation checks passed')

metaId=321
assert.equal((await run('push-check')).status,403)
metaId=123
returnedId=321
assert.notEqual((await run('push-check')).status,200)
mapping={}
assert.equal((await run('push-check')).status,403)
