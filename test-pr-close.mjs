import w from './index.mjs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'

const auth=randomBytes(32).toString('hex')
const id=createHash('sha256').update(auth).digest('base64url')
const repo='example/project'
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
const role={readOwners:['example'],read:[repo],write:{[repo]:[0]},relay:[],workflows:[],checkNames:['test']}
const env={APP_ID:'1',SIGNING_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64'),LIMIT:{limit:async()=>({success:true})}}
const mapping={[repo]:123}

async function run(body,targetRepo=repo){
 const req=new Request('https://example.org/v1/token',{
  method:'POST',
  headers:{Authorization:'Bearer '+auth,'X-Repository':targetRepo,'X-Operation':'relay-pr-close','Content-Type':'application/json'},
  body:typeof body==='string' ? body : JSON.stringify(body),
 })
 const r=await w.fetch(req,{...env,REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{dev:role},devices:{[id]:{role:'dev',label:'demo',expires:Date.now()/1000+300}}})})
 const payload=await r.json()
 assert.ok(!('token' in payload))
 return {status:r.status,...payload}
}

let prState='open',prAuthor={login:'demo-builder[bot]',type:'Bot'}
let revoked=0,reviews=[],patches=[]
global.fetch=async (url,opts)=>{
 if(url==='https://api.github.com/app')return Response.json({slug:'demo-builder'})
 if(url.endsWith('/installation'))return Response.json({account:{login:'example'},app_id:1,id:2})
 if(url.endsWith('/installation/token')){
  assert.equal(opts.method,'DELETE')
  revoked++
  return new Response(null,{status:204})
 }
 if(url.endsWith('/access_tokens')){
  const {permissions}=JSON.parse(opts.body)
  assert.equal(permissions.issues,undefined)
  return Response.json({token:'mock',permissions,repositories:[{full_name:repo,id:123}]})
 }
 if(url.endsWith('/repos/'+repo))return Response.json({full_name:repo,id:123,default_branch:'main',private:true})
 if(url.endsWith('/pulls/42') && (!opts.method || opts.method==='GET')){
  return Response.json({number:42,state:prState,user:prAuthor})
 }
 if(url.endsWith('/pulls/42/reviews')){
  assert.equal(opts.method,'POST')
  reviews.push(JSON.parse(opts.body))
  return Response.json({id:1})
 }
 if(url.endsWith('/pulls/42') && opts.method==='PATCH'){
  patches.push(JSON.parse(opts.body))
  return Response.json({number:42,state:'closed'})
 }
 throw Error('unexpected URL: '+url+' '+opts?.method)
}

const ok=await run({number:42,comment:'Superseded by #43.'})
assert.equal(ok.status,200)
assert.equal(ok.closed,true)
assert.equal(ok.commented,true)
assert.equal(ok.revoked,true)
assert.deepEqual(reviews,[{body:'Superseded by #43.',event:'COMMENT'}])
assert.deepEqual(patches,[{state:'closed'}])
assert.equal(revoked,1)

reviews.length=0; patches.length=0
const okNoComment=await run({number:42})
assert.equal(okNoComment.status,200)
assert.equal(okNoComment.commented,false)
assert.equal(reviews.length,0)
assert.deepEqual(patches,[{state:'closed'}])
assert.equal(revoked,2)

prAuthor={login:'someone',type:'User'}
assert.equal((await run({number:42})).status,403)
prAuthor={login:'other-bot[bot]',type:'Bot'}
assert.equal((await run({number:42})).status,403)
prAuthor={login:'demo-builder[bot]',type:'Bot'}

prState='closed'
assert.equal((await run({number:42})).status,403)
prState='open'
assert.equal((await run({number:0})).status,403)
assert.equal((await run('not-json')).status,403)
assert.equal((await run({number:42,comment:'x'.repeat(2001)})).status,403)
assert.equal((await run({number:42},'example/unlisted')).status,403)
console.log('PR close relay checks passed')
