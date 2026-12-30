import w from './index.mjs'
import assert from 'node:assert/strict'
import {randomBytes,createHash} from 'node:crypto'
const auth=randomBytes(32).toString('hex')
const id=createHash('sha256').update(auth).digest('base64url')
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
const env={APP_ID:'1',REPO_IDS:'{}',SIGNING_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',key.privateKey)).toString('base64'),LIMIT:{limit:async()=>({success:true})}}
async function run(role='dev',readOwners=['one','two']){
 const req=new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+auth,'X-Operation':'catalog'}})
 const roles={dev:{readOwners,read:[]},verifier:{readOwners,read:[]}}
 const r=await w.fetch(req,{...env,POLICY:JSON.stringify({roles,devices:{[id]:{role,label:'demo',expires:null}}})})
 return {status:r.status,text:await r.text()}
}
const repo=(full_name,extra={})=>({full_name,private:false,archived:false,default_branch:'main',id:1,...extra})
const many=Array.from({length:101},(_,i)=>repo('one/r'+String(i).padStart(3,'0')))
let minted=[],revoked=[],installed=['one','two','other'],broken=false
global.fetch=async (url,opts)=>{
 const path=url.replace('https://api.github.com/',''),token=opts.headers.Authorization.slice(7)
 if(path==='app/installations?per_page=100')return Response.json(installed.map((login,i)=>({id:i+1,account:{login}})))
 if(path.endsWith('/access_tokens')){
  assert.deepEqual(JSON.parse(opts.body),{permissions:{metadata:'read'}})
  minted.push('secret-'+path.split('/')[2])
  return Response.json({token:minted.at(-1)})
 }
 if(path==='installation/token'){ revoked.push(token); return new Response(null,{status:204}) }
 if(path.startsWith('installation/repositories')){
  if(broken)return new Response('',{status:500})
  const page=Number(new URL(url).searchParams.get('page'))
  const all=token==='secret-1' ? many : [repo('two/old',{archived:true,private:true})]
  return Response.json({repositories:all.slice((page-1)*100,page*100)})
 }
 throw Error('unexpected URL '+url)
}
const r=await run(),body=JSON.parse(r.text)
assert.equal(r.status,200)
assert.equal(body.scope,'catalog')
assert.equal(body.repositories.length,102)
assert.deepEqual(body.repositories.at(-1),{name:'two/old',private:true,archived:true,default_branch:'main'})
assert.deepEqual(body.missing_owners,[])
assert.deepEqual(minted,['secret-1','secret-2'])// never the owner outside the role
assert.deepEqual(revoked,minted)
assert.ok(!r.text.includes('secret-'))
installed=['one']
assert.deepEqual(JSON.parse((await run()).text).missing_owners,['two'])
broken=true;minted=[];revoked=[]
assert.equal((await run()).status,502)// an incomplete list is an error, and the token is still revoked
assert.deepEqual(revoked,minted)
assert.equal((await run('verifier')).status,403)
assert.equal((await run('dev',[])).status,403)
console.log('Catalog lists every repository of the readable owners and returns no token')
