const mapping={}
import w from './index.mjs'
import assert from 'node:assert/strict'
import {createHash,randomBytes} from 'node:crypto'
const key=randomBytes(32).toString('hex')
const id=createHash('sha256').update(key).digest('base64url')
let device={label:'test',read:['example/a','example/AgentOps','example/PrivateOps'],write:['example/AgentOps','example/PrivateOps'],expires:Date.now()/1000+100}
async function run(operation,repo='example/a',limit=true){
 let r=await w.fetch(new Request('https://example.org/v1/token',{method:'POST',headers:{Authorization:'Bearer '+key,'X-Repository':repo,'X-Operation':operation}}),{LIMIT:{limit:async()=>({success:limit})},REPO_IDS:JSON.stringify(mapping),POLICY:JSON.stringify({roles:{developer:{readOwners:[],diagnose:[],workflows:[],...device}},devices:{[id]:{role:'developer',...device}}})})
 return r.status
}
assert.equal(await run('push'),403)
assert.equal(await run('pr','example/AgentOps'),403)
assert.equal(await run('push','example/PrivateOps'),403)
assert.equal(await run('read','example/b'),403)
assert.equal(await run('read','example/a',false),429)
device.expires=0
assert.equal(await run('read'),401)
