// Browser IndexedDB recovery & v0.5.4 -> v0.6.0 upgrade verification for StorageEngine.
import {LightClient,LightClientSetScriptsCommand} from '/runtime.js';
const results={assertions:[],startedAt:new Date().toISOString(),package:'StorageEngine browser IndexedDB recovery harness'};
globalThis.repro={done:false,results};
const check=(ok,name)=>{results.assertions.push({name,passed:!!ok});if(!ok)throw Error(name);};
const meta=name=>[224,...new TextEncoder().encode(name)];
const metaName=key=>key[0]===224?new TextDecoder().decode(new Uint8Array(key.slice(1))):'';
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
let client,database,script,baseline;
const nativeWorker=Worker,nativeBlob=Blob;
let workers=[],armed=null,checkpoint_resolve,interruption_mode='commit';
// Commit mode pauses after the durable IDB transaction completes, before replying.
// Abort mode aborts the transaction at the armed key and pauses before replying.
// Worker termination then models process loss at that exact transaction boundary.
const hook=String.raw`
{ const original=IDBObjectStore.prototype.put;
IDBObjectStore.prototype.put=function(value,key){
 const request=original.apply(this,arguments);
 if(value&&Array.isArray(value.key)&&value.key[0]===224&&new TextDecoder().decode(new Uint8Array(value.key.slice(1))).startsWith(__ENGINE_PHASE__)) {
  const event=__ENGINE_MODE__==='abort'?'error':'complete';
  this.transaction.addEventListener(event,()=>{
   postMessage({__engineCheckpoint:__ENGINE_PHASE__});
   Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0);
  },{once:true,capture:__ENGINE_MODE__==='abort'});
  if(__ENGINE_MODE__==='abort')this.transaction.abort();
 }
 return request;
}; }
`;
globalThis.Blob=class extends nativeBlob {
 constructor(parts,options){super(armed&&options?.type?.includes('javascript')?[hook.replaceAll('__ENGINE_PHASE__',JSON.stringify(armed)).replaceAll('__ENGINE_MODE__',JSON.stringify(interruption_mode)),...parts]:parts,options);}
};
globalThis.Worker=class extends nativeWorker {
 constructor(...args){super(...args);workers.push(this);this.addEventListener('message',e=>{if(e.data?.__engineCheckpoint)checkpoint_resolve?.(e.data.__engineCheckpoint);});}
};
const config=()=>`chain = "testnet"
[store]
path = "${database}"
[network]
path = "${database}-network"
listen_addresses = []
bootnodes = []
max_peers = 4
max_outbound_peers = 2
ping_interval_secs = 120
ping_timeout_secs = 1200
connect_outbound_interval_secs = 3600
upnp = false
discovery_local_address = false
bootnode_mode = false
[rpc]
listen_address = "127.0.0.1:0"
`;
async function start(){workers=[];client=new LightClient();await client.start({type:'TestNet',config:config()},`0x${'01'.repeat(32)}`,'error','wss');}
async function stop(){await client.stop();client=null;workers=[];}
function open_db(){return new Promise((resolve,reject)=>{const r=indexedDB.open(database,1);r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});}
async function rows(){const db=await open_db();const records=await new Promise((resolve,reject)=>{const r=db.transaction('main-store','readonly').objectStore('main-store').getAll();r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});db.close();return records;}
async function mutate(operations){const db=await open_db();await new Promise((resolve,reject)=>{const t=db.transaction('main-store','readwrite'),s=t.objectStore('main-store');for(const [kind,key,value]of operations){kind==='delete'?s.delete(key):s.put({key,value},key);}t.oncomplete=resolve;t.onabort=()=>reject(t.error);t.onerror=()=>reject(t.error);});db.close();}
async function raw(name){return (await rows()).find(r=>equal(r.key,meta(name)))?.value;}
async function snapshot(targetScript=script){const key={script:targetScript,scriptType:'lock'};return {capacity:String(await client.getCellsCapacity(key)),cells:JSON.parse(JSON.stringify(await client.getCells(key,'asc',100),(_,v)=>typeof v==='bigint'?v.toString():v)),transactions:JSON.parse(JSON.stringify(await client.getTransactions(key,'asc',100),(_,v)=>typeof v==='bigint'?v.toString():v))};}
async function fail_closed(label,targetScript=script){for(const [name,call]of [['cells',()=>client.getCells({script:targetScript,scriptType:'lock'},'asc',100)],['history',()=>client.getTransactions({script:targetScript,scriptType:'lock'},'asc',100)],['capacity',()=>client.getCellsCapacity({script:targetScript,scriptType:'lock'})]]){let error;try{await call();}catch(e){error=String(e);}check(error?.includes('canonical_state:'),`${label}: ${name} fails closed with canonical_state error`);}}

// Convert a v0.6.0 StorageEngine database into a released v0.5.4 on-disk layout
// (FILTER_SCRIPTS + primary keys + stripped derived/engine metadata).
async function convertToLegacyV054(cursorBigEndian=[0,0,0,0,0,0,0,0]){
 const all=await rows();
 const watchedPrefix=meta('WATCHED_SCRIPT:');
 const watched=all.filter(r=>r.key.length>watchedPrefix.length&&equal(r.key.slice(0,watchedPrefix.length),watchedPrefix));
 const ops=[];
 for(const row of watched){
  const scope=row.key.slice(watchedPrefix.length);
  ops.push(['put',[...meta('FILTER_SCRIPTS'),...scope],cursorBigEndian]);
  ops.push(['delete',row.key]);
 }
 for(const row of all){
  const name=metaName(row.key);
  if([32,64,96,128].includes(row.key[0])||
     name==='CHAIN_INDEX_META'||
     name.startsWith('CANONICAL_TX:')||
     name.startsWith('CANONICAL_MEMBER:')||
     name.startsWith('PENDING_RANGE:')||
     name.startsWith('ORDINAL_BODY:')){
   ops.push(['delete',row.key]);
  }
 }
 await mutate(ops);
}

async function seed(label){
 database=`engine-recovery-${label}-${crypto.randomUUID()}`;
 await start();
 const genesis=await client.getGenesisBlock();
 script=genesis.transactions.find(t=>t.hash()==='0x8f8c79eb6671709633fe6a46de93c0fedc9c1b8a6527a18d3983879542635c9f').outputs[5].lock;
 await client.setScripts([{script,scriptType:'lock',blockNumber:0n}],LightClientSetScriptsCommand.All);
 baseline=await snapshot();
 check(!baseline.cells.cells.some(c=>c.outPoint.txHash==='0x8f8c79eb6671709633fe6a46de93c0fedc9c1b8a6527a18d3983879542635c9f'&&BigInt(c.outPoint.index)===5n),`${label}: spent historical genesis output is absent`);
 check(baseline.transactions.transactions.length>=2,`${label}: genesis creator/spend history indexed`);
 results[label]={database,baseline};
 await stop();
}

try{
 check(crossOriginIsolated,'COOP/COEP isolation');

 // 1. Released v0.5.4 -> v0.6.0 upgrade with watched script history.
 await seed('v054-upgrade');
 const before=await rows();
 const primary=before.filter(r=>[0,160,192].includes(r.key[0]));
 const derived=before.filter(r=>[32,64,96,128].includes(r.key[0]));
 check(derived.length>0,'fixture has genuine indexed history/cells');
 await convertToLegacyV054([0,0,0,0,0,0,0,0]);
 check(await raw('CHAIN_INDEX_META')===undefined,'v0.5.4 fixture has no CHAIN_INDEX_META');
 await start();
 check((await client.getScripts()).length===1,'v0.5.4 upgrade preserves watched scripts');
 check(equal(await snapshot(),baseline),'v0.5.4 upgrade restores exact genesis balance and history');
 await stop();
 const after=await rows();
 check(primary.every(row=>after.some(r=>equal(row,r))),'v0.5.4 upgrade preserves all primary transaction/header/height bytes');
 check((await raw('CHAIN_INDEX_META'))?.length>0,'v0.5.4 upgrade installs CHAIN_INDEX_META');
 check(!after.some(r=>metaName(r.key).startsWith('FILTER_SCRIPTS')),'v0.5.4 upgrade removes legacy FILTER_SCRIPTS prefix');
 await start();
 check(equal(await snapshot(),baseline),'second reopen after v0.5.4 upgrade does not resurrect spent outputs');
 await stop();

 // 2. Released v0.5.4 -> v0.6.0 upgrade with an unmatched script (empty derived index).
 await seed('v054-empty');
 await start();
 const unmatched={codeHash:`0x${'ff'.repeat(32)}`,hashType:'data',args:'0x574f3335'};
 await client.setScripts([{script:unmatched,scriptType:'lock',blockNumber:0n}],LightClientSetScriptsCommand.All);
 const noMatch=await snapshot(unmatched);
 check(noMatch.capacity==='0'&&noMatch.cells.cells.length===0&&noMatch.transactions.transactions.length===0,'unmatched script has empty baseline');
 await stop();
 const emptyPrimary=(await rows()).filter(row=>[0,160,192].includes(row.key[0]));
 await convertToLegacyV054([0,0,0,0,0,0,0,0]);
 await start();
 check(equal(await snapshot(unmatched),noMatch),'v0.5.4 empty-index upgrade does not invent matches');
 const emptyAfter=await rows();
 check(emptyPrimary.every(row=>emptyAfter.some(current=>equal(current,row))),'v0.5.4 empty-index upgrade preserves all primary records');
 await stop();
 await start();
 check(equal(await snapshot(unmatched),noMatch),'v0.5.4 empty-index result is stable across restarts');
 await stop();

 // 3. Single-batch atomic IndexedDB transaction abort vs commit on setScripts.
 for(const mode of ['abort','commit']){
  await seed(`atomic-set-scripts-${mode}`);
  const extra={codeHash:`0x${'aa'.repeat(32)}`,hashType:'data',args:`0x${mode==='abort'?'01':'02'}`};
  armed='CHAIN_INDEX_META';
  interruption_mode=mode;
  await start();
  const checkpoint=new Promise((resolve,reject)=>{checkpoint_resolve=resolve;setTimeout(()=>reject(Error(`setScripts ${mode} checkpoint not reached`)),15000);});
  const pending=client.setScripts([{script:extra,scriptType:'lock',blockNumber:0n}],LightClientSetScriptsCommand.Partial);
  pending.catch(()=>{});
  check(await checkpoint==='CHAIN_INDEX_META',`${mode}: reached real IndexedDB CHAIN_INDEX_META write boundary`);
  for(const worker of workers)worker.terminate();
  client=null;workers=[];armed=null;checkpoint_resolve=null;interruption_mode='commit';
  await start();
  const scriptsAfter=await client.getScripts();
  const expectedCount=mode==='commit'?2:1;
  check(scriptsAfter.length===expectedCount,`${mode}: atomic setScripts yields exact ${expectedCount}-script catalog after worker termination`);
  check(equal(await snapshot(),baseline),`${mode}: existing script balance and history remain intact after interruption`);
  await stop();
 }

 // 4. Missing CHAIN_INDEX_META fails closed across queries without corrupting primary bytes.
 await seed('fail-closed-missing-meta');
 const savedMeta=await raw('CHAIN_INDEX_META');
 const savedPrimary=(await rows()).filter(row=>[0,160,192].includes(row.key[0]));
 await start();
 await mutate([['delete',meta('CHAIN_INDEX_META')]]);
 await fail_closed('missing CHAIN_INDEX_META');
 await mutate([['put',meta('CHAIN_INDEX_META'),savedMeta]]);
 check(equal(await snapshot(),baseline),'restoring CHAIN_INDEX_META restores exact snapshot');
 const postRows=await rows();
 check(savedPrimary.every(row=>postRows.some(r=>equal(r,row))),'fail-closed check preserves all primary records');
 await stop();

 results.outcome='INVARIANTS_PASS';
}catch(error){results.outcome='EXECUTION_ERROR';results.error=String(error);}
finally{armed=null;if(client){for(const worker of workers)worker.terminate();client=null;}results.finishedAt=new Date().toISOString();document.querySelector('#result').textContent=JSON.stringify(results,null,2);globalThis.repro.done=true;}
