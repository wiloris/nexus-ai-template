import {setTimeout as delay} from 'node:timers/promises';

// Installed OpenCode 2.6.7 typed event names. Events are only dirty hints,
// not durable completion receipts or model-visible text.
const TYPES=Object.freeze(['session.created','session.inbox.delivered','session.execution.succeeded',
  'session.execution.failed','session.execution.interrupted','session.idle','session.synthetic',
  'session.tool.success','session.tool.failed','session.compaction.ended','session.compaction.failed','session.text.ended']);
const knownType=new Set(TYPES);

export function createV2WakeHints({client,rootId,signal,minMs=650,maxMs=3000,reconnectMs=500,maxReconnectMs=5000}){
  if(typeof client.event?.subscribe!=='function')return {addChildren(){},async wait(){await delay(minMs,undefined,{signal}).catch(()=>{})},async close(){}};
  const owned=new AbortController(),lifetime=signal?AbortSignal.any([signal,owned.signal]):owned.signal;
  const children=new Set();let pending=false,listener=null;
  const positive=v=>typeof v==='string'&&v.length>0&&v.length<=256;
  const addChildren=ids=>{for(const id of ids||[])if(positive(id)&&id!==rootId&&children.size<100)children.add(id)};
  const mark=()=>{pending=true;listener?.()};
  const pause=ms=>delay(ms,undefined,{signal:lifetime}).catch(()=>{});
  const consume=(async()=>{
    let backoff=reconnectMs;
    while(!lifetime.aborted){
      const began=performance.now();
      try{
        for await(const e of client.event.subscribe({types:TYPES,signal:lifetime})){
          if(lifetime.aborted)break;
          if(e?.type==='server.connected'){mark();continue;}
          if(!knownType.has(e?.type))continue;
          const id=e?.data?.sessionID;
          if(e.type==='session.created'&&e.data?.parentID===rootId)addChildren([id]);
          if(id===rootId||children.has(id))mark();
        }
      }catch{/* stream may end or fail; snapshots are still authoritative */}
      if(lifetime.aborted)break;
      mark(); // a gap needs a fresh snapshot; never log/return raw event data
      if(performance.now()-began>=10000)backoff=reconnectMs;
      await pause(backoff);
      backoff=Math.min(maxReconnectMs,Math.max(reconnectMs,backoff*2));
    }
  })();
  async function wait(){
    if(lifetime.aborted)return;
    const began=performance.now();
    // Only one controller reader. Burst events coalesce into the single dirty
    // bit. No per-event queue, payload retention or callback into model code.
    if(!pending)await new Promise(resolve=>{
      let timer;
      const settled=()=>{clearTimeout(timer);lifetime.removeEventListener('abort',settled);listener=null;resolve()};
      listener=settled;
      lifetime.addEventListener('abort',settled,{once:true});
      timer=setTimeout(settled,Math.max(minMs,maxMs));
      if(pending||lifetime.aborted)settled();
    });
    const rest=Math.max(0,minMs-(performance.now()-began));
    if(rest>0&&!lifetime.aborted)await pause(rest);
    pending=false;
  }
  return {addChildren,wait,async close(){
    owned.abort();listener?.();
    // Real SDK respects AbortSignal; bound cleanup even if a transport shim
    // fails to settle. The consumed promise handles errors independently.
    await Promise.race([consume,delay(250,undefined,{ref:false})]);
  }};
}
