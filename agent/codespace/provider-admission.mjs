// FIFO provider admission. Keep the lease until the response body/stream ends,
// not just until headers. This limits a shared provider independently of the
// number of native background agents. No retry or model switching is done here.
export function createProviderAdmission({concurrency=2,maxQueued=32,defaultCooldownMs=2000,maxCooldownMs=60000,now=Date.now}={}) {
  if(!Number.isInteger(concurrency)||concurrency<1||!Number.isInteger(maxQueued)||maxQueued<1)throw new Error('invalid_provider_admission');
  let active=0,until=0,timer=null,closed=false;
  const queue=[];
  function drain(){
    if(timer){clearTimeout(timer);timer=null;}
    if(closed)return;
    if(queue.length&&until>now()){timer=setTimeout(drain,until-now());return;}
    while(active<concurrency&&queue.length){
      const item=queue.shift();item.signal?.removeEventListener('abort',item.abort);
      if(item.signal?.aborted){item.reject(item.signal.reason||new Error('cancelled'));continue;}
      active++;let released=false;item.resolve(()=>{if(released)return;released=true;active--;drain();});
    }
  }
  return {
    acquire(signal){
      if(closed||signal?.aborted)return Promise.reject(signal?.reason||new Error('provider_admission_closed'));
      if(queue.length>=maxQueued)return Promise.reject(new Error('provider_queue_full'));
      return new Promise((resolve,reject)=>{
        const item={signal,resolve,reject};item.abort=()=>{const i=queue.indexOf(item);if(i>=0)queue.splice(i,1);reject(signal.reason||new Error('cancelled'));drain()};
        signal?.addEventListener('abort',item.abort,{once:true});queue.push(item);drain();
      });
    },
    noteRateLimit(retryAfter){
      let ms=defaultCooldownMs;if(typeof retryAfter==='string'&&retryAfter.trim()){
        const seconds=Number(retryAfter);if(Number.isFinite(seconds))ms=Math.max(0,seconds*1000);else{const date=Date.parse(retryAfter);if(Number.isFinite(date))ms=Math.max(0,date-now());}
      }
      until=Math.max(until,now()+Math.min(maxCooldownMs,Math.max(defaultCooldownMs,ms)));drain();
    },
    snapshot:()=>({active,queued:queue.length,cooldownMs:Math.max(0,until-now())}),
    close(){closed=true;if(timer)clearTimeout(timer);for(const item of queue.splice(0)){item.signal?.removeEventListener('abort',item.abort);item.reject(new Error('provider_admission_closed'));}}
  };
}
