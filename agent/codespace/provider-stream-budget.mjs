// A fixed 60s total fetch timeout truncates healthy SSE streams generating
// long tool arguments. Use separate initial/idle deadlines, plus hard cap.
export function createProviderStreamBudget({initialMs=60000,idleMs=60000,maxMs=240000}={}){
 if(!Number.isFinite(initialMs)||!Number.isFinite(idleMs)||!Number.isFinite(maxMs)||Math.min(initialMs,idleMs,maxMs)<=0)throw new Error('invalid_stream_budget');
 const controller=new AbortController();let idle,cap;let closed=false;
 const stop=reason=>{if(!closed)controller.abort(new Error(reason));clearTimeout(idle);clearTimeout(cap);};
 const reset=(ms,reason)=>{clearTimeout(idle);if(!closed&&!controller.signal.aborted)idle=setTimeout(()=>stop(reason),ms);};
 cap=setTimeout(()=>stop('provider_stream_total_timeout'),maxMs);reset(initialMs,'provider_response_timeout');
 return {signal:controller.signal,activity:()=>reset(idleMs,'provider_stream_idle_timeout'),close(){closed=true;clearTimeout(idle);clearTimeout(cap);}};
}
