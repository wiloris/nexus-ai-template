// Chromium's Browser-level CDP auto-attach pauses every new page before its
// first navigation. The same owner-scoped consent/egress broker is used by
// every tab. No new origins are granted by target discovery itself.
import {EventEmitter,once} from 'node:events';
import {attachDocumentPermissionSession} from './navigation-permissions.mjs';
export async function attachBrowserNavigationTargets(port,{permissions,continueRequest,onError=()=>{}}={}){
 if(!Number.isInteger(port)||port<1||port>65535)throw Error('invalid_debug_port');
 const version=await (await fetch('http://127.0.0.1:'+port+'/json/version',{signal:AbortSignal.timeout(5000)})).json();
 const endpoint=new URL(version.webSocketDebuggerUrl);
 if(endpoint.protocol!=='ws:'||endpoint.hostname!=='127.0.0.1'||Number(endpoint.port)!==port||!endpoint.pathname.startsWith('/devtools/browser/'))throw Error('invalid_debug_endpoint');
 const ws=new WebSocket(endpoint.href);await once(ws,'open',{signal:AbortSignal.timeout(5000)});
 let seq=0,closed=false,activeTargetId=null;const pending=new Map(),sessions=new Map(),ready=new Map();
 function send(method,params={},sessionId){
  if(closed)return Promise.reject(Error('browser_guard_closed'));
  const id=++seq;return new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>{pending.delete(id);reject(Error('browser_guard_timeout:'+method));},10000);
   pending.set(id,{resolve,reject,timer,method});
   try{ws.send(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})}));}catch(e){clearTimeout(timer);pending.delete(id);reject(e);}
  });
 }
 async function activateTarget(targetId){
  if(!ready.has(targetId)||closed)throw Error('manual_active_tab_unconfirmed');
  await send('Target.activateTarget',{targetId});activeTargetId=targetId;
 }
 function observeTarget(targetId){if(!closed&&ready.has(targetId))activeTargetId=targetId;}
 function dispose(){if(closed)return;closed=true;permissions.close();for(const p of pending.values()){clearTimeout(p.timer);p.reject(Error('browser_guard_closed'));}pending.clear();sessions.clear();ready.clear();ws.close();}
 ws.onclose=()=>{if(!closed){dispose();onError();}};
 ws.onerror=()=>{if(!closed){dispose();onError();}};
 ws.onmessage=e=>{
  let m;try{m=JSON.parse(e.data);}catch{return;}
  if(m.id){const p=pending.get(m.id);if(p){clearTimeout(p.timer);pending.delete(m.id);if(m.error)p.reject(Error('browser_guard_command_failed:'+p.method+':'+m.error.code));else p.resolve(m.result);}return;}
  if(m.method==='Target.attachedToTarget'){
   const {sessionId,targetInfo,waitingForDebugger}=m.params;if(targetInfo.type!=='page')return;
   const adapter=new EventEmitter();adapter.send=(method,params)=>send(method,params,sessionId);adapter.targetId=targetInfo.targetId;sessions.set(sessionId,adapter);
   const started=(async()=>{
    await attachDocumentPermissionSession(adapter,{permissions,ownPermissions:false,detach:false,rootFrameId:targetInfo.targetId, ...(continueRequest?{continueRequest:(id,ev)=>continueRequest(adapter,id,ev)}:{})});
    await adapter.send('Runtime.runIfWaitingForDebugger');
    // In the mobile browser a newly opened page becomes the foreground tab.
    // This is an explicit browser-native activation, not an inferred URL/title.
    if(waitingForDebugger)await activateTarget(targetInfo.targetId);
    else if(activeTargetId===null)activeTargetId=targetInfo.targetId;
   })();
   ready.set(targetInfo.targetId,started);
   void started.catch(async(e)=>{onError(e);if(!closed){await send('Target.closeTarget',{targetId:targetInfo.targetId}).catch(()=>{});}});
   return;
  }
  if(m.method==='Target.detachedFromTarget'){const targetId=m.params.targetId??sessions.get(m.params.sessionId)?.targetId;sessions.delete(m.params.sessionId);if(targetId)ready.delete(targetId);if(activeTargetId===targetId)activeTargetId=null;return;}
  if(m.sessionId)sessions.get(m.sessionId)?.emit(m.method,m.params);
 };
 try{
  const {targetInfos}=await send('Target.getTargets');const initial=targetInfos.filter(t=>t.type==='page');
  if(initial.length!==1)throw Error('dynamic_navigation_initial_page_required');
  await send('Target.setAutoAttach',{autoAttach:true,waitForDebuggerOnStart:true,flatten:true,filter:[{type:'page',exclude:false}]});
  const deadline=Date.now()+5000;
  while(!ready.has(initial[0].targetId)){if(Date.now()>=deadline)throw Error('initial_browser_guard_unavailable');await new Promise(r=>setTimeout(r,20));}
  await ready.get(initial[0].targetId);
  return {dispose,activeTarget:()=>activeTargetId,activateTarget,observeTarget};
 }catch(e){dispose();throw e;}
}
