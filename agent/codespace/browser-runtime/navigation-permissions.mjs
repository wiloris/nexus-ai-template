// A trusted per-browser-session consent controller. CDP supplies the pending
// document request; the owner, not the model or page, resolves the consent.
// This is an application control, never the network security boundary: the
// isolated runtime still requires a controller-owned DNS-checked egress proxy.
import {randomBytes} from 'node:crypto';
import net from 'node:net';
export function publicNavigationOrigin(raw){
 try{const u=new URL(raw);const host=u.hostname;if(u.protocol!=='https:'||u.port||u.username||u.password||net.isIP(host)||!/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)||/\.(?:local|internal|invalid|localhost|test|onion)$/.test(host))return null;return u.origin;}catch{return null;}
}
const same=(a,b)=>a?.owner===b.owner&&a?.thread===b.thread&&a?.session===b.session;
export function createNavigationPermissions({scope,initialOrigin,ttlMs=60000,now=Date.now,onGrant=()=>{},rules=new Map(),mode='review',maxAutoOrigins=16,maxResourceOrigins=64}={}){
 if(!scope||!scope.owner||!scope.thread||!scope.session||!publicNavigationOrigin(initialOrigin)||!['review','auto'].includes(mode)||!Number.isInteger(maxAutoOrigins)||maxAutoOrigins<1||maxAutoOrigins>64||!Number.isInteger(maxResourceOrigins)||maxResourceOrigins<1||maxResourceOrigins>128)throw Error('invalid_navigation_scope');
 scope=Object.freeze({...scope});const initial=publicNavigationOrigin(initialOrigin),sessionGrants=new Set([initial]),denied=new Set(),autoOrigins=new Map(),resourceOrigins=new Map();let pending=null,closed=false;
 const safePending=()=>pending?{id:pending.id,origin:pending.origin,expiresAt:pending.expiresAt}:null;
 const finish=(p,allow)=>{if(pending!==p)return false;pending=null;clearTimeout(p.timer);p.resolve(allow);return true;};
 return {
  // Only the trusted browser adapter calls this on a top-level document request.
  async request(raw){const origin=publicNavigationOrigin(raw);if(closed||!origin||denied.has(origin)||rules.get(origin)==='deny')return false;if(sessionGrants.has(origin)||rules.get(origin)==='allow'){try{const revoke=await onGrant(origin);if(closed||rules.get(origin)==='deny'){if(typeof revoke==='function')await revoke();return false;}return true;}catch{return false;}}
   // Auto mode is for ordinary trusted document-navigation events. Grant only
   // this exact public origin, for this browser session; do not make a wildcard
   // or change persistent rules. The controller's egress still checks DNS and
   // the browser retains its TLS/certificate verification. No secret approval.
   if(mode==='auto'){
    if(autoOrigins.has(origin))return await autoOrigins.get(origin);if(autoOrigins.size>=maxAutoOrigins)return false;
    const job=(async()=>{try{const revoke=await onGrant(origin);if(closed||rules.get(origin)==='deny'){if(typeof revoke==='function')await revoke();return false;}sessionGrants.add(origin);return true;}catch{return false;}})();autoOrigins.set(origin,job);return await job;
   }
   if(pending)return false;
   return new Promise(resolve=>{const p={id:randomBytes(16).toString('hex'),origin,expiresAt:now()+ttlMs,resolve};pending=p;p.timer=setTimeout(()=>finish(p,false),ttlMs);p.timer.unref?.();});
  },
  // Native browser subresources of an admitted page are distinct from a new
  // top-level navigation. Exact public origins only; no persistent permission,
  // no bypass of DNS/private-address fencing or the site's TLS/CORS rules.
  async requestResource(raw){const origin=publicNavigationOrigin(raw);if(closed||!origin||denied.has(origin)||rules.get(origin)==='deny')return false;if(resourceOrigins.has(origin))return await resourceOrigins.get(origin);if(resourceOrigins.size>=maxResourceOrigins)return false;
   const job=(async()=>{try{const revoke=await onGrant(origin);if(closed||denied.has(origin)||rules.get(origin)==='deny'){if(typeof revoke==='function')await revoke();return false;}return true;}catch{return false;}})();resourceOrigins.set(origin,job);return await job;
  },
  pending(actor){return same(actor,scope)&&!closed?safePending():null;},
  async decide(actor,{id,choice}={}){if(!same(actor,scope)||closed||!pending||pending.id!==id||pending.deciding||now()>=pending.expiresAt||!['once','session','always','deny'].includes(choice))return false;
   const p=pending;p.deciding=true;if(choice==='deny'){denied.add(p.origin);return finish(p,false);}if(rules.get(p.origin)==='deny'){return finish(p,false);}
   // The egress broker must grant the exact origin before the paused request is continued.
   let revoke;try{revoke=await onGrant(p.origin);}catch{return finish(p,false);}
   if(pending!==p||closed||now()>=p.expiresAt||rules.get(p.origin)==='deny'){if(typeof revoke==='function')await revoke();finish(p,false);return false;}
   if(choice==='session'||choice==='always')sessionGrants.add(p.origin);if(choice==='always')rules.set(p.origin,'allow');return finish(p,true);
  },
  close(){closed=true;if(pending)finish(pending,false);},
 };
}
// Chromium's native interception is applied to an already-created trusted page
// before any navigation. Popups/other targets require their own guard and parent
// egress remains fail-closed until that guard is bound. Subresources are not
// user prompts; the egress broker grants exact checked public resource origins.
export async function attachDocumentPermissionGuard(page,options={}){
 const cdp=await page.context().newCDPSession(page);
 return await attachDocumentPermissionSession(cdp,options);
}
export async function attachDocumentPermissionSession(cdp,{permissions,continueRequest,failRequest,ownPermissions=true,detach=true,rootFrameId=null}={}){
 let disposed=false;
 const rootFrame=rootFrameId??(await cdp.send('Page.getFrameTree')).frameTree.frame.id;
 const resume=continueRequest??(id=>cdp.send('Fetch.continueRequest',{requestId:id}));const fail=failRequest??(id=>cdp.send('Fetch.failRequest',{requestId:id,errorReason:'BlockedByClient'}));
 let admitted=false;const resourceCache=new Map();let queue=Promise.resolve();
 const resource=async raw=>{const origin=publicNavigationOrigin(raw);if(!origin||!admitted||!permissions.requestResource)return false;if(resourceCache.has(origin))return resourceCache.get(origin);const work=queue.then(()=>permissions.requestResource(origin));queue=work.catch(()=>false);resourceCache.set(origin,work);return work;};
 const listener=async ev=>{try{if(disposed){await fail(ev.requestId);return;}let allowed=false;if(ev.resourceType==='Document'&&ev.frameId===rootFrame){allowed=await permissions.request(ev.request.url);if(allowed)admitted=true;}else if(permissions.requestResource){allowed=await resource(ev.request.url);}else if(ev.frameId!==rootFrame){await resume(ev.requestId,ev);return;}if(disposed||!allowed)await fail(ev.requestId);else await resume(ev.requestId,ev);}catch{try{await fail(ev.requestId);}catch{}}};
 const patterns=[{urlPattern:'*',resourceType:'Document',requestStage:'Request'}];
 // A generic HTTPS pattern is supported across Chromium revisions; some optional
 // Network.ResourceType values are not accepted as Fetch filter enums.
 if(permissions.requestResource)patterns.push({urlPattern:'https://*',requestStage:'Request'});
 cdp.on('Fetch.requestPaused',listener);await cdp.send('Fetch.enable',{patterns});
 return {cdp,async dispose(){disposed=true;if(ownPermissions)permissions.close();cdp.off('Fetch.requestPaused',listener);try{await cdp.send('Fetch.disable');}catch{}if(detach)await cdp.detach().catch(()=>{});}};
}
