// Trusted browser-side human input channel. No model/MCP call receives plaintext.
import {generateKeyPairSync,privateDecrypt,randomBytes,constants} from 'node:crypto';
import http from 'node:http';
import fs from 'node:fs/promises';
import {once} from 'node:events';
import {publicNavigationOrigin} from './navigation-permissions.mjs';
const MAX=300, TTL=120000;
const label=(nonce,origin)=>Buffer.from(`nexus-browser-input-v1|${nonce}|${origin}`,'utf8');
const safeTypes=new Set(['text','email','password','tel','number']);
export function humanInputController(context,{origins,isOriginAllowed=null,now=Date.now,viewerRole=null,viewerResize=null,allowAddressNavigation=false,activeTarget=null,observeTarget=null}={}){
 const allowed=new Set(origins||[]);let pending=null,active=false,busy=false;
 async function clear(){const p=pending;pending=null;await p?.element?.dispose().catch(()=>{});}
 const focusSessions=new WeakMap();
 async function page(){
  const pages=context.pages().filter(p=>!p.isClosed());
  if(pages.length===1)return pages[0];
  if(!allowAddressNavigation||pages.length===0)throw Error('manual_single_tab_required');
  // The actual visible browser tab, not a page-supplied hint or the newest
  // tab index. Use a private isolated world so site scripts cannot spoof focus.
  const states=await Promise.all(pages.map(async p=>{
   let cdp=focusSessions.get(p);
   if(!cdp){cdp=await context.newCDPSession(p);focusSessions.set(p,cdp);}
   const {targetInfo}=await cdp.send('Target.getTargetInfo');
   const {frameTree}=await cdp.send('Page.getFrameTree');
   const {executionContextId}=await cdp.send('Page.createIsolatedWorld',{frameId:frameTree.frame.id,worldName:'nexus_native_tab_focus'});
   const reply=await cdp.send('Runtime.evaluate',{contextId:executionContextId,expression:'({visible:document.visibilityState==="visible",focused:document.hasFocus()})',returnByValue:true});
   const state=reply.result.value;
   if(!state||typeof state.visible!=='boolean'||typeof state.focused!=='boolean')throw Error('manual_active_tab_unconfirmed');
   return {p,targetId:targetInfo.targetId,...state};
  }));
  const focused=states.filter(x=>x.visible&&x.focused),visible=states.filter(x=>x.visible);
  const selected=focused.length===1?focused[0]:focused.length===0&&visible.length===1?visible[0]:null;
  if(selected){observeTarget?.(selected.targetId);return selected.p;}
  // Chromium kiosk can expose multiple visible windows without a unique DOM
  // focus. Only a target explicitly activated by the trusted browser controller
  // may resolve this ambiguity; never guess by page order, title or URL.
  const preferred=activeTarget?.();
  const match=states.filter(x=>x.targetId===preferred&&x.visible);
  if(match.length===1)return match[0].p;
  throw Error('manual_active_tab_unconfirmed');
 }
 async function checkedPage(){const p=await page();const u=new URL(p.url());if(!(allowed.has(u.origin)||isOriginAllowed?.(u.origin)===true)||u.username||u.password)throw Error('manual_origin_not_allowed');return {p,u};}
 async function inspect(){return await inspectPage(await checkedPage());}
 async function inspectPage({p,u}){const fields=p.locator('input[type="password"],input[autocomplete="one-time-code"]');const n=await fields.count();let auth=false;for(let i=0;i<Math.min(n,20);i++)if(await fields.nth(i).isVisible()){auth=true;break;}if(n>20)auth=true;const loginPath=/(?:^|\/)(?:login|sign-in|signin|authenticate|oauth\/authorize)(?:\/|$)/i.test(u.pathname);const googleRejected=u.hostname==='accounts.google.com'&&/^\/(?:v3\/)?signin\/rejected(?:\/|$)/i.test(u.pathname);const oauthErr=u.searchParams.get('error');const oauthRejected=oauthErr==='disallowed_useragent'||oauthErr==='unsupported_browser'||oauthErr==='access_denied';const providerRejection=googleRejected?'google_automated_browser_rejected':(oauthRejected?'oauth_provider_rejected':null);const fixtureSignedIn=u.origin==='http://nexus-qa.invalid'&&u.pathname==='/session/home'&&await p.getByRole('heading',{name:'Signed in fixture',exact:true}).isVisible();const secretPage=/(?:^|\/)(?:keys|api-keys|tokens|credentials|access-tokens|secrets)(?:\/|$)/i.test(u.pathname);return {origin:u.origin,authPage:auth||loginPath||Boolean(providerRejection),secretPage,fixtureSignedIn,...(providerRejection?{providerRejection}:{})};}
 // The native address bar is not a model tool. Only return the safe public
 // display address; OAuth query/fragment parameters never leave this channel.
 async function address(){const current=await checkedPage();const observed=await inspectPage(current);const {p,u}=current;if(p.url()!==u.href)throw Error('manual_page_changed');const displayAddress=observed.authPage||observed.secretPage||u.href.length>2048?u.origin:u.origin+u.pathname;return {displayAddress};}
 async function navigateAddress(raw){
  if(!allowAddressNavigation||typeof raw!=='string'||raw.length>2048||/[\u0000-\u0020\u007f]/.test(raw)||!publicNavigationOrigin(raw))throw Error('manual_invalid_address');
  await clear();const u=new URL(raw);await (await page()).goto(u.href,{waitUntil:'domcontentloaded',timeout:12000});
  // The existing CDP document guard and DNS-fenced egress authorize every
  // origin, including redirects. No new transport or persistent permission.
  const current=await checkedPage();const observed=await inspectPage(current);const {p,u:shown}=current;if(p.url()!==shown.href)throw Error('manual_page_changed');return {...observed,displayAddress:observed.authPage||observed.secretPage||shown.href.length>2048?shown.origin:shown.origin+shown.pathname};
 }
 async function prepare(){await clear();const {p,u}=await checkedPage();const focused=p.locator('input:focus');if(await focused.count()!==1)throw Error('manual_select_field');const element=await focused.elementHandle();if(!element)throw Error('manual_select_field');try{const kind=await element.evaluate(e=>{if(!e.isConnected||e!==document.activeElement||e.disabled||e.readOnly||e.getClientRects().length===0)return null;return e.type;});if(!safeTypes.has(kind))throw Error('manual_select_field');const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:3072});const nonce=randomBytes(16).toString('hex');pending={p,url:p.url(),origin:u.origin,element,kind,privateKey,nonce,expires:now()+TTL};return {origin:u.origin,kind,nonce,expiresAt:pending.expires,publicKey:publicKey.export({format:'der',type:'spki'}).toString('base64')};}catch(e){await element.dispose().catch(()=>{});throw e;}}
 async function submit(body){const challenge=pending;pending=null;if(!challenge)throw Error('manual_input_expired');let plain;try{if(now()>challenge.expires||body.nonce!==challenge.nonce||typeof body.ciphertext!=='string'||!/^[A-Za-z0-9+/]{512}$/.test(body.ciphertext))throw Error('manual_input_expired');const {p,u}=await checkedPage();if(p!==challenge.p||p.url()!==challenge.url||u.origin!==challenge.origin)throw Error('manual_page_changed');const focused=await challenge.element.evaluate((e,kind)=>e.isConnected&&e===document.activeElement&&!e.disabled&&!e.readOnly&&e.type===kind&&e.getClientRects().length>0,challenge.kind);if(!focused)throw Error('manual_field_changed');plain=privateDecrypt({key:challenge.privateKey,padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256',oaepLabel:label(challenge.nonce,challenge.origin)},Buffer.from(body.ciphertext,'base64'));if(!plain.length||plain.length>MAX)throw Error('manual_input_invalid');const value=new TextDecoder('utf-8',{fatal:true}).decode(plain);if(/[\u0000-\u001f\u007f]/.test(value))throw Error('manual_input_invalid');await challenge.element.fill(value,{timeout:5000});return {entered:true};}finally{plain?.fill(0);await challenge.element.dispose().catch(()=>{});}}
 async function resize(body){await clear();const {p}=await checkedPage();const {width,height}=body;if(!Number.isInteger(width)||!Number.isInteger(height)||width<320||width>1280||height<320||height>1920||width*height>1600000)throw Error('manual_invalid_viewport');if(viewerResize)await viewerResize({width,height});else await p.setViewportSize({width,height});return {width,height};}
 async function frame(body){const {p}=await checkedPage();let type=body.frameFormat==='auto'?'png':'jpeg';const scale=body.frameFormat==='auto'?'device':'css';let image=await p.screenshot({type, ...(type==='jpeg'?{quality:90}:{}),scale,timeout:5000});if(image.length>2*1024*1024&&type==='png'){type='jpeg';image=await p.screenshot({type,quality:90,scale,timeout:5000});}if(image.length>2*1024*1024)throw Error('manual_frame_too_large');return {image:image.toString('base64'),mimeType:'image/'+type};}
 return {async request(op,body={}){if(busy)throw Error('manual_busy');busy=true;try{if(op==='inspect')return await inspect();if(op==='takeover'){await clear();const observed=await inspect();if(viewerRole)await viewerRole.take();active=true;return observed;}if(op==='release'){await clear();if(viewerRole)await viewerRole.release();active=false;return {released:true};}if(op==='navigate'){await clear();const u=new URL(body.url);if(!(allowed.has(u.origin)||isOriginAllowed?.(u.origin)===true)||u.username||u.password)throw Error('manual_origin_not_allowed');await (await page()).goto(u.href,{waitUntil:'domcontentloaded',timeout:12000});return await inspect();}if(op==='viewer_resize'||op==='viewer_frame'){if(active)throw Error('manual_control_active');return op==='viewer_resize'?await resize(body):await frame(body);}if(!active)throw Error('manual_control_required');if(op==='address')return await address();if(op==='navigate_address')return await navigateAddress(body.url);if(op==='prepare')return await prepare();if(op==='submit')return await submit(body);if(op==='cancel'){await clear();return {cancelled:true};}if(op==='resize')return await resize(body);if(op==='tap'){await clear();const {p}=await checkedPage();const vp=p.viewportSize();if(!vp||!Number.isFinite(body.x)||!Number.isFinite(body.y)||body.x<0||body.y<0||body.x>=vp.width||body.y>=vp.height)throw Error('manual_invalid_point');await p.mouse.click(body.x,body.y);return await inspect();}if(op==='scroll'){await clear();const {p}=await checkedPage();if(!Number.isInteger(body.delta)||!body.delta||Math.abs(body.delta)>1200)throw Error('manual_invalid_scroll');await p.mouse.wheel(0,body.delta);return await inspect();}if(op==='frame')return await frame(body);if(op==='export'){const state=Buffer.from(JSON.stringify(await context.storageState()));if(state.length>256*1024)throw Error('manual_state_too_large');return {state:state.toString('base64')};}if(op==='import'){await clear();if(typeof body.state!=='string'||body.state.length>350000)throw Error('manual_state_too_large');const state=JSON.parse(Buffer.from(body.state,'base64'));await context.setStorageState(state);return {restored:true};}throw Error('manual_invalid_operation');}finally{busy=false;}}};
}
export async function serveHumanInput(context,{socket,origins,isOriginAllowed=null,viewerRole=null,viewerResize=null,allowAddressNavigation=false,activeTarget=null,observeTarget=null}={}){
 const controller=humanInputController(context,{origins,isOriginAllowed,viewerRole,viewerResize,allowAddressNavigation,activeTarget,observeTarget});const server=http.createServer({maxHeaderSize:4096,requestTimeout:12000},async(req,res)=>{res.setHeader('Cache-Control','no-store');res.setHeader('Content-Type','application/json');try{if(req.method!=='POST'||req.url!=='/human')throw Error('manual_invalid_operation');let size=0,chunks=[];for await(const chunk of req){size+=chunk.length;if(size>360000)throw Error('manual_body_too_large');chunks.push(chunk);}const body=JSON.parse(Buffer.concat(chunks).toString('utf8'));const value=await controller.request(body.op,body);res.end(JSON.stringify({ok:true,...value}));}catch(e){res.statusCode=409;res.end(JSON.stringify({ok:false,error:String(e?.message||'').match(/^manual_[a-z_]+$/)?.[0]||'manual_action_failed'}));}});server.listen(socket);await once(server,'listening');await fs.chmod(socket,0o600);return server;
}
