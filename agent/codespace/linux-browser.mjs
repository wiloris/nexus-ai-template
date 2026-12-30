import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns/promises';
import { once } from 'node:events';
import { constants } from 'node:fs';
import {verifyProfileCloseReceipt} from './browser-runtime/native-profile-close.mjs';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const exec=promisify(execFile);
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import {parseDocument} from 'yaml';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import {serveNavigationPermissionBridge} from './browser-runtime/navigation-permission-bridge.mjs';
import {FIXTURE_ORIGIN,FIXTURE_PROJECTS,createDraftFixtureStore} from './browser-draft-fixture.mjs';
const RUNTIME=fileURLToPath(new URL('./browser-runtime/',import.meta.url));
export const BROWSER_IMAGE='nexus-playwright-mcp:0.0.88';
export const KASM_QA_BROWSER_IMAGE='nexus-kasm-browser:1.5.2-qa';
const HOST='the-internet.herokuapp.com', ID=/^[a-zA-Z0-9._:-]{1,128}$/, HANDLE=/^[a-f0-9]{32}$/;
const blocked=new net.BlockList();
for(const [ip,prefix] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.168.0.0',16],['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',3]]) blocked.addSubnet(ip,prefix,'ipv4');
export const isPublicIPv4=ip=>net.isIPv4(ip)&&!blocked.check(ip,'ipv4');
// Navigation is read-only and scoped to one public site per session. A DNS
// answer containing any private/reserved address is refused before connection.
export function navigationHost(raw){try{const u=new URL(raw);const h=u.hostname;if(u.protocol!=='https:'||u.port||u.username||u.password||u.search||u.hash||u.href.length>2048||net.isIP(h)||!/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(h)||/\.(?:local|internal|invalid|localhost|test|onion)$/.test(h))return null;return h;}catch{return null;}}
function navigationHosts(host){
 const hosts=[host];
 // Documented Google console authentication and static assets, only when
 // navigation starts on the actual official console host. No wider wildcard.
 if(['console.cloud.google.com','play.google.com','search.google.com','console.firebase.google.com'].includes(host))hosts.push('accounts.google.com','www.gstatic.com','ssl.gstatic.com','fonts.gstatic.com');
 return new Set(hosts);
}
export function allowedBrowserUrl(raw,fixture=false,hosts=null){try{const u=new URL(raw);return !u.username&&!u.password&&u.href.length<=2048&&((!fixture&&u.protocol==='https:'&&u.port===''&&(hosts?hosts.has(u.hostname):u.hostname===HOST))||(fixture&&u.origin===FIXTURE_ORIGIN&&!u.search&&!u.hash))?u.href:null;}catch{return null;}}
// Security boundary: isolated network namespace + controller's restricted Unix socket.
// MCP origin filters are only defense in depth; DNS is pinned to checked public IPv4.
export async function createBrowserEgress({lookup=dns.lookup,connect=net.connect,fixture=null,hosts=new Set([HOST])}={}){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nexus-b-egress-'));await fs.chmod(dir,0o700);
 const sockets=new Set();let total=0,closed=false;
 const server=http.createServer({maxHeaderSize:4096,requestTimeout:5000},(req,res)=>{if(fixture){void fixture.handle(req,res).catch(()=>{if(!res.headersSent)res.writeHead(500);res.end();});}else{res.writeHead(403);res.end();}});
 server.on('connection',s=>{sockets.add(s);s.on('close',()=>sockets.delete(s));s.setTimeout(30000,()=>s.destroy());if(sockets.size>32)s.destroy();});
 server.on('connect',async(req,client,head)=>{
  client.on('error',()=>client.destroy());
  const target=req.url?.match(/^([a-z0-9.-]+):443$/)?.[1];
  if(fixture||closed||!target||!hosts.has(target)||head.length>4096){client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');return;}
  try{
   const ips=await lookup(target,{all:true,family:4});const ip=ips.find(x=>isPublicIPv4(x.address))?.address;
   if(!ip||ips.some(x=>!isPublicIPv4(x.address))||closed||client.destroyed)throw Error('egress_refused');
   const upstream=connect({host:ip,port:443,family:4});sockets.add(upstream);upstream.on('close',()=>sockets.delete(upstream));
   upstream.on('error',()=>client.destroy());client.on('close',()=>upstream.destroy());upstream.on('close',()=>client.destroy());upstream.setTimeout(30000,()=>upstream.destroy());
   const count=chunk=>{total+=chunk.length;if(total>32*1024*1024){client.destroy();upstream.destroy();}};client.on('data',count);upstream.on('data',count);
   upstream.once('connect',()=>{if(client.destroyed){upstream.destroy();return;}client.write('HTTP/1.1 200 Connection Established\r\n\r\n');if(head.length)upstream.write(head);client.pipe(upstream);upstream.pipe(client);});
  }catch{client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');}
 });
 server.on('clientError',(_e,s)=>s.destroy());
 try{server.listen(path.join(dir,'proxy.sock'));await once(server,'listening');await fs.chmod(path.join(dir,'proxy.sock'),0o600);}catch(e){await fs.rm(dir,{recursive:true,force:true});throw e;}
 return {dir,async close(){if(closed)return;closed=true;for(const s of sockets)s.destroy();await new Promise(r=>server.close(r));await fs.rm(dir,{recursive:true,force:true});}};
}
const defaultViewport={width:960,height:640};
function validViewport(v){return v&&Object.keys(v).length===2&&Number.isInteger(v.width)&&Number.isInteger(v.height)&&v.width>=320&&v.width<=1280&&v.height>=320&&v.height<=1920&&v.width*v.height<=1600000;}
const validDeviceScale=(n,v)=>typeof n==='number'&&Number.isFinite(n)&&n>=1&&n<=4&&Math.ceil(v.width*n)<=4096&&Math.ceil(v.height*n)<=4096&&Math.ceil(v.width*n)*Math.ceil(v.height*n)<=8000000;
function imageMime(bytes){if(bytes?.length>3&&bytes[0]===255&&bytes[1]===216)return 'image/jpeg';if(bytes?.length>=24&&bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))return 'image/png';return null;}
function frameSize(bytes,mime){
 if(mime==='image/png'&&bytes.subarray(12,16).toString()==='IHDR')return [bytes.readUInt32BE(16),bytes.readUInt32BE(20)];
 if(mime!=='image/jpeg')return null;
 for(let i=2;i+4<bytes.length;){if(bytes[i++]!==255)return null;while(bytes[i]===255)i++;const marker=bytes[i++];if(marker===0xda||marker===0xd9)return null;if(i+2>bytes.length)return null;const length=bytes.readUInt16BE(i);if(length<2||i+length>bytes.length)return null;
  if([0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf].includes(marker)&&length>=7)return [bytes.readUInt16BE(i+5),bytes.readUInt16BE(i+3)];i+=length;
 }return null;
}
function boundedFrame(bytes,mime,s=null){if(!Buffer.isBuffer(bytes)||bytes.length>2*1024*1024||imageMime(bytes)!==mime)return false;
 if(!s&&mime==='image/jpeg')return true; // legacy JPEG contract
 const size=frameSize(bytes,mime);if(!size)return false;const [w,h]=size;
 if(w<=0||h<=0||w>4096||h>4096||w*h>8000000)return false;
 return !s||(Math.abs(w-s.viewport.width*s.deviceScaleFactor)<=1&&Math.abs(h-s.viewport.height*s.deviceScaleFactor)<=1);
}
const safeEnv={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:'/tmp',LANG:'C.UTF-8'};
export function dockerBrowserSpec(dir,name,origins=[`https://${HOST}`],stateDir=null,humanEnabled=false,dynamicNavigation=false,viewport=defaultViewport,deviceScaleFactor=1,liveViewerEnabled=false,profileBinding=null){
 if(profileBinding&&(!liveViewerEnabled||!/^\/dev\/shm\/nexus-native-profile-[A-Za-z0-9]+\/profile$/.test(profileBinding.profile||'')||!/^([a-f0-9]{32})$/.test(profileBinding.nonce||'')))throw Error('unsafe_native_profile_mount');
 if(liveViewerEnabled&&(!dynamicNavigation||!stateDir))throw Error('kasm_live_requires_isolated_dynamic_session');
 if(!validViewport(viewport)||!validDeviceScale(deviceScaleFactor,viewport))throw Error("browser_invalid_viewport");
 if(!/^nexus-browser-[a-f0-9]{24}$/.test(name)||!path.isAbsolute(dir)||/[,\r\n]/.test(dir)||process.getuid()===0||(stateDir!==null&&!/^\/dev\/shm\/nexus-browser-state-[A-Za-z0-9]+$/.test(stateDir)))throw Error('unsafe_browser_runtime');
 return {command:'docker',args:['--host','unix:///var/run/docker.sock','run','--rm','-i','--name',name,'--init','--pull','never','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges:true','--security-opt',`seccomp=${path.join(RUNTIME,'seccomp_profile.json')}`,'--user',`${process.getuid()}:${process.getgid()}`,'--read-only','--pids-limit','256','--memory','1024m','--cpus','1','--shm-size','256m','--tmpfs','/tmp:rw,nosuid,nodev,size=256m','--mount',`type=bind,source=${dir},target=/egress,readonly`,'--env',`NEXUS_BROWSER_ORIGINS=${origins.join(';')}`,'--env',`NEXUS_BROWSER_VIEWPORT=${viewport.width}x${viewport.height}`,'--env',`NEXUS_BROWSER_DEVICE_SCALE=${deviceScaleFactor}`,...(dynamicNavigation?['--env','NEXUS_BROWSER_DYNAMIC_NAVIGATION_QA=1']:[]),...(liveViewerEnabled?['--env','NEXUS_BROWSER_LIVE_QA=1']:[]),...(stateDir?['--mount',`type=bind,source=${stateDir},target=/session`,'--env','NEXUS_BROWSER_STATE=1',...(humanEnabled?['--env','NEXUS_BROWSER_HUMAN=1']:[])]:[]),...(profileBinding?['--mount',`type=bind,source=${profileBinding.profile},target=/native-profile`,'--env',`NEXUS_BROWSER_NATIVE_PROFILE_CLOSE_NONCE=${profileBinding.nonce}`]:[]),(liveViewerEnabled?KASM_QA_BROWSER_IMAGE:BROWSER_IMAGE)],env:safeEnv,...(profileBinding?{async stopGracefully(){await exec('docker',['--host','unix:///var/run/docker.sock','stop','--time','15',name],{env:safeEnv,timeout:20000});}}:{}),cleanup:async()=>{try{await exec("docker",["--host","unix:///var/run/docker.sock","rm","-f",name],{env:safeEnv,timeout:5000});}catch{try{await exec("docker",["--host","unix:///var/run/docker.sock","inspect",name],{env:safeEnv,timeout:5000});throw Error("browser_cleanup_unconfirmed");}catch(e){if(e.message==="browser_cleanup_unconfirmed"||e.code!==1||!/(No such object|No such container)/i.test(String(e.stderr)))throw e;}}}};
}
// QA-only local proof using the same networkless namespace and socket protocol.
// Production never selects this from model input/environment; caller explicitly injects test launcher.
export function localBrowserSpec(dir,browserRoot,stateDir=null,humanEnabled=false,dynamicNavigation=false,origins=[`https://${HOST}`],executablePath=null){
 const executable=executablePath??path.join(browserRoot,'chromium-1259/chrome-linux64/chrome');if(!path.isAbsolute(executable)||!executable.startsWith(browserRoot+path.sep))throw Error('unsafe_qa_browser_executable');
 return {command:'/usr/bin/bwrap',args:['--unshare-all','--die-with-parent','--new-session','--clearenv','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--ro-bind','/etc/ssl/certs','/etc/ssl/certs','--ro-bind','/etc/fonts','/etc/fonts','--dev','/dev','--proc','/proc','--tmpfs','/tmp','--ro-bind',path.dirname(process.execPath),'/node','--ro-bind',RUNTIME,'/runtime','--ro-bind',browserRoot,'/browser','--ro-bind',dir,'/egress',...(stateDir?['--bind',stateDir,'/session','--setenv','NEXUS_BROWSER_STATE','1',...(humanEnabled?['--setenv','NEXUS_BROWSER_HUMAN','1']:[])]:[]),...(dynamicNavigation?['--setenv','NEXUS_BROWSER_DYNAMIC_NAVIGATION_QA','1']:[]),'--setenv','NEXUS_BROWSER_ORIGINS',origins.join(';'),'--setenv','HOME','/tmp','--setenv','PATH','/usr/bin:/bin','--setenv','PLAYWRIGHT_BROWSERS_PATH','/browser','--chdir','/tmp','/node/node','/runtime/bridge.mjs',executable.replace(browserRoot,'/browser')],env:safeEnv};
}
export async function createMcpBrowser({launcher=dockerBrowserSpec,egressFactory=createBrowserEgress,fixture=null,hosts=new Set([HOST]),stateEnabled=false,humanEnabled=false,navigationConsent=null,diagnosticSink=null,viewport=defaultViewport,deviceScaleFactor=1,liveViewerEnabled=false,nativeProfile=null}={}){
 if(nativeProfile&&(!liveViewerEnabled||!navigationConsent||nativeProfile.owner!==navigationConsent.scope?.owner||launcher!==dockerBrowserSpec))throw Error('native_profile_scope_invalid');
 if(liveViewerEnabled&&(!navigationConsent||fixture))throw Error('kasm_live_requires_isolated_dynamic_session');
 const egress=await egressFactory({fixture,hosts});let client,transport,spec,stateDir,consent,profileLease,profileBinding;try{
  if(navigationConsent)consent=await serveNavigationPermissionBridge({socket:path.join(egress.dir,'consent.sock'),scope:navigationConsent.scope,initialOrigin:navigationConsent.origin,hosts,allowRequest:navigationConsent.allowRequest,mode:navigationConsent.mode??"auto"});
  if(stateEnabled||navigationConsent){try{if((await fs.statfs('/dev/shm')).type!==0x01021994)throw Error('state_requires_tmpfs');stateDir=await fs.mkdtemp('/dev/shm/nexus-browser-state-');await fs.chmod(stateDir,0o700);}catch{if(stateDir)await fs.rm(stateDir,{recursive:true,force:true});stateDir=null;}}
  if(navigationConsent&&!stateDir)throw Error('dynamic_navigation_requires_private_state');
  if(nativeProfile){profileLease=await nativeProfile.vault.checkout(nativeProfile.owner);profileBinding={profile:profileLease.profile,nonce:crypto.randomBytes(16).toString('hex')};}
  spec=launcher(egress.dir,`nexus-browser-${crypto.randomBytes(12).toString('hex')}`,fixture?[FIXTURE_ORIGIN]:[...hosts].map(h=>`https://${h}`),stateDir,humanEnabled&&Boolean(stateDir),Boolean(consent),viewport,deviceScaleFactor,liveViewerEnabled,profileBinding);
  const {cleanup:_cleanup,stopGracefully:_stopGracefully,...spawnSpec}=spec;transport=new StdioClientTransport({...spawnSpec,stderr:'pipe'});transport.stderr?.on('data',data=>{if(typeof diagnosticSink==='function')diagnosticSink(String(data));});
  client=new Client({name:'nexus-linux-browser',version:'1.0.0'});
  // A resumed Codespace must page in Chromium and the browser MCP server.
  // The ten-second handshake was too short on cold starts; stay bounded below the client deadline.
  await client.connect(transport,{timeout:30000});
  const tools=await client.listTools({}, {timeout:5000});
  const offered=new Map(tools.tools.map(t=>[t.name,t.inputSchema]));
  for(const name of ['browser_navigate','browser_snapshot','browser_click','browser_take_screenshot','browser_close'])if(!offered.has(name))throw Error('mcp_tool_missing');
  const allowed=new Set(['browser_navigate','browser_snapshot','browser_click','browser_take_screenshot','browser_close','browser_mouse_click_xy','browser_resize','browser_mouse_wheel','browser_type','browser_press_key','browser_find','browser_tabs','browser_wait_for']);
  const humanSocket=stateDir&&(humanEnabled||navigationConsent)?path.join(stateDir,'human.sock'):null;
  async function human(op,args={}){if(!humanSocket)throw Error('manual_channel_unavailable');return await new Promise((resolve,reject)=>{const body=JSON.stringify({...args,op});const req=http.request({socketPath:humanSocket,path:'/human',method:'POST',headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)},timeout:18000},res=>{let chunks=[],size=0;res.on('data',data=>{size+=data.length;if(size>3*1024*1024){res.destroy();reject(Error('manual_response_too_large'));}else chunks.push(data);});res.on('error',()=>reject(Error('manual_channel_unavailable')));res.on('end',()=>{try{const result=JSON.parse(Buffer.concat(chunks));if(res.statusCode!==200||result.ok!==true)throw Error('manual_action_failed');resolve(result);}catch{reject(Error('manual_action_failed'));}});});req.on('timeout',()=>req.destroy());req.on('error',()=>reject(Error('manual_channel_unavailable')));req.end(body);});}
  const stateFile=stateDir&&offered.has('browser_storage_state')&&offered.has('browser_set_storage_state')?path.join(stateDir,'state.json'):null;
  async function storageCall(name){if(!stateFile||!offered.has(name))throw Error('browser_session_storage_unavailable');const r=await client.callTool({name,arguments:{filename:'/session/state.json'}},undefined,{timeout:10000});if(r.isError)throw Error('browser_session_storage_failed');}
  return {offered,...(profileLease?{profilePersistence:{restored:profileLease.restored,async forget(){await profileLease.forgetSaved();}}}:{}),...(liveViewerEnabled?{liveViewer:{socketPath:path.join(stateDir,'kasm-viewer.sock'),async identity(){const filename=path.join(stateDir,'kasm-viewer-auth.json');const h=await fs.open(filename,constants.O_RDONLY|constants.O_NOFOLLOW);try{const st=await h.stat();if(!st.isFile()||st.size>1024||(st.mode&0o077)!==0||st.uid!==process.getuid())throw Error('kasm_viewer_identity_invalid');return JSON.parse(await h.readFile('utf8'));}finally{await h.close();}}}}:{}),...(consent?{navigationPermission:{pending:()=>consent.pending(navigationConsent.scope),decide:decision=>consent.decide(navigationConsent.scope,decision)}}:{}), ...(humanSocket?{human}:{}), ...(stateFile?{async exportState(){if(humanSocket){const r=await human('export');return Buffer.from(r.state,'base64');}try{await storageCall('browser_storage_state');const h=await fs.open(stateFile,constants.O_RDONLY|constants.O_NOFOLLOW);try{const st=await h.stat();if(!st.isFile()||st.size>256*1024)throw Error('browser_state_too_large');return await h.readFile();}finally{await h.close();}}finally{await fs.rm(stateFile,{force:true});}},async importState(data){if(!Buffer.isBuffer(data)||data.length>256*1024)throw Error('browser_state_too_large');if(humanSocket){await human('import',{state:data.toString('base64')});return;}try{await fs.writeFile(stateFile,data,{mode:0o600,flag:'wx'});await storageCall('browser_set_storage_state');}finally{await fs.rm(stateFile,{force:true});}}}:{}), async call(name,args={}){if(!allowed.has(name)||!offered.has(name))throw Error('mcp_tool_refused');const r=await client.callTool({name,arguments:args},undefined,{timeout:18000});if(r.isError)throw Error('browser_action_failed');return r.content;},async close({persistProfile=false}={}){
 if(profileLease){
  // Stop the isolated runtime, then prove it is gone before reading its receipt.
  // Failed clean stop may only discard the new plaintext stage, never replace
  // the previous encrypted profile. Failed container cleanup keeps the lease.
  try{await spec.stopGracefully?.();}catch{}try{await client.close();}catch{}
  try{await spec.cleanup?.();const flushed=await verifyProfileCloseReceipt(stateDir,profileBinding.nonce);
   if(persistProfile){if(!flushed){await profileLease.discardClosed();throw Error('native_profile_flush_unconfirmed');}try{await profileLease.commitClosed();}catch(e){await profileLease.discardClosed();throw e;}}
   else await profileLease.discardClosed();
  }finally{if(stateDir)await fs.rm(stateDir,{recursive:true,force:true});await consent?.close();await egress.close();}
 }else{try{await client.close();}finally{try{await spec.cleanup?.();}finally{if(stateDir)await fs.rm(stateDir,{recursive:true,force:true});await consent?.close();await egress.close();}}}
 }};
 }catch(e){try{await transport?.close();}catch{}let cleaned=true;try{await spec?.cleanup?.();}catch{cleaned=false;}if(profileLease&&cleaned)await profileLease.discardClosed();if(stateDir)await fs.rm(stateDir,{recursive:true,force:true});await consent?.close();await egress.close();throw e;}
}
function snapshot(content){return content.filter(c=>c.type==='text'&&typeof c.text==='string').map(c=>c.text).join('\n').slice(0,24000);}
// Current Playwright MCP supplies accessibility refs; select exact unique role/name.
function matchingRefs(text,role,name){
 // Only the explicit snapshot YAML section, not console text or generated code.
 const yaml=text.match(/(?:^|\n)### Snapshot(?: r\d+)?\n```yaml\n([\s\S]*?)\n```(?:\n|$)/)?.[1];
 if(!yaml||yaml.length>24000)return [];
 const doc=parseDocument(yaml,{schema:'failsafe',uniqueKeys:true});if(doc.errors.length)return [];
 let data;try{data=doc.toJS({mapAsMap:true,maxAliasCount:0});}catch{return [];}
 const matches=[];let nodes=0;
 function inspect(header){if(typeof header!=='string')return;const m=header.match(/^(\w+) "([^"\r\n]+)"(?: \[[^\]]+\])*? \[ref=([a-zA-Z0-9]+)\](?: \[[^\]]+\])*$/);if(m&&m[1]===role&&m[2]===name)matches.push(m[3]);}
 function visit(node,depth){if(++nodes>2048||depth>32)return; if(Array.isArray(node)){for(const value of node){if(typeof value==='string')inspect(value);else visit(value,depth+1);}}else if(node instanceof Map){for(const [key,value] of node){inspect(key);if(!String(key).startsWith('/')&&key!=='text')visit(value,depth+1);}}}
 visit(data,0);return nodes<=2048?matches:[];
}
// Native Playwright references from actual current snapshot, including unlabeled controls.
export function observedActions(text){
 const yaml=text.match(/(?:^|\n)### Snapshot(?: r\d+)?\n```yaml\n([\s\S]*?)\n```(?:\n|$)/)?.[1];if(!yaml||yaml.length>24000)return [];
 const doc=parseDocument(yaml,{schema:'failsafe',uniqueKeys:true});if(doc.errors.length)return [];
 let data;try{data=doc.toJS({mapAsMap:true,maxAliasCount:0});}catch{return [];}
 const results=[];let nodes=0;const roles=new Set(['link','button','checkbox','radio','tab','menuitem','textbox','searchbox','combobox','option']);
 function inspect(header){if(typeof header!=='string')return;const m=header.match(/^(\w+)(?: "([^"\r\n]*)")?(?: \[[^\]]+\])*? \[ref=((?:f\d+)?e\d+)\](?: \[[^\]]+\])*$/);if(m&&roles.has(m[1]))results.push({role:m[1],name:(m[2]||'').slice(0,200),ref:m[3],checked:/\[checked\]/.test(header)});}
 function visit(node,depth){if(++nodes>2048||depth>32)return;if(Array.isArray(node)){for(const value of node){if(typeof value==='string')inspect(value);else visit(value,depth+1);}}else if(node instanceof Map){for(const [key,value] of node){inspect(key);if(!String(key).startsWith('/')&&key!=='text')visit(value,depth+1);}}}
 visit(data,0);if(nodes>2048)return [];const counts=new Map();for(const a of results)counts.set(a.ref,(counts.get(a.ref)||0)+1);return results.filter(a=>counts.get(a.ref)===1).slice(0,200);
}
function verifiedAction(s,body,roles){if(typeof body.ref!=='string'||! /^(?:f\d+)?e\d{1,8}$/.test(body.ref))return null;const found=observedActions(s.last).filter(a=>a.ref===body.ref&&roles.includes(a.role)&&(!body.role||body.role===a.role));return found.length===1?found[0]:null;}
function publicTabs(content,s){const rows=[];for(const item of content||[]){if(item.type!=='text'||typeof item.text!=='string')continue;for(const line of item.text.split('\n')){const m=line.match(/^\s*-\s*(\d+):\s*(?:\(current\)\s*)?\[([^\]]*)\]\((https?:\/\/[^\s)]+)\)\s*$/);if(!m||!allowedBrowserUrl(m[3],Boolean(s.fixture),s.hosts))continue;const u=new URL(m[3]);rows.push({index:Number(m[1]),title:m[2].slice(0,160),url:u.origin+u.pathname,current:line.includes('(current)')});}}return rows.slice(0,16);}
export function exactRef(text,role,name){const refs=matchingRefs(text,role,name);return refs.length===1?refs[0]:null;}
// A public link is a navigation target, not a Playwright click (no JS actions or form submit).
export function publicReadLink(text,name,page,origin,{allowCrossOrigin=false}={}){
 if(typeof name!=='string'||name.length<1||name.length>200)return null;
 const yaml=text.match(/(?:^|\n)### Snapshot(?: r\d+)?\n```yaml\n([\s\S]*?)\n```(?:\n|$)/)?.[1];if(!yaml||yaml.length>24000)return null;
 const doc=parseDocument(yaml,{schema:'failsafe',uniqueKeys:true});if(doc.errors.length)return null;
 let data;try{data=doc.toJS({mapAsMap:true,maxAliasCount:0});}catch{return null;}
 const matches=[];let nodes=0;
 function visit(node,depth){if(++nodes>2048||depth>32)return;if(Array.isArray(node)){for(const value of node)visit(value,depth+1);}else if(node instanceof Map){for(const [key,value] of node){
  const m=typeof key==='string'&&key.match(/^link "([^"\r\n]+)"(?: \[[^\]]+\])*? \[ref=([a-zA-Z0-9]+)\](?: \[[^\]]+\])*$/);
  if(m&&m[1]===name){const urls=Array.isArray(value)?value.flatMap(x=>x instanceof Map&&x.has('/url')?[x.get('/url')]:[]):[];matches.push(urls.length===1?urls[0]:null);}
  if(!String(key).startsWith('/')&&key!=='text')visit(value,depth+1);
 }}}
 visit(data,0);if(nodes>2048||!matches.length||matches.some(v=>typeof v!=='string'))return null;
 try{const targets=matches.map(v=>new URL(v,page));if(targets.some(u=>(!allowCrossOrigin&&u.origin!==origin)||!navigationHost(u.href)||u.pathname.split('/').some(seg=>/^(?:login|log-in|logout|log-out|signin|sign-in|signout|sign-out|signup|sign-up|register|authorize|oauth|delete|remove|revoke|billing|settings|account|keys)$/i.test(decodeURIComponent(seg)))))return null;const distinct=[...new Set(targets.map(u=>u.href))];return distinct.length===1?distinct[0]:null;}catch{return null;}
}
export function createLinuxBrowserService({factory=createMcpBrowser,now=Date.now,leaseMs=120000,idleMs=35000,sessionVault=null,nativeProfileVault=null,secureAuthEnabled=false,manualLeaseMs=600000,navigationPermissionsEnabled=false,liveViewerEnabled=false,productMode=false}={}){
 let current=null,busy=false,closed=false,closing=null,cleanupFailed=false;
 const fixtures=createDraftFixtureStore();
 const failure=(status,error)=>({status,body:{error}});
 function rearm(s,opening=false){clearTimeout(s.timer);s.timer=setTimeout(()=>{if(current===s)void closeSession(s);},Math.max(1,Math.min(s.expiry-now(),opening?90000:s.browser?.liveViewer?(s.manual?manualLeaseMs:leaseMs):idleMs)));s.timer.unref?.();}
 function closeSession(s){
  if(s.closePromise)return s.closePromise;
  if(current===s)current=null;clearTimeout(s.timer);
  // Closing an opening browser must wait for the exact factory, then dispose it once.
  // Until disposal settles no replacement may be admitted in this service.
  const pending=(async()=>{let b;try{b=s.browser??(s.opening?await s.opening:null);}catch{return true;}try{let persistProfile=Boolean(s.profileOptIn&&!s.authPending);
   // Native manual input is outside MCP. Recheck the actual page before
   // checkpointing; a fresh sign-in/secret challenge or unconfirmed page
   // cannot overwrite a previously authorized profile.
   if(persistProfile&&b?.profilePersistence){try{const p=await b.human('inspect');persistProfile=!p.authPage&&!p.secretPage&&!b.navigationPermission?.pending();}catch{persistProfile=false;}}
   await b?.close({persistProfile});return true;}catch{return false;}})();
  s.closePromise=pending;closing=pending;
  void pending.then(ok=>{if(!ok)cleanupFailed=true;if(closing===pending)closing=null;});
  return pending;
 }
 const liveMetadata=s=>({...s.browser?.liveViewer&&s.liveId?{liveViewerId:s.liveId}:{},...s.browser?.profilePersistence?{nativeProfile:true,profileRemembered:Boolean(s.profileOptIn)}:{},...(s.providerRejection?{providerRejection:s.providerRejection}:{})});
 function reply(s,content){const text=snapshot(content);s.last=text;const url=text.match(/(?:^|\n)- Page URL:\s*(\S+)/)?.[1];const title=text.match(/(?:Page Title|Title):\s*([^\n]+)/i)?.[1]||'Linux Chromium';if(!allowedBrowserUrl(url,Boolean(s.fixture),s.hosts))throw Error('browser_host_not_allowed');s.url=url;const shownUrl=s.navigation?new URL(url).origin+new URL(url).pathname:url;const shownText=s.navigation?text.replace(url,shownUrl):text;return {status:200,body:{...liveMetadata(s),handle:s.handle,provider:'linux',expiresAt:s.expiry,deviceScaleFactor:s.deviceScaleFactor,title:title.slice(0,256),url:shownUrl,snapshot:shownText.slice(0,12000),actions:observedActions(text).filter(a=>!s.navigation||a.role==='link').slice(0,80),untrustedPageData:true,mode:s.manual?'manual':'agent',sessionStorage:Boolean(s.browser?.profilePersistence||sessionVault&&!s.browser?.navigationPermission&&s.browser?.exportState&&s.browser?.importState),secureInput:Boolean(s.browser?.human)&&!s.browser?.navigationPermission,...(s.fixture?{fixtureReference:s.fixture.observedReference(text)}:{})}};}
 const manualReply=(s,extra={})=>({status:200,body:{...liveMetadata(s),handle:s.handle,mode:s.manual?'manual':'agent',title:'Linux Chromium',deviceScaleFactor:s.deviceScaleFactor,sessionStorage:Boolean(s.browser?.profilePersistence||sessionVault&&!s.browser?.navigationPermission&&s.browser?.exportState&&s.browser?.importState),secureInput:Boolean(s.browser?.human)&&!s.browser?.navigationPermission,expiresAt:s.expiry,...(s.browser?.navigationPermission?.pending()?{permissionRequest:s.browser.navigationPermission.pending()}:{}),...extra}});
 async function handoff(s){if(s.browser?.human)await s.browser.human('takeover');s.manual=true;if(s.browser?.human)s.expiry=now()+manualLeaseMs;rearm(s);}
 function authHandoffReply(s){const msg=s.providerRejection==='google_automated_browser_rejected'?'Google официально отклонил вход в управляемом облачном браузере (ограничение провайдера). Используйте другой способ входа (например, email или GitHub) или закройте сессию.':s.providerRejection?'Провайдер авторизации отклонил вход в облачном браузере. Используйте альтернативный способ входа или закройте сессию.':'Пользователь должен самостоятельно завершить вход в защищённом браузере. Агент ждёт возвращения управления.';return {status:200,body:{...manualReply(s).body,provider:'linux',url:s.authOrigin,title:s.providerRejection?'Вход отклонён провайдером':'Требуется вход',snapshot:msg,untrustedPageData:true}};}
 async function maybeAuthHandoff(s){if(!s.browser?.human)return null;const p=await s.browser.human('inspect');if(!p.authPage&&!p.secretPage&&!p.providerRejection)return null;s.authPending=true;s.authOrigin=p.origin;s.providerRejection=p.providerRejection??null;await handoff(s);return authHandoffReply(s);}
 return {liveAccess(owner,id){const s=current;if(closed||!s||s.owner!==owner||!HANDLE.test(id||'')||s.liveId!==id||s.expiry<=now()||!s.browser?.liveViewer)return null;return s.browser.liveViewer;},
 // Only the authenticated native viewer ticket health check renews the active
 // manual lease. Assets, WebSockets, and agent views cannot extend it.
 renewLiveViewer(owner,id){const s=current;const t=now();if(closed||!s||s.owner!==owner||!HANDLE.test(id||'')||s.liveId!==id||s.expiry<=t||!s.browser?.liveViewer)return null;if(s.manual){s.expiry=t+manualLeaseMs;rearm(s);}return {sessionExpiresAt:s.expiry};},async close(){closed=true;if(current)return closeSession(current);if(closing)return closing;return !cleanupFailed;},async handle(userId,op,body){
  if(closed)return failure(503,'browser_service_shutting_down');
  if(cleanupFailed)return failure(503,'browser_cleanup_unconfirmed');
  if(!Number.isSafeInteger(userId)||userId<=0||!ID.test(body?.thread||''))return failure(400,'invalid_browser_request');
  if(productMode&&(op==='fixture_status'||op==='fixture_release'))return failure(404,'fixture_unavailable');
  if(productMode&&op==='open'&&(!liveViewerEnabled||body.navigation!==true||body.requireLiveViewer!==true||body.fixture===true))return failure(503,'linux_browser_live_required');
  if(op==='open'&&body.requireLiveViewer===true&&(!liveViewerEnabled||body.navigation!==true||body.fixture===true))return failure(503,'linux_browser_agent_update_required');
  if(op==='fixture_status')return {status:200,body:{records:fixtures.status(userId)}};
  if(op==='fixture_release')return fixtures.release(userId,body.thread)?{status:200,body:{released:true}}:failure(404,'fixture_draft_not_found');
  // Control-plane permission operations can run while an intercepted navigation
  // is paused. They are never exposed in the agent tool list.
  if(op==='manual_permission_status'||op==='manual_permission_decide'){
   const s=current;if(!s||s.owner!==userId||s.thread!==body.thread||s.handle!==body.handle||s.expiry<=now()||!s.manual||!s.browser?.navigationPermission)return failure(404,'browser_session_not_found');
   if(op==='manual_permission_decide'){if(!['once','session','deny'].includes(body.choice)||typeof body.id!=='string')return failure(422,'browser_invalid_permission');if(!await s.browser.navigationPermission.decide({id:body.id,choice:body.choice}))return failure(409,'browser_permission_expired');}
   rearm(s);return manualReply(s);
  }
  if(busy||closing){
   // Only the exact authenticated task and original request may join an in-flight open.
   // A timed-out private-port response must not start a second browser or lose the first handle.
   const pending=current;
   if(op==='open'&&body.navigateExisting!==true&&pending?.openReply&&pending.owner===userId&&pending.thread===body.thread&&pending.requestInput===body.url&&pending.fixtureRequested===(body.fixture===true)&&pending.navigation===(body.navigation===true))return await pending.openReply;
   return failure(409,'browser_busy');
  }busy=true;
  try{
   if(current&&current.expiry<=now()&&!await closeSession(current))return failure(503,'browser_cleanup_unconfirmed');
   if(closed)return failure(503,'browser_service_shutting_down');
   if(op==='open'&&body.navigateExisting===true){
    // Explicit in-session navigation for the already authorized disposable public QA host.
    // Initial open/retry semantics and owner/task fences remain unchanged.
    const s=current;if(!s||s.owner!==userId||s.thread!==body.thread||s.handle!==body.handle||!s.browser)return failure(404,'browser_session_not_found');
    if(s.manual||s.fixture||s.navigation)return failure(403,'navigation_read_only');
    const url=allowedBrowserUrl(body.url,false,new Set([HOST]));if(!url||new URL(url).search||new URL(url).hash)return failure(403,'browser_host_not_allowed');
    await s.browser.call('browser_navigate',{url});const content=await s.browser.call('browser_snapshot');if(current!==s)return failure(410,'browser_expired');rearm(s);return reply(s,content);
   }
   if(op==='open'){
    const fixture=body.fixture===true,navigation=body.navigation===true;const host=navigation?navigationHost(body.url):null;const hosts=host?navigationHosts(host):null;const url=allowedBrowserUrl(body.url,fixture,hosts);if(!url||(fixture&&new URL(url).pathname!=='/')||(navigation&&(!host||fixture)))return failure(403,'browser_host_not_allowed');
    if(current){const existing=current;if(existing.owner!==userId||existing.thread!==body.thread||existing.requestInput!==body.url||existing.fixtureRequested!==fixture||existing.navigation!==navigation||!existing.browser)return failure(409,'browser_already_open');if(existing.manual){if(!existing.authPending||!existing.authOrigin)return failure(409,'browser_already_open');return authHandoffReply(existing);}rearm(existing);const content=await existing.browser.call('browser_snapshot');if(current!==existing)return failure(410,'browser_expired');return reply(existing,content);}
    const viewport=body.viewport===undefined?defaultViewport:body.viewport;
    const deviceScaleFactor=body.deviceScaleFactor===undefined?1:body.deviceScaleFactor;
    if(!validViewport(viewport)||!validDeviceScale(deviceScaleFactor,viewport))return failure(422,'browser_invalid_viewport');
    const s={owner:userId,thread:body.thread,handle:crypto.randomBytes(16).toString('hex'),liveId:liveViewerEnabled&&navigation&&!fixture?crypto.randomBytes(16).toString('hex'):null,expiry:now()+leaseMs,url,requestInput:body.url,fixtureRequested:fixture,manual:false,browser:null,last:'',fixture:fixture?fixtures.create(userId,body.thread):null,navigation,hosts,viewport:{...viewport},deviceScaleFactor,storageOrigin:new URL(url).origin};current=s;rearm(s,true);
    s.openReply=(async()=>{try{s.opening=Promise.resolve().then(async()=>factory({liveViewerEnabled:Boolean(s.liveId),nativeProfile:nativeProfileVault&&s.liveId?{vault:nativeProfileVault,owner:s.owner}:null,viewport:s.viewport,deviceScaleFactor:s.deviceScaleFactor,fixture:s.fixture,hosts:s.hosts??new Set([HOST]),stateEnabled:Boolean(sessionVault)&&(!sessionVault.available||await sessionVault.available()),humanEnabled:secureAuthEnabled&&Boolean(s.fixture),navigationConsent:navigationPermissionsEnabled&&s.navigation?{scope:{owner:s.owner,thread:s.thread,session:s.handle},origin:s.storageOrigin,mode:"auto",allowRequest:()=>current===s&&s.expiry>now()}:null}));s.browser=await s.opening;s.profileOptIn=s.browser?.profilePersistence?.restored===true;if(current!==s){await closeSession(s);return failure(410,'browser_expired');}if(s.browser.human)await s.browser.human('navigate',{url});else await s.browser.call('browser_navigate',{url});const auth=await maybeAuthHandoff(s);if(auth)return auth;const content=await s.browser.call('browser_snapshot');if(current!==s)return failure(410,'browser_expired');rearm(s);return reply(s,content);}catch{await closeSession(s);return failure(503,'linux_browser_unavailable');}})();
    try{return await s.openReply;}finally{s.openReply=null;}
   }
   const s=current;if(!s||s.owner!==userId||s.thread!==body.thread||!HANDLE.test(body.handle||'')||s.handle!==body.handle)return failure(404,'browser_session_not_found');
   rearm(s);
   if(op==='takeover'){if(!s.manual)await handoff(s);return manualReply(s);}if(op==='resume'){if(!s.manual)return failure(409,'browser_not_manual');if(s.browser.navigationPermission?.pending())return failure(409,'browser_permission_pending');if(s.browser.navigationPermission&&!s.browser.human)return failure(409,'browser_secure_resume_unavailable');if(s.browser.human){const p=await s.browser.human('inspect');if(p.providerRejection){s.providerRejection=p.providerRejection;return {status:409,body:{error:'provider_auth_rejected',providerRejection:p.providerRejection}};}if(p.authPage||p.secretPage||((s.authPending||!s.browser.navigationPermission)&&p.origin!==s.storageOrigin)||(s.authPending&&s.fixture&&p.fixtureSignedIn!==true))return failure(409,'manual_signin_incomplete');s.providerRejection=null;if(s.authPending){if(!s.browser.navigationPermission){if(!sessionVault||!s.browser.exportState)return failure(503,'browser_session_storage_unavailable');try{await sessionVault.save(userId,s.storageOrigin,await s.browser.exportState());}catch{return failure(503,'browser_session_storage_failed');}}else if(s.browser.profilePersistence&&body.rememberProfile===true){s.profileOptIn=true;}s.authPending=false;}else if(s.browser.profilePersistence&&body.rememberProfile===true){s.profileOptIn=true;}await s.browser.human('release');s.expiry=now()+leaseMs;}s.manual=false;s.last='';rearm(s);return manualReply(s);}
   if(op==='close'||op==='manual_close'){if(s.manual!== (op==='manual_close'))return failure(409,'browser_waiting_for_user');if(!await closeSession(s))return failure(502,"browser_close_unconfirmed");return {status:200,body:{closed:true}};}
   if(op==='screenshot'){
    const hiDpi=body.frameFormat==='auto';
    if(s.browser.human&&(s.manual||hiDpi)){try{const r=await s.browser.human(s.manual?'frame':'viewer_frame',hiDpi?{frameFormat:'auto'}:{});const bytes=Buffer.from(r.image,'base64');const mimeType=r.mimeType??'image/jpeg';if(!boundedFrame(bytes,mimeType,hiDpi?s:null)||(!hiDpi&&mimeType!=='image/jpeg'))return failure(502,'invalid_frame');rearm(s);return {status:200,image:bytes,mimeType};}catch{return failure(502,'invalid_frame');}}
    let bytes=null,mimeType=null;
    for(const type of hiDpi?['png','jpeg']:['jpeg']){
     let content;try{content=await s.browser.call('browser_take_screenshot',{type,scale:hiDpi?'device':'css'});}catch{continue;}
     if(current!==s)return failure(410,'browser_expired');
     const image=content.find(c=>c.type==='image'&&c.mimeType==='image/'+type);
     if(!image||typeof image.data!=='string'||image.data.length>Math.ceil(2*1024*1024/3)*4)continue;
     const candidate=Buffer.from(image.data,'base64');if(boundedFrame(candidate,image.mimeType,hiDpi?s:null)){bytes=candidate;mimeType=image.mimeType;break;}
    }
    if(!bytes)return failure(502,'invalid_frame');rearm(s);return {status:200,image:bytes,mimeType};
   }
   if(op==='viewer_resize'){
    if(s.manual||s.browser.navigationPermission?.pending()||s.manualAction)return failure(409,'browser_waiting_for_user');
    const viewport={width:body.width,height:body.height};
    if(!validViewport(viewport)||!validDeviceScale(s.deviceScaleFactor,viewport))return failure(422,'browser_invalid_viewport');
    if(!s.browser.human&&!s.browser.offered.has('browser_resize'))return failure(503,'browser_resize_unavailable');
    try{if(s.browser.human)await s.browser.human('viewer_resize',viewport);else await s.browser.call('browser_resize',viewport);}catch{s.last='';return failure(422,'browser_resize_unconfirmed');}
    if(current!==s)return failure(410,'browser_expired');
    s.viewport=viewport;s.last='';rearm(s);
    // Previous mobile/desktop DOM references cannot be used after reflow.
    return manualReply(s,{viewport:s.viewport});
   }
   if(s.manual){
    // Native UI only: actor, task, handle and manual ownership have already
    // been checked; errors must never tear down a working browser.
    if(op==='manual_address'||op==='manual_navigate'){
     if(!s.liveId||!s.navigation||!s.browser.human||!s.browser.navigationPermission)return failure(409,'browser_address_unavailable');
     if(s.browser.navigationPermission.pending())return failure(409,'browser_permission_pending');
     if(op==='manual_navigate'){try{if(typeof body.url!=='string'||body.url.length>2048||/[\u0000-\u0020\u007f]/.test(body.url))throw Error();const u=new URL(body.url);if(u.username||u.password||!navigationHost(u.origin+u.pathname))throw Error();}catch{return failure(422,'browser_invalid_address');}}
     try{
      const p=await s.browser.human(op==='manual_address'?'address':'navigate_address',op==='manual_navigate'?{url:body.url}:{});
      if(current!==s)return failure(410,'browser_expired');
      if(typeof p.displayAddress!=='string'||p.displayAddress.length>2048||!navigationHost(p.displayAddress))return failure(422,'browser_address_unconfirmed');
      if(op==='manual_navigate'){s.last='';if(p.authPage||p.secretPage)s.authPending=true;s.providerRejection=p.providerRejection??null;}
      rearm(s);return manualReply(s,{displayAddress:p.displayAddress});
     }catch{return failure(422,'browser_address_unconfirmed');}
    }
    if(['manual_secure_prepare','manual_secure_submit','manual_secure_cancel'].includes(op)){if(!s.browser.human||s.browser.navigationPermission)return failure(403,'manual_secure_unavailable');try{const result=await s.browser.human(op.slice('manual_secure_'.length),op==='manual_secure_submit'?{nonce:body.nonce,ciphertext:body.ciphertext}:{});if(op==='manual_secure_submit')s.authPending=true;rearm(s);return manualReply(s,op==='manual_secure_prepare'?{challenge:{origin:result.origin,kind:result.kind,nonce:result.nonce,expiresAt:result.expiresAt,publicKey:result.publicKey}}:{});}catch{return failure(409,'manual_secure_action_failed');}}
    if(['manual_save_session','manual_restore_session','manual_forget_session'].includes(op)){
     if(s.browser.profilePersistence){
      if(op==='manual_restore_session')return failure(409,'native_profile_restored_on_open');
      if(op==='manual_save_session'){
       if(!s.browser.human||s.browser.navigationPermission?.pending())return failure(409,'manual_signin_incomplete');
       const observed=await s.browser.human('inspect');if(observed.authPage||observed.secretPage)return failure(409,'manual_signin_incomplete');
       s.authPending=false;s.profileOptIn=true;rearm(s);return manualReply(s,{profileSavePending:true});
      }
      // The confirmed forget operation ends this profile's current browser, so
      // the user cannot accidentally continue a previously retained sign-in.
      s.profileOptIn=false;await s.browser.profilePersistence.forget();if(!await closeSession(s))return failure(502,'browser_close_unconfirmed');
      return {status:200,body:{closed:true,profileForgotten:true}};
     }
     if(s.browser.navigationPermission||!sessionVault||!s.browser.exportState||!s.browser.importState)return failure(503,'browser_session_storage_unavailable');
     try{if(op==='manual_save_session'){if(s.authPending&&s.browser.human){const p=await s.browser.human('inspect');if(p.authPage||p.fixtureSignedIn!==true)return failure(409,'manual_signin_incomplete');}await sessionVault.save(userId,s.storageOrigin,await s.browser.exportState());}
      else if(op==='manual_forget_session')await sessionVault.forget(userId,s.storageOrigin);
      else {const saved=await sessionVault.load(userId,s.storageOrigin);if(!saved)return failure(404,'browser_saved_session_not_found');await s.browser.importState(saved);if(s.browser.human)await s.browser.human('navigate',{url:s.storageOrigin+'/'});else await s.browser.call('browser_navigate',{url:s.storageOrigin+'/'});}
      if(current!==s)return failure(410,'browser_expired');rearm(s);return manualReply(s);
     }catch{return failure(502,'browser_session_storage_failed');}
    }
    if(op==='manual_resize'){
     const width=body.width,height=body.height;if(!Number.isInteger(width)||!Number.isInteger(height)||width<320||width>1280||height<320||height>1920||width*height>1600000||!validDeviceScale(s.deviceScaleFactor,{width,height}))return failure(422,'browser_invalid_viewport');
     try{
      if(s.browser.human){await s.browser.human('resize',{width,height});}else{if(!s.browser.offered.has('browser_resize'))return failure(503,'browser_resize_unavailable');await s.browser.call('browser_resize',{width,height});}
     }catch(error){
      if(current!==s)return failure(410,'browser_expired');
      // Native Kasm is independently fenced and remains in manual mode.
      // A geometry change can fail during an OAuth redirect or IME reflow.
      // Keep the existing browser/lease; never claim an unconfirmed viewport.
      if(s.browser.liveViewer){s.last='';rearm(s);return failure(422,'browser_resize_unconfirmed');}
      throw error;
     }
     if(current!==s)return failure(410,'browser_expired');s.viewport={width,height};s.last='';rearm(s);return manualReply(s,{viewport:s.viewport});
    }
    if(s.browser.navigationPermission?.pending()&&op!=='manual_close')return manualReply(s);
    if(op==='manual_click'&&Number.isFinite(body.x)&&Number.isFinite(body.y)&&body.x>=0&&body.x<1&&body.y>=0&&body.y<1){if(s.browser.human){const p=await s.browser.human('tap',{x:Math.floor(body.x*s.viewport.width),y:Math.floor(body.y*s.viewport.height)});if(p.authPage)s.authPending=true;}else if(s.browser.navigationPermission){
      // Do not await a CDP-paused navigation while holding the command lock.
      // A single real click runs; if its navigation needs consent, return the
      // pending request and let the authenticated native control plane decide.
      if(s.manualAction)return manualReply(s);
      let actionDone=false,actionError=false;const action=s.browser.call('browser_mouse_click_xy',{x:Math.floor(body.x*s.viewport.width),y:Math.floor(body.y*s.viewport.height)}).catch(()=>{actionError=true;}).finally(()=>{actionDone=true;s.manualAction=null;});s.manualAction=action;
      for(let i=0;i<500&&!actionDone&&!s.browser.navigationPermission.pending();i++)await new Promise(r=>setTimeout(r,20));
      if(actionError&&!s.browser.navigationPermission.pending())return failure(422,'browser_manual_action_failed');
     }else await s.browser.call('browser_mouse_click_xy',{x:Math.floor(body.x*s.viewport.width),y:Math.floor(body.y*s.viewport.height)});if(current!==s)return failure(410,'browser_expired');rearm(s);return manualReply(s);}
    // Input stays with the trusted human interface; no model-provided text in manual mode.
    if(op==='manual_scroll'&&Number.isInteger(body.delta)&&Math.abs(body.delta)<=1200&&body.delta!==0){if(s.browser.human)await s.browser.human('scroll',{delta:body.delta});else await s.browser.call('browser_mouse_wheel',{deltaX:0,deltaY:body.delta});if(current!==s)return failure(410,'browser_expired');rearm(s);return manualReply(s);}
    return failure(409,'browser_waiting_for_user');
   }
   if(s.navigation&&op==='fill')return failure(403,'navigation_read_only');
   if(s.navigation&&op==='click'){
    if(body.role!==undefined&&body.role!=='link')return failure(422,'browser_invalid_element');
    const target=body.ref!==undefined?verifiedAction(s,body,['link']):null;if(body.ref!==undefined&&!target)return failure(422,'browser_invalid_element');const url=publicReadLink(s.last,target?.name??body.name,s.url,s.storageOrigin,{allowCrossOrigin:Boolean(s.browser.navigationPermission)});if(!url)return failure(422,'browser_element_not_unique');
    await s.browser.call('browser_navigate',{url});const auth=await maybeAuthHandoff(s);if(auth)return auth;const content=await s.browser.call('browser_snapshot');if(current!==s)return failure(410,'browser_expired');rearm(s);return reply(s,content);
   }
   if(op==='fill'){
    // QA-only demo login, not a credential broker. Model must discover the
    // public fixture's own values; real passwords, keys and arbitrary text refused.
    const demo={Username:'tomsmith',Password:'SuperSecretPassword!'};
    if(body.role!=='textbox'||(s.fixture?(new URL(s.url).pathname!=='/draft/new'||body.name!=='Project name'||!FIXTURE_PROJECTS.has(body.text)):(new URL(s.url).pathname!=='/login'||!Object.hasOwn(demo,body.name)||body.text!==demo[body.name])))return failure(403,'browser_demo_input_only');
    const observed=body.ref!==undefined?verifiedAction(s,body,['textbox']):null;if(body.ref!==undefined&&(!observed||observed.name!==body.name))return failure(422,'browser_invalid_element');const ref=observed?.ref??exactRef(s.last,body.role,body.name);if(!ref)return failure(422,'browser_element_not_unique');
    const schema=s.browser.offered.get('browser_type');if(!schema?.properties?.target||!schema?.properties?.text)return failure(503,'browser_input_tool_missing');
    await s.browser.call('browser_type',{target:ref,text:body.text});const content=await s.browser.call('browser_snapshot');if(current!==s)return failure(410,'browser_expired');rearm(s);return reply(s,content);
   }
   if(op==='read'){
    const auth=await maybeAuthHandoff(s);if(auth)return auth;
    let tabs=null,focus=null;
    if(body.waitText!==undefined||body.waitTextGone!==undefined){
      const valid=t=>typeof t==='string'&&t.trim().length>0&&t.length<=120&&!/[\r\n\0]/.test(t);
      if((body.waitText!==undefined&&body.waitTextGone!==undefined)||!valid(body.waitText??body.waitTextGone))return failure(422,'browser_invalid_wait');
      if(!s.browser.offered.has('browser_wait_for'))return failure(422,'browser_wait_unavailable');
      try{await s.browser.call('browser_wait_for',{...(body.waitText!==undefined?{text:body.waitText}:{textGone:body.waitTextGone}),time:5});}
      catch{return failure(422,'browser_wait_unconfirmed');}
    }
    if(body.listTabs===true||body.tabIndex!==undefined){
      if(!s.browser.offered.has('browser_tabs'))return failure(422,'browser_tabs_unavailable');
      try{tabs=publicTabs(await s.browser.call('browser_tabs',{action:'list'}),s);if(body.tabIndex!==undefined){if(!Number.isInteger(body.tabIndex)||!tabs.some(t=>t.index===body.tabIndex))return failure(422,'browser_invalid_tab');tabs=publicTabs(await s.browser.call('browser_tabs',{action:'select',index:body.tabIndex}),s);}}catch{return failure(422,'browser_tab_action_failed');}
    }
    if(body.findText!==undefined){if(typeof body.findText!=='string'||body.findText.length<1||body.findText.length>120||/[\r\n\0]/.test(body.findText))return failure(422,'browser_invalid_element');if(!s.browser.offered.has('browser_find'))return failure(422,'browser_find_unavailable');try{focus=snapshot(await s.browser.call('browser_find',{text:body.findText})).slice(0,5000);}catch{return failure(422,'browser_find_failed');}}
    if(s.fixture&&new URL(s.url).pathname==='/draft/result')await s.fixture.waitForRelease();if(current!==s)return failure(410,'browser_expired');const content=await s.browser.call('browser_snapshot');if(current!==s)return failure(410,'browser_expired');rearm(s);const result=reply(s,content);if(tabs!==null)result.body.tabs=tabs;if(focus!==null)result.body.focus=focus;return result;
   }
   if(op==='click'&&(body.ref!==undefined||typeof body.name==='string'&&body.name.length>=1&&body.name.length<=200)){const roles=['button','link','checkbox','radio','tab','menuitem'];if(body.role!==undefined&&!roles.includes(body.role))return failure(422,'browser_invalid_element');const observed=body.ref!==undefined?verifiedAction(s,body,roles):null;if(body.ref!==undefined&&!observed)return failure(422,'browser_invalid_element');const refs=observed?[observed.ref]:(body.role?[body.role]:roles).flatMap(role=>matchingRefs(s.last,role,body.name));const ref=refs.length===1?refs[0]:null;if(!ref)return failure(422,'browser_element_not_unique');const schema=s.browser.offered.get('browser_click');const args=schema?.properties?.target?{target:ref}:{ref,element:body.name};await s.browser.call('browser_click',args);const auth=await maybeAuthHandoff(s);if(auth)return auth;const content=await s.browser.call('browser_snapshot');if(current!==s)return failure(410,'browser_expired');rearm(s);return reply(s,content);}
   return failure(400,'invalid_browser_operation');
  }catch{if(current)await closeSession(current);return failure(502,'linux_browser_action_failed');}finally{busy=false;}
 }};
}
