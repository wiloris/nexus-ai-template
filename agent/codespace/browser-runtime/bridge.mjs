// Executes only inside the network-isolated browser runtime. All HTTPS egress
// must traverse the controller-owned Unix socket; no host or repo is mounted.
import net from 'node:net';
import {spawn} from 'node:child_process';
import fs from 'node:fs/promises';
import {once} from 'node:events';
import {chromium} from 'playwright';
import {browserNavigationPermissionClient} from './navigation-permission-bridge.mjs';
import {attachDocumentPermissionGuard,publicNavigationOrigin} from './navigation-permissions.mjs';
import {serveHumanInput} from './human-input.mjs';
import {writeProfileCloseReceipt} from './native-profile-close.mjs';
const socketPath='/egress/proxy.sock';
const relay=net.createServer(client=>{
  const upstream=net.connect(socketPath);
  client.on('error',()=>upstream.destroy());upstream.on('error',()=>client.destroy());
  client.on('close',()=>upstream.destroy());upstream.on('close',()=>client.destroy());
  client.pipe(upstream);upstream.pipe(client);
});
relay.listen(0,'127.0.0.1');await once(relay,'listening');
const origins=(process.env.NEXUS_BROWSER_ORIGINS||'https://the-internet.herokuapp.com').split(';');
const executable=process.argv[2]||'/browser/chromium-1259/chrome-linux64/chrome';
const human=process.env.NEXUS_BROWSER_HUMAN==='1'&&process.env.NEXUS_BROWSER_STATE==='1';
const dynamic=process.env.NEXUS_BROWSER_DYNAMIC_NAVIGATION_QA==='1';
const live=process.env.NEXUS_BROWSER_LIVE_QA==='1';
const profileNonce=process.env.NEXUS_BROWSER_NATIVE_PROFILE_CLOSE_NONCE||'';
if(profileNonce&&(!live||!dynamic||executable!=='/usr/bin/google-chrome-stable'||!(/^[a-f0-9]{32}$/).test(profileNonce)))throw Error('native_profile_runtime_invalid');
const profilePath=profileNonce?'/native-profile':'/tmp/nexus-human-profile';
if(live&&(!dynamic||process.env.NEXUS_BROWSER_STATE!=='1'))throw Error('kasm_live_requires_isolated_dynamic_session');
const rawViewport=process.env.NEXUS_BROWSER_VIEWPORT||'960x640';
const viewportMatch=/^(\d{3,4})x(\d{3,4})$/.exec(rawViewport);
const viewport={width:Number(viewportMatch?.[1]),height:Number(viewportMatch?.[2])};
if(!viewportMatch||viewport.width<320||viewport.width>1280||viewport.height<320||viewport.height>1920||viewport.width*viewport.height>1600000)throw Error('browser_invalid_viewport');
const deviceScaleFactor=Number(process.env.NEXUS_BROWSER_DEVICE_SCALE||'1');
if(!Number.isFinite(deviceScaleFactor)||deviceScaleFactor<1||deviceScaleFactor>4||Math.ceil(viewport.width*deviceScaleFactor)>4096||Math.ceil(viewport.height*deviceScaleFactor)>4096||Math.ceil(viewport.width*deviceScaleFactor)*Math.ceil(viewport.height*deviceScaleFactor)>8000000)throw Error('browser_invalid_device_scale');
let context,control,guard,consent,kasm;let args;
if(human||dynamic){
 // The Chromium/CDP socket is loopback-only inside the isolated container.
 // MCP has ordinary site tools; the private controller uses the same context
 // for user input without any MCP typing, snapshot, or generated-code log.
 const probe=net.createServer();probe.listen(0,'127.0.0.1');await once(probe,'listening');const port=probe.address().port;await new Promise(r=>probe.close(r));
 if(live){const {startKasmLiveRuntime}=await import('./kasm-live-runtime.mjs');kasm=await startKasmLiveRuntime({sessionDir:'/session',viewport,scale:deviceScaleFactor});}
 try{if(kasm)await kasm.prepareBrowserProfile(profilePath,{privateProfile:Boolean(profileNonce)});context=await chromium.launchPersistentContext(profilePath,{executablePath:executable,headless:!live,chromiumSandbox:true,...(live?{viewport:null,env:{...process.env,...kasm.browserEnv}}:{viewport,deviceScaleFactor}),proxy:{server:`http://127.0.0.1:${relay.address().port}`},args:[`--remote-debugging-port=${port}`,'--remote-debugging-address=127.0.0.1',...(kasm?.browserArgs??[])]});}catch(e){await kasm?.close();throw e;}

 const approved=new Set(origins);
 const applyMobileEmulation=async(page,vp)=>{
  if(!live||vp.width>540)return;
  try{
   const cdp=await page.context().newCDPSession(page);
   await cdp.send('Emulation.setDeviceMetricsOverride',{width:vp.width,height:vp.height,deviceScaleFactor,mobile:true,screenWidth:vp.width,screenHeight:vp.height});
   await cdp.send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:5});
   await cdp.detach().catch(()=>{});
  }catch{}
 };
 let activeViewport=viewport;
 if(live&&viewport.width<=540){
  for(const p of context.pages())await applyMobileEmulation(p,activeViewport);
  context.on('page',p=>{void applyMobileEmulation(p,activeViewport);});
 }
 const viewerResize=kasm?.resize?async(nextVp)=>{await kasm.resize(nextVp);activeViewport=nextVp;if(live&&nextVp.width<=540){for(const p of context.pages())await applyMobileEmulation(p,nextVp);}}:undefined;
 if(dynamic){consent=browserNavigationPermissionClient('/egress/consent.sock');const pages=context.pages();if(pages.length!==1)throw Error('dynamic_navigation_initial_page_required');const nav={async request(raw){const allow=await consent.request(raw);const origin=publicNavigationOrigin(raw);if(allow&&origin)approved.add(origin);return allow;},requestResource:raw=>consent.requestResource(raw),close(){consent.close();}};guard=await attachDocumentPermissionGuard(pages[0],{permissions:nav});}
 if(human||dynamic)control=await serveHumanInput(context,{socket:'/session/human.sock',origins,isOriginAllowed:o=>approved.has(o),viewerRole:kasm?.role,viewerResize});
 args=['/runtime/node_modules/@playwright/mcp/cli.js','--cdp-endpoint',`http://127.0.0.1:${port}`,'--no-webmcp','--snapshot-mode','none','--caps',human?'vision,storage':'vision',...(dynamic?[]:['--allowed-origins',origins.join(';')]),'--output-dir','/tmp/mcp','--timeout-action','7000','--timeout-navigation','12000'];
}else{
 const configPath='/tmp/nexus-mcp-context.json';
 await fs.writeFile(configPath,JSON.stringify({browser:{contextOptions:{viewport,deviceScaleFactor}}}),{flag:'wx',mode:0o600});
 args=['/runtime/node_modules/@playwright/mcp/cli.js','--config',configPath,'--headless','--isolated','--sandbox','--no-webmcp','--snapshot-mode','none','--caps',process.env.NEXUS_BROWSER_STATE==='1'?'vision,storage':'vision','--viewport-size',rawViewport,'--proxy-server',`http://127.0.0.1:${relay.address().port}`,'--allowed-origins',origins.join(';'),'--output-dir','/tmp/mcp','--timeout-action','7000','--timeout-navigation','12000','--executable-path',executable];
}
const child=spawn(process.execPath,args,{cwd:process.env.NEXUS_BROWSER_STATE==='1'?'/session':'/tmp',stdio:['inherit','inherit','inherit'],env:{PATH:'/usr/bin:/bin',HOME:'/tmp',TMPDIR:'/tmp',XDG_CACHE_HOME:'/tmp',PLAYWRIGHT_BROWSERS_PATH:process.env.PLAYWRIGHT_BROWSERS_PATH||'/browser',LANG:'C.UTF-8'}});
let closing=false;const close=async(code=0)=>{if(closing)return;closing=true;child.kill('SIGTERM');control?.close();relay.close();try{await guard?.dispose();await context?.close();if(profileNonce&&context&&code===0)await writeProfileCloseReceipt('/session',profileNonce);}catch{code=1;}finally{await kasm?.close();process.exit(code);}};
process.once('SIGTERM',()=>void close());process.once('SIGINT',()=>void close());child.on('error',()=>void close(1));child.on('exit',code=>void close(code??1));
