// Real Chromium on a synthetic website: first popup request and its redirect
// must be authorized before they leave the browser. No real network or login.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';import net from 'node:net';import {once} from 'node:events';
import {chromium} from 'playwright';
import {attachBrowserNavigationTargets} from './navigation-targets.mjs';
import {humanInputController} from './human-input.mjs';
import {serveNavigationPermissionBridge,browserNavigationPermissionClient} from './navigation-permission-bridge.mjs';
const a='https://home.example.com',b='https://console.example.net',c='https://login.example.org';
const dir=await fs.mkdtemp('/tmp/nexus-targets-'),probe=net.createServer();probe.listen(0,'127.0.0.1');await once(probe,'listening');const port=probe.address().port;await new Promise(r=>probe.close(r));
const headed=process.env.NEXUS_QA_HEADED_KASM==='1';
let ctx,guard,broker,client,kasm;const hosts=new Set(['home.example.com']),seen=[],approved=new Set([a]);let errors=0;
try{
 if(headed){const {startKasmLiveRuntime}=await import('./kasm-live-runtime.mjs');kasm=await startKasmLiveRuntime({sessionDir:dir,viewport:{width:360,height:677},scale:2});await kasm.prepareBrowserProfile(dir+'/chrome',{privateProfile:true});}
 ctx=await chromium.launchPersistentContext(dir+'/chrome',{executablePath:process.env.NEXUS_QA_CHROMIUM,headless:!headed,chromiumSandbox:true,viewport:null,args:[`--remote-debugging-port=${port}`,...(kasm?.browserArgs??[])],...(kasm?{env:{...process.env,...kasm.browserEnv}}:{}),serviceWorkers:'block'});
 broker=await serveNavigationPermissionBridge({socket:dir+'/consent.sock',scope:{owner:42,thread:'t',session:'s'},initialOrigin:a,hosts,mode:'auto'});
 client=browserNavigationPermissionClient(dir+'/consent.sock');
 const permissions={async request(raw){const result=await client.request(raw);if(result)approved.add(new URL(raw).origin);return result;},requestResource:raw=>client.requestResource(raw),close:()=>client.close()};
 guard=await attachBrowserNavigationTargets(port,{permissions,onError:e=>{errors++;console.log("GUARD ERROR",e?.message)},continueRequest:async(cdp,id,ev)=>{
 const u=new URL(ev.request.url);
 if(ev.resourceType==='Document'){assert(approved.has(u.origin));seen.push(u.origin);}
 let html='<h1>Home</h1><a href="'+b+'/start" target="_blank">Console</a>',status=200;
 const headers=[{name:'Content-Type',value:'text/html; charset=utf-8'}];
 if(u.origin===b){status=302;headers.push({name:'Location',value:c+'/signin?code=synthetic'});html='';}
 else if(u.origin===c)html='<h1>Sign in fixture</h1>';
 await cdp.send('Fetch.fulfillRequest',{requestId:id,responseCode:status,responseHeaders:headers,body:Buffer.from(html).toString('base64')});
 }});
 const original=ctx.pages()[0];await original.goto(a+'/');const popupPromise=ctx.waitForEvent('page');await original.getByRole('link',{name:'Console'}).click();const popup=await popupPromise;
 await popup.waitForURL(c+'/**',{timeout:15000});await popup.getByRole('heading',{name:'Sign in fixture'}).waitFor({timeout:5000});
 assert.deepEqual(seen,[a,b,c]);assert.equal(ctx.pages().length,2);assert.equal(ctx.pages()[0],original);assert.equal(errors,0);
 assert(hosts.has('console.example.net')&&hosts.has('login.example.org'));
 if(headed){
 await popup.bringToFront();
 const id=async p=>{const session=await ctx.newCDPSession(p);try{return (await session.send('Target.getTargetInfo')).targetInfo.targetId;}finally{await session.detach();}};
 const popupId=await id(popup),originalId=await id(original);
 const until=Date.now()+5000;while(guard.activeTarget()!==popupId&&Date.now()<until)await new Promise(r=>setTimeout(r,25));
 assert.equal(guard.activeTarget(),popupId);
 const human=humanInputController(ctx,{origins:[a],isOriginAllowed:o=>approved.has(o),allowAddressNavigation:true,activeTarget:guard.activeTarget,observeTarget:guard.observeTarget});
 await human.request('takeover');
 assert.equal((await human.request('address')).displayAddress,c);
 await guard.activateTarget(originalId);
 assert.equal((await human.request('address')).displayAddress,a+'/');
 await guard.activateTarget(popupId);
 assert.equal((await human.request('navigate_address',{url:a+'/manual'})).displayAddress,a+'/manual');
 assert.equal(popup.url(),a+'/manual');assert.equal(original.url(),a+'/');
 await human.request('release');
 }
 await assert.rejects(popup.goto('https://127.0.0.1/'),/ERR_BLOCKED_BY_CLIENT/);
 assert.equal(ctx.pages().length,2);assert(!hosts.has('127.0.0.1'));
 console.log('PASS real Chromium: popup first request and cross-origin redirect fenced; original tab preserved, private destination blocked');
}finally{guard?.dispose();await ctx?.close();await kasm?.close();client?.close();await broker?.close();await fs.rm(dir,{recursive:true,force:true});}
