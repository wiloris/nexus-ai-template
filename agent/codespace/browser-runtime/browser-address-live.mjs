// Real Chromium, same browser tab and profile, synthetic HTTPS document responses.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import {chromium} from 'playwright';
import {humanInputController} from './human-input.mjs';
import {serveNavigationPermissionBridge,browserNavigationPermissionClient} from './navigation-permission-bridge.mjs';
import {attachDocumentPermissionGuard} from './navigation-permissions.mjs';
const a='https://console.example.com',b='https://docs.example.net';
const browser=await chromium.launch({executablePath:process.env.NEXUS_QA_CHROMIUM,headless:true,chromiumSandbox:true});
const context=await browser.newContext({serviceWorkers:'block'}),page=await context.newPage();
const dir=await fs.mkdtemp('/tmp/nexus-address-live-'),hosts=new Set(['console.example.com']);
let broker,client,guard;
try {
 const socket=dir+'/consent.sock';
 broker=await serveNavigationPermissionBridge({socket,scope:{owner:42,thread:'fixture-thread',session:'fixture-browser'},initialOrigin:a,hosts,mode:'auto'});
 client=browserNavigationPermissionClient(socket);
 guard=await attachDocumentPermissionGuard(page,{permissions:client,continueRequest:async(id,ev)=>{
 const u=new URL(ev.request.url),headers=[{name:'Content-Type',value:'text/html; charset=utf-8'}];
 if(u.origin===a)headers.push({name:'Set-Cookie',value:'neutral_session=kept; Path=/; Secure; HttpOnly'});
 await guard.cdp.send('Fetch.fulfillRequest',{requestId:id,responseCode:200,responseHeaders:headers,body:Buffer.from(u.origin===a?'<h1>Home</h1>':'<h1>Next</h1>').toString('base64')});
 }});
 await context.route('**/*',r=>r.request().resourceType()==='document'?r.continue():r.abort());
 await page.goto(a+'/');
 const human=humanInputController(context,{origins:[a],isOriginAllowed:o=>hosts.has(new URL(o).hostname),allowAddressNavigation:true});
 await human.request('takeover');
 assert.equal((await human.request('address')).displayAddress,a+'/');
 const result=await human.request('navigate_address',{url:b+'/guide?code=synthetic#fragment'});
 assert.equal(result.displayAddress,b+'/guide');
 assert.equal(await page.getByRole('heading',{name:'Next'}).count(),1);
 assert.equal(context.pages()[0],page);
 assert.equal(context.pages().length,1);
 assert((await context.cookies(a)).some(c=>c.name==='neutral_session'&&c.value==='kept'));
 assert.equal(page.url(),b+'/guide?code=synthetic#fragment');
 await assert.rejects(human.request('navigate_address',{url:'https://127.0.0.1/'}),/manual_invalid_address/);
 await human.request('release');
 await assert.rejects(human.request('navigate_address',{url:a}),/manual_control_required/);
 console.log('PASS real Chromium: typed HTTPS destination, exact origin authorization, same tab and cookie, sanitized address, blocked private address');
} finally {await guard?.dispose();client?.close();await broker?.close();await context.close();await browser.close();await fs.rm(dir,{recursive:true,force:true});}
