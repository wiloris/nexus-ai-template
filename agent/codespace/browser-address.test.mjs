import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createLinuxBrowserService} from './linux-browser.mjs';
import {humanInputController} from './browser-runtime/human-input.mjs';

const home='https://the-internet.herokuapp.com/';
const next='https://the-internet.herokuapp.com/dynamic_loading/1';
test('native address read and navigation retain a single owner-bound browser',async()=>{
 let url=home, nav=0, closing=0, active=false, reject=false;
 const page={isClosed:()=>false,url:()=>url,locator:()=>({count:async()=>0}),goto:async target=>{nav++;if(reject)throw Error('fixture refusal');url=target;}};
 const human=humanInputController({pages:()=>[page]},{origins:[new URL(home).origin],allowAddressNavigation:true,viewerRole:{take:async()=>{active=true;},release:async()=>{active=false;}}});
 const s=createLinuxBrowserService({liveViewerEnabled:true,navigationPermissionsEnabled:true,factory:async()=>({liveViewer:{socketPath:'/tmp/neutral'},navigationPermission:{pending:()=>null},offered:new Map(),human:(op,body)=>human.request(op,body),call:async()=>[{type:'text',text:`### Page\n- Page URL: ${url}\n- Page Title: Neutral fixture\n### Snapshot r1\n\x60\x60\x60yaml\n- heading "Neutral fixture"\n\x60\x60\x60`}],close:async()=>{closing++;}})});
 try {
 const opened=await s.handle(42,'open',{thread:'t',url:home,navigation:true});assert.equal(opened.status,200);
 const arg={thread:'t',handle:opened.body.handle};assert(opened.body.liveViewerId);nav=0;
 assert.notEqual((await s.handle(42,'manual_navigate',{...arg,url:next})).status,200);
 assert.equal(nav,0);
 assert.equal((await s.handle(42,'takeover',arg)).status,200);assert(active);
 assert.equal((await s.handle(43,'manual_address',arg)).status,404);
 assert.equal((await s.handle(42,'manual_address',{...arg,thread:'other'})).status,404);
 let r=await s.handle(42,'manual_address',arg);assert.equal(r.body.displayAddress,home);
 r=await s.handle(42,'manual_navigate',{...arg,url:next+'?value=private#fragment'});
 assert.equal(r.status,200);assert.equal(r.body.displayAddress,next);assert.equal(r.body.liveViewerId,opened.body.liveViewerId);assert.equal(nav,1);assert(!JSON.stringify(r.body).includes('private'));
 assert.equal((await s.handle(42,'manual_address',arg)).body.displayAddress,next);
 for(const invalid of ['https://127.0.0.1/','https://user:pass@example.com/','javascript:alert(1)'])assert.equal((await s.handle(42,'manual_navigate',{...arg,url:invalid})).status,422);
 assert.equal(nav,1);reject=true;
 assert.equal((await s.handle(42,'manual_navigate',{...arg,url:home})).status,422);assert.equal(closing,0);
 assert.equal((await s.handle(42,'manual_address',arg)).body.displayAddress,next);
 assert.equal((await s.handle(42,'resume',arg)).status,200);assert(!active);assert.equal(closing,0);
 }finally{await s.close();}
 assert.equal(closing,1);
});
