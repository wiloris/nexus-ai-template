// Actual release-image smoke: the same isolated Docker/Chromium/Kasm runtime
// used by Nexus, with only a public neutral page and disposable profile.
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { WebSocket } from 'ws';
import { createLinuxBrowserService } from '../linux-browser.mjs';
import { createKasmViewerProxy } from '../kasm-viewer-proxy.mjs';
const owner=42, thread='release-browser', origin='https://example.com';
const service=createLinuxBrowserService({productMode:true,liveViewerEnabled:true,navigationPermissionsEnabled:true,leaseMs:180000,idleMs:90000});
let server,proxy,ws;
try {
  const a=await service.handle(owner,'open',{thread,url:origin+'/',navigation:true,requireLiveViewer:true,viewport:{width:360,height:720},deviceScaleFactor:1});
  console.log('browser_open_status',a.status,a.body?.error??'ok');
  assert.equal(a.status,200);assert.equal(a.body.provider,'linux');assert.match(a.body.snapshot,/Example Domain/i);assert.match(a.body.liveViewerId,/^[a-f0-9]{32}$/);
  const id=a.body.liveViewerId, body={thread,handle:a.body.handle}, access=service.liveAccess(owner,id);
  assert.ok(access);assert.equal(service.liveAccess(43,id),null);assert.ok(service.renewLiveViewer(owner,id));
  const prefix=`/live-browser/${id}/`;
  proxy=createKasmViewerProxy({socketPath:access.socketPath,prefix,publicOrigin:origin,viewerIdentity:access.identity,authorize:async()=>service.liveAccess(owner,id)===access});
  server=http.createServer((req,res)=>proxy.http(req,res));server.on('upgrade',(req,socket,head)=>proxy.upgrade(req,socket,head));server.listen(0,'127.0.0.1');await once(server,'listening');
  const url=`http://127.0.0.1:${server.address().port}${prefix}`;
  const html=await fetch(url+'index.html'); assert.equal(html.status,200); assert.ok((await html.text()).length>100);
  ws=new WebSocket(url.replace('http:','ws:')+'websockify','binary',{origin,handshakeTimeout:10000});
  const firstFrame=await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('Kasm RFB greeting unavailable')),12000);ws.once('error',e=>{clearTimeout(timer);reject(e)});ws.once('message',value=>{clearTimeout(timer);resolve(Buffer.from(value))});});
  assert.match(firstFrame.toString('ascii',0,12),/^RFB /);ws.close();
  const manual=await service.handle(owner,'takeover',body);assert.equal(manual.status,200);assert.equal(manual.body.mode,'manual');assert.equal((await service.handle(owner,'read',body)).status,409);
  const resumed=await service.handle(owner,'resume',body);assert.equal(resumed.status,200);assert.equal(resumed.body.mode,'agent');
  const read=await service.handle(owner,'read',body);assert.equal(read.status,200);assert.match(read.body.snapshot,/Example Domain/i);
  assert.equal((await service.handle(owner,'close',body)).body.closed,true);
  console.log('PASS real Chromium page, scoped native Kasm WebSocket, manual handoff and same-session resumption');
} finally { ws?.terminate();proxy?.close();if(server)await new Promise(r=>server.close(r));await service.close(); }
