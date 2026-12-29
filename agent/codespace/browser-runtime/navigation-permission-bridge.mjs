// Controller-owned private IPC: browser side sends only a canonical destination
// origin; the owner-scoped controller decides. There is deliberately no command
// allowing browser/MCP callers to grant themselves access. The production
// network boundary remains separate, with DNS fencing before every dial.
import http from 'node:http';import fs from 'node:fs/promises';import {once} from 'node:events';import {publicNavigationOrigin,createNavigationPermissions} from './navigation-permissions.mjs';
export async function serveNavigationPermissionBridge({socket,scope,initialOrigin,hosts,rules=new Map(),ttlMs=60000,allowRequest=()=>true,mode="review"}={}){
 if(!(hosts instanceof Set))throw Error('missing_egress_hosts');
 const controller=createNavigationPermissions({scope,initialOrigin,rules,ttlMs,mode,onGrant(origin){const host=new URL(origin).hostname;const had=hosts.has(host);hosts.add(host);return ()=>{if(!had)hosts.delete(host);};}});
 const sockets=new Set();let closed=false;
 const server=http.createServer({maxHeaderSize:4096,requestTimeout:5000}, async(req,res)=>{const send=(status,body)=>{if(!res.destroyed&&!res.writableEnded){res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(body));}};try{if(closed||req.method!=='POST'||!['/request','/resource'].includes(req.url))return send(403,{allowed:false});let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>1024)return send(413,{allowed:false});}const b=JSON.parse(raw);if(Object.keys(b).length!==1||typeof b.origin!=='string'||publicNavigationOrigin(b.origin)!==b.origin)return send(422,{allowed:false});if(!hosts.has(new URL(b.origin).hostname)&&!allowRequest())return send(403,{allowed:false});const allowed=await (req.url==='/resource'?controller.requestResource(b.origin):controller.request(b.origin));send(200,{allowed});}catch{send(400,{allowed:false});}});
 server.on('connection',s=>{sockets.add(s);s.on('close',()=>sockets.delete(s));if(sockets.size>8)s.destroy();});server.on('clientError',(_,s)=>s.destroy());
 try{server.listen(socket);await once(server,'listening');await fs.chmod(socket,0o600);}catch(e){controller.close();server.close();throw e;}
 return {pending:actor=>controller.pending(actor),decide:(actor,decision)=>controller.decide(actor,decision),async close(){if(closed)return;closed=true;controller.close();for(const s of sockets)s.destroy();await new Promise(r=>server.close(r));await fs.rm(socket,{force:true});}};
}
export function browserNavigationPermissionClient(socket,{timeoutMs=65000}={}){
 let closed=false;const requests=new Set();
 async function request(raw,route){const origin=publicNavigationOrigin(raw);if(!origin||closed)return false;return new Promise(resolve=>{let settled=false;const done=allow=>{if(settled)return;settled=true;requests.delete(req);resolve(allow);};const body=JSON.stringify({origin});const req=http.request({socketPath:socket,method:'POST',path:route,headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)},timeout:timeoutMs},res=>{let b='';res.on('data',d=>{b+=d;if(b.length>1024){res.destroy();done(false);}});res.on('error',()=>done(false));res.on('end',()=>{try{done(!closed&&res.statusCode===200&&JSON.parse(b).allowed===true);}catch{done(false);}});});requests.add(req);req.on('error',()=>done(false));req.on('timeout',()=>{req.destroy();done(false);});req.end(body);});}
 return {request:raw=>request(raw,'/request'),requestResource:raw=>request(raw,'/resource'),close(){closed=true;for(const req of requests)req.destroy();requests.clear();}};
}
