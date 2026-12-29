// Controller-side, scoped private viewer. Only Kasm's pinned static client and
// its one WebSocket travel through the runtime Unix socket. Never proxy /api,
// arbitrary destinations, admin credentials, cookies or HTTP uploads.
import http from 'node:http';import path from 'node:path';import {WebSocket,WebSocketServer} from 'ws';
const MAX_STATIC=4*1024*1024,MAX_FRAME=8*1024*1024,MAX_BUFFER=16*1024*1024;
const STATIC=/^\/(?:index\.html|package\.json|(?:assets|core\/decoders)\/[A-Za-z0-9_.\/-]+\.(?:js|mjs|css|wasm|json|map|svg|png|jpe?g|woff2?|ttf|oga|mp3|ico))$/i;
function safePath(p){return p.length<=240&&!p.includes('..')&&!p.includes('//')&&STATIC.test(p);}
function reply(res,status,body=''){res.writeHead(status,{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(body);}
function refuse(socket,status){socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);}
export function createKasmViewerProxy({socketPath,prefix,publicPrefix=prefix,publicOrigin,viewerIdentity,authorize}){
 const o=new URL(publicOrigin);if(!path.isAbsolute(socketPath)||![prefix,publicPrefix].every(p=>typeof p==='string'&&(p==='/'||/^\/[A-Za-z0-9_/-]+\/$/.test(p))&&!p.includes('//')&&!p.includes('..'))||o.origin!==publicOrigin||!['https:','http:'].includes(o.protocol)||o.protocol==='http:'&&o.hostname!=='127.0.0.1'||typeof authorize!=='function'||typeof viewerIdentity!=='function')throw Error('kasm_proxy_config_invalid');
 const wss=new WebSocketServer({noServer:true,maxPayload:64*1024,perMessageDeflate:false,handleProtocols:protocols=>protocols.has('binary')?'binary':false});const active=new Set();let closed=false;
 function route(req){try{if(typeof req.url!=='string'||!req.url.startsWith('/')||req.url.startsWith('//')||req.url.split('?')[0].includes('..')||req.url.split('?')[0].includes('%'))return null;const u=new URL(req.url,publicOrigin);if(u.origin!==publicOrigin||!u.pathname.startsWith(prefix)||u.pathname.includes('%')||u.pathname.includes('..'))return null;return {p:'/'+u.pathname.slice(prefix.length),query:u.searchParams};}catch{return null;}}
 async function authenticated(request){try{return await authorize(request)===true}catch{return false}}
 async function auth(request){let identity;try{identity=await viewerIdentity()}catch{return null}if(!identity||typeof identity.username!=='string'||typeof identity.password!=='string'||!/^nexus-[a-z0-9-]+$/.test(identity.username)||identity.password.length<24)return null;return 'Basic '+Buffer.from(`${identity.username}:${identity.password}`).toString('base64');}
 function redirectHTML(){const wsPath=(publicPrefix+'websockify').replace(/^\//,'');return `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><style>html,body,iframe{width:100%;height:100%;margin:0;border:0;display:block;overflow:hidden;background:#101114}</style><iframe title="Nexus browser" src="./index.html?autoconnect=1&amp;resize=remote&amp;path=${encodeURIComponent(wsPath)}" allow="fullscreen"></iframe>`;}
 return {
  async http(req,res){
   const r=route(req);if(closed||!r||req.method!=='GET'||(!safePath(r.p)&&r.p!=='/'))return reply(res,404);
   if(!await authenticated(req))return reply(res,401);
   if(r.p==='/'){if([...r.query].length)return reply(res,400);res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"});return res.end(redirectHTML());}
   // Only the original client index uses controlled options; the server does not need the query.
   if(r.p!=='/index.html'&&[...r.query].length)return reply(res,400);
   const authorization=await auth(req);if(!authorization)return reply(res,503);
   const upstream=http.request({socketPath,path:r.p,method:'GET',headers:{Authorization:authorization,Host:'127.0.0.1'},timeout:8000},source=>{
    const chunks=[];let size=0;source.on('data',c=>{size+=c.length;if(size>MAX_STATIC){source.destroy();if(!res.headersSent)reply(res,502);return;}chunks.push(c);});source.on('end',()=>{if(res.writableEnded)return;const type=source.headers['content-type'];if(source.statusCode!==200||typeof type!=='string')return reply(res,source.statusCode===404?404:502);res.writeHead(200,{'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});res.end(Buffer.concat(chunks));});source.on('error',()=>{if(!res.headersSent)reply(res,502);});});
   upstream.on('timeout',()=>upstream.destroy());upstream.on('error',()=>{if(!res.headersSent)reply(res,502)});res.on('close',()=>upstream.destroy());upstream.end();
  },
  async upgrade(req,socket,head){
   const r=route(req);if(closed||r?.p!=='/websockify'||[...r.query].length||req.headers.origin!==publicOrigin)return refuse(socket,'403 Forbidden');
   if(!await authenticated(req))return refuse(socket,'401 Unauthorized');const authorization=await auth(req);if(!authorization)return refuse(socket,'503 Service Unavailable');
   const protocols=(req.headers['sec-websocket-protocol']||'').split(',').map(p=>p.trim()).filter(Boolean);if(protocols.some(p=>p!=='binary'))return refuse(socket,'400 Bad Request');
   const upstream=new WebSocket(`ws+unix://${socketPath}:/websockify`,protocols,{headers:{Authorization:authorization,Origin:'http://127.0.0.1'},handshakeTimeout:6000,maxPayload:MAX_FRAME,perMessageDeflate:false});
   let upgraded=false;upstream.once('error',()=>{if(!upgraded&&!socket.destroyed)refuse(socket,'502 Bad Gateway')});
   upstream.once('open',()=>{if(closed||socket.destroyed){upstream.terminate();return;}wss.handleUpgrade(req,socket,head,downstream=>{upgraded=true;const pair={upstream,downstream};active.add(pair);let ending=false,upCount=0,downCount=0,maxUp=0,maxDown=0;const finish=(side,code=0)=>{if(ending)return;ending=true;active.delete(pair);if(process.env.NEXUS_BROWSER_LIVE_QA==='1')console.info('NEXUS_KASM_CLOSE',JSON.stringify({side,code,upCount,downCount,maxUp,maxDown}));upstream.terminate();downstream.terminate();};for(const [side,s] of [['upstream',upstream],['downstream',downstream]]){s.on('error',e=>finish(side+'_error',e?.code==='WS_ERR_UNSUPPORTED_MESSAGE_LENGTH'?1009:1011));s.on('close',code=>finish(side+'_close',code));}function forward(to,data,isBinary,side){const n=data.length??data.byteLength??0;if(side==='up'){upCount++;maxUp=Math.max(maxUp,n)}else{downCount++;maxDown=Math.max(maxDown,n)}if(!isBinary||to.readyState!==WebSocket.OPEN||to.bufferedAmount>MAX_BUFFER){finish(side+(!isBinary?'_text':to.readyState!==WebSocket.OPEN?'_not_open':'_buffer'));return;}to.send(data,{binary:true},e=>{if(e)finish(side+'_send')});}upstream.on('message',(d,b)=>forward(downstream,d,b,'up'));downstream.on('message',(d,b)=>forward(upstream,d,b,'down'));});});
   socket.on('close',()=>upstream.terminate());socket.on('error',()=>upstream.terminate());
  },
  close(){closed=true;for(const p of active){p.upstream.terminate();p.downstream.terminate();}active.clear();wss.close();},
 };
}
