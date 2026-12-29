// A single private runtime socket. No caller-supplied host/port, no public listener.
// This is an ownership fence, not a general network proxy. The controller must
// authorize each outer HTTP/WSS request and inject the non-admin Kasm identity.
import net from 'node:net';
import path from 'node:path';
import fs from 'node:fs/promises';
import {once} from 'node:events';
export async function createKasmPrivateRelay({socketPath,port,maxConnections=16}){
 if(!path.isAbsolute(socketPath)||!Number.isInteger(port)||port<1024||port>65535||!Number.isInteger(maxConnections)||maxConnections<1||maxConnections>32)throw Error('kasm_relay_config_invalid');
 const sockets=new Set();let suspended=true,closed=false;
 const track=s=>{sockets.add(s);s.on('close',()=>sockets.delete(s));s.on('error',()=>s.destroy());};
 const server=net.createServer(client=>{
  if(closed||suspended||sockets.size>=maxConnections*2){client.destroy();return;}
  track(client);const upstream=net.createConnection({host:'127.0.0.1',port});track(upstream);
  client.on('close',()=>upstream.destroy());upstream.on('close',()=>client.destroy());
  upstream.on('connect',()=>{if(suspended||closed||client.destroyed){upstream.destroy();return;}client.pipe(upstream);upstream.pipe(client);});
 });
 server.on('error',()=>{suspended=true;for(const s of sockets)s.destroy();});
 await fs.lstat(socketPath).then(()=>{throw Error('kasm_relay_socket_exists')},e=>{if(e.code!=='ENOENT')throw e});
 try{server.listen(socketPath);await once(server,'listening');await fs.chmod(socketPath,0o600)}catch(e){server.close();throw e;}
 async function pauseAndDrain(){
  suspended=true;const snapshot=[...sockets];await Promise.all(snapshot.map(async s=>{if(s.closed)return;const done=once(s,'close').catch(()=>{});s.destroy();await done;}));return sockets.size===0;
 }
 return {
  pauseAndDrain,
  resume(){if(closed)throw Error('kasm_relay_closed');suspended=false;},
  status(){return {suspended,closed,connections:sockets.size};},
  async close(){if(closed)return;closed=true;await pauseAndDrain();await new Promise(r=>server.close(r));await fs.unlink(socketPath).catch(e=>{if(e.code!=='ENOENT')throw e});},
 };
}
