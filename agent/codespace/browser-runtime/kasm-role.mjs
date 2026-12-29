// KasmVNC 1.5.2 Developer API. One fixed viewer identity per isolated browser.
// Admin credentials and this socket never belong to the page, model or WebView.
export function createKasmRoleController({endpoint,adminUser,adminPassword,viewerUser,fetcher=fetch,fenceWriter,resumeViewer,onUnsafe=async()=>{}}){
 const u=new URL(endpoint);
 if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||!u.port||u.pathname!=='/'||u.search||u.hash||u.username||u.password||!/^nexus-[a-z0-9-]{1,60}$/.test(adminUser)||!/^nexus-[a-z0-9-]{1,60}$/.test(viewerUser)||adminUser===viewerUser||typeof adminPassword!=='string'||adminPassword.length<24||typeof fenceWriter!=='function'||typeof resumeViewer!=='function')throw Error('kasm_role_config_invalid');
 const auth='Basic '+Buffer.from(`${adminUser}:${adminPassword}`).toString('base64');
 const url=new URL('/api/update_user',u).href;
 let write=null,closed=false,operation=Promise.resolve();
 const enqueue=fn=>{const p=operation.then(fn);operation=p.catch(()=>{});return p;};
 async function setRole(enabled,reopen=true){
  if(closed)throw Error('kasm_role_closed');
  if(write===enabled)return;
  try{
   // update_user synchronously writes the account role but does not prove that
   // an already-connected RFB client processed that role. Fence the old
   // viewer transport and wait for the scoped tunnel to close first.
   if(await fenceWriter()!==true)throw Error('kasm_writer_fence_unconfirmed');
   const response=await fetcher(url,{method:'POST',headers:{Authorization:auth,'Content-Type':'application/json'},body:JSON.stringify([{user:viewerUser,read:true,write:enabled,owner:false}]),redirect:'error',signal:AbortSignal.timeout(3000)});
   if(response.status!==200)throw Error('kasm_role_unconfirmed');
   // Drain the tiny acknowledgement; never return it or any credentials to callers.
   const bytes=await response.arrayBuffer();if(bytes.byteLength>8192||Buffer.from(bytes).toString('utf8').trim()!=='200 OK')throw Error('kasm_role_unconfirmed');
   if(reopen)await resumeViewer();
   write=enabled;
  }catch{write=null;closed=true;await onUnsafe();throw Error('kasm_role_unconfirmed');}
 }
 return {
  // Initial viewer is read-only. Verify it via the server before publishing a capability.
  initialize:()=>enqueue(()=>setRole(false)),
  take:()=>enqueue(()=>setRole(true)),
  release:()=>enqueue(()=>setRole(false)),
  status:()=>({closed,write}),
  close:()=>enqueue(async()=>{if(closed)return;try{await setRole(false,false);if(await fenceWriter()!==true)throw Error('kasm_writer_fence_unconfirmed');}catch{await onUnsafe();throw Error('kasm_role_unconfirmed');}finally{closed=true;}}),
 };
}
