// Opt-in isolated browser runtime. All sockets remain private to the container.
// This helper is not a general desktop host and does not expose admin credentials.
import fs from 'node:fs/promises';import {spawn,execFile} from 'node:child_process';
import {promisify} from 'node:util';import {randomBytes} from 'node:crypto';import path from 'node:path';
import {createKasmRoleController} from './kasm-role.mjs';import {createKasmPrivateRelay} from './kasm-private-relay.mjs';
const exec=promisify(execFile);
const pause=ms=>new Promise(r=>setTimeout(r,ms));
function validate(viewport,scale){const w=Math.ceil(viewport?.width*scale),h=Math.ceil(viewport?.height*scale);if(!Number.isInteger(viewport?.width)||!Number.isInteger(viewport?.height)||viewport.width<320||viewport.width>1280||viewport.height<320||viewport.height>1920||!Number.isFinite(scale)||scale<1||scale>4||w>4096||h>4096||w*h>8000000)throw Error('kasm_viewport_invalid');return{w,h};}
// Chromium desktop has a minimum browser window width (500 CSS pixels).
// Let the real X11 window fit its framebuffer, then use Chromium's own default
// page zoom to obtain the requested logical viewport. No page CSS, CDP
// viewport overlays or per-site coordinate transformations are involved.
export function kasmBrowserDisplayProfile(viewport,scale){
 const {w}=validate(viewport,scale);
 const uiScale=w>=500?1:w/520;
 const zoomLevel=Math.log(scale/uiScale)/Math.log(1.2);
 return {uiScale,preferences:{partition:{default_zoom_level:{x:zoomLevel}}}};
}
export async function initializeKasmBrowserProfile(profilePath,preferences,{privateProfile=false}={}){
 if(!path.isAbsolute(profilePath))throw Error('kasm_browser_profile_invalid');
 const dir=path.join(profilePath,'Default');await fs.mkdir(dir,{recursive:true,mode:0o700});
 // The browser container gets a new temporary profile; never rewrite an existing profile.
 await fs.writeFile(path.join(dir,'Preferences'),JSON.stringify(privateProfile?{...preferences,credentials_enable_service:false,profile:{password_manager_enabled:false},autofill:{profile_enabled:false,credit_card_enabled:false}}:preferences),{flag:'wx',mode:0o600});
}
const DEFAULT_PATHS={server:'/usr/bin/Xkasmvnc',passwd:'/usr/bin/kasmvncpasswd',xauth:'/usr/bin/xauth',wm:'/usr/bin/openbox',wmConfig:'/etc/xdg/openbox/rc.xml',webRoot:'/usr/share/kasmvnc/www',dataDir:'/usr/share',libDir:''};
// Internal fixture injection only; production supplies fixed packaged paths.
export async function startKasmLiveRuntime({sessionDir,viewport,scale=1,paths=DEFAULT_PATHS,display=':194',port=45941}){
 if(!path.isAbsolute(sessionDir)||!/^:[1-9][0-9]{2,3}$/.test(display)||!Number.isInteger(port)||port<1024||port>=65535||process.getuid()===0)throw Error('kasm_runtime_invalid');
 const {w,h}=validate(viewport,scale);const displayProfile=kasmBrowserDisplayProfile(viewport,scale);const dir=await fs.mkdtemp('/tmp/nexus-kasm-');await fs.chmod(dir,0o700);
 const authFile=path.join(dir,'Xauthority'),passwdFile=path.join(dir,'passwd'), viewerSocket=path.join(sessionDir,'kasm-viewer.sock'),viewerAuthFile=path.join(sessionDir,'kasm-viewer-auth.json');
 const adminUser='nexus-admin-'+randomBytes(8).toString('hex'),viewerUser='nexus-viewer-'+randomBytes(8).toString('hex'),adminPassword=randomBytes(24).toString('hex'),viewerPassword=randomBytes(24).toString('hex');
 const env={PATH:'/usr/bin:/bin',HOME:dir,LANG:'C.UTF-8',DISPLAY:display,XAUTHORITY:authFile,XDG_SESSION_TYPE:'x11',XDG_DATA_HOME:paths.dataDir,XDG_DATA_DIRS:paths.dataDir, ...(paths.libDir?{LD_LIBRARY_PATH:paths.libDir}:{})};
 const children=[];let relay,role,closed=false;
 function run(bin,args,{input}={}){return new Promise((resolve,reject)=>{const child=spawn(bin,args,{env,stdio:['pipe','ignore','ignore']});child.on('error',reject);child.on('exit',code=>code===0?resolve():reject(Error('kasm_process_failed')));child.stdin.end(input);});}
 function daemon(bin,args){const child=spawn(bin,args,{env,stdio:['ignore','ignore','ignore']});children.push(child);child.on('error',()=>{});return child;}
 async function stop(){if(closed)return;closed=true;await relay?.close().catch(()=>{});for(const child of [...children].reverse()){if(child.exitCode!==null||child.signalCode!==null)continue;const done=new Promise(resolve=>child.once('exit',resolve));child.kill('SIGTERM');await Promise.race([done,pause(1200)]);if(child.exitCode===null&&child.signalCode===null){child.kill('SIGKILL');await Promise.race([done,pause(1200)]);}}await fs.rm(viewerAuthFile,{force:true});await fs.rm(dir,{recursive:true,force:true});}
 try{
  await fs.writeFile(authFile,'',{mode:0o600,flag:'wx'});await exec(paths.xauth,['-f',authFile,'add',display,'MIT-MAGIC-COOKIE-1',randomBytes(16).toString('hex')],{env});
  await run(paths.passwd,['-u',adminUser,'-r','-w','-o',passwdFile],{input:`${adminPassword}\n${adminPassword}\n`});
  await run(paths.passwd,['-u',viewerUser,'-r',passwdFile],{input:`${viewerPassword}\n${viewerPassword}\n`});
  const server=daemon(paths.server,[display,'-interface','127.0.0.1','-rfbport','0','-websocketPort',String(port),'-udpPort',String(port+1),'-publicIP','127.0.0.1','-DisableBasicAuth','0','-sslOnly','0','-SecurityTypes','None','-KasmPasswordFile',passwdFile,'-auth',authFile,'-geometry',`${w}x${h}`,'-depth','24','-nolisten','tcp','-httpd',paths.webRoot,'-AcceptCutText=0','-SendCutText=0','-nocursor','-FrameRate=45','-DynamicQualityMin=8','-DynamicQualityMax=8','-VideoArea=100','-DetectScrolling=1','-RectThreads=1']);
  let ready=false;for(let i=0;i<60;i++){if(server.exitCode!==null||server.signalCode!==null)break;try{const r=await fetch(`http://127.0.0.1:${port}/`,{signal:AbortSignal.timeout(250),redirect:'error'});if(r.status===401){await r.arrayBuffer();ready=true;break;}}catch{}await pause(100);}if(!ready)throw Error('kasm_runtime_not_ready');
  const wm=daemon(paths.wm,['--sm-disable','--config-file',paths.wmConfig]);await pause(300);if(wm.exitCode!==null||wm.signalCode!==null)throw Error('kasm_wm_failed');
  relay=await createKasmPrivateRelay({socketPath:viewerSocket,port});
  role=createKasmRoleController({endpoint:`http://127.0.0.1:${port}/`,adminUser,adminPassword,viewerUser,fenceWriter:()=>relay.pauseAndDrain(),resumeViewer:()=>relay.resume(),onUnsafe:stop});await role.initialize();
  // Resize the server's actual X11 framebuffer, independently of the viewer's
  // read/write role. Keep exactly one temporary RANDR mode and verify the
  // connected output. Never stretch/crop the Kasm canvas or emulate page DPI.
  let currentMode=null, currentSize={w,h};
  const resize=async viewport=>{
   const next=validate(viewport,scale);if(next.w===currentSize.w&&next.h===currentSize.h)return;
   const xrandr=async args=>(await exec('/usr/bin/xrandr',args,{env,timeout:4000,maxBuffer:16384})).stdout;
   const name=`nexus-${next.w}x${next.h}`;
   const horizontal=next.w+80,vertical=next.h+52;
   const clock=(horizontal*vertical*60/1000000).toFixed(3);
   let created=false,added=false;
   try{
    await xrandr(['--newmode',name,clock,String(next.w),String(next.w+16),String(next.w+48),String(horizontal),String(next.h),String(next.h+3),String(next.h+8),String(vertical)]);created=true;
    await xrandr(['--addmode','VNC-0',name]);added=true;
    await xrandr(['--output','VNC-0','--mode',name]);
    const result=await xrandr(['--query']);
    if(!result.includes(`VNC-0 connected ${next.w}x${next.h}+0+0`))throw Error('kasm_resize_unconfirmed');
   }catch(error){
    try{await xrandr(['--output','VNC-0','--mode',currentMode??`${w}x${h}`]);}catch{}
    if(added)try{await xrandr(['--delmode','VNC-0',name]);}catch{}
    if(created)try{await xrandr(['--rmmode',name]);}catch{}
    throw error;
   }
   const prior=currentMode;currentMode=name;currentSize=next;
   if(prior){await xrandr(['--delmode','VNC-0',prior]);await xrandr(['--rmmode',prior]);}
  };
  // Read only by the trusted controller; never include in API/tool results.
  await fs.writeFile(viewerAuthFile,JSON.stringify({username:viewerUser,password:viewerPassword}),{mode:0o600,flag:'wx'});
  // Private runtime diagnostic, never registered as an agent tool or viewer route.
  // No client IP, account name, image, password, or raw response leaves this function.
  const frameStats=async()=>{
   const r=await fetch(`http://127.0.0.1:${port}/api/get_frame_stats?client=all`,{headers:{Authorization:'Basic '+Buffer.from(`${adminUser}:${adminPassword}`).toString('base64')},redirect:'error',signal:AbortSignal.timeout(4000)});
   if(!r.ok)throw Error('kasm_frame_stats_unavailable');const bytes=await r.arrayBuffer();if(bytes.byteLength>65536)throw Error('kasm_frame_stats_invalid');const j=JSON.parse(Buffer.from(bytes).toString('utf8'));
   const clients=Array.isArray(j.client_side)?j.client_side.filter(v=>Number.isFinite(v?.client_time)&&Array.isArray(v.processes)):[];
   return {width:Number(j.frame?.resx)||0,height:Number(j.frame?.resy)||0,clients:clients.length,renderObserved:clients.some(v=>v.processes.some(p=>p?.process_name==='scanRenderQ'||/render/i.test(String(p?.process_name||''))))};
  };
  return {role,frameStats,resize,viewerSocket,viewerAuthFile,nativeScale:displayProfile.uiScale,browserEnv:{DISPLAY:display,XAUTHORITY:authFile,XDG_SESSION_TYPE:'x11',WAYLAND_DISPLAY:''},browserArgs:['--ozone-platform=x11','--kiosk',`--force-device-scale-factor=${displayProfile.uiScale}`],async prepareBrowserProfile(profilePath,options){await initializeKasmBrowserProfile(profilePath,displayProfile.preferences,options);},async close(){await role?.close().catch(()=>{});await stop();}};
 }catch(e){await stop();throw e;}
}
