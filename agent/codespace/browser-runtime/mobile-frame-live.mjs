// Real rendered-view acceptance: verify the physical canvas, not just DOM metrics.
// Local run uses headless Chromium; the release workflow runs headed Chrome on
// the existing Kasm X11 runtime, with a disposable profile and no network.
import assert from 'node:assert/strict';
import {chromium} from 'playwright';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const exec=promisify(execFile);
import {startMobileEmulation} from './mobile-emulation.mjs';
const exe=process.env.NEXUS_QA_CHROMIUM;
if(!exe)throw Error('NEXUS_QA_CHROMIUM required');
const headed=process.env.NEXUS_QA_HEADED_KASM==='1';
const url='data:text/html,'+encodeURIComponent(`<meta name="viewport" content="width=device-width, initial-scale=1"><style>
html,body{margin:0;width:100%;height:100%;background:#000}.box{position:fixed;width:50vw;height:50vh}
.a{left:0;top:0;background:#f00}.b{right:0;top:0;background:#0f0}.c{left:0;bottom:0;background:#00f}.d{right:0;bottom:0;background:#ff0}
</style><div class="box a"></div><div class="box b"></div><div class="box c"></div><div class="box d"></div>`);
const colors=[[255,0,0],[0,255,0],[0,0,255],[255,255,0]];
async function readFrame(page,cdp){
 const {data}=await cdp.send('Page.captureScreenshot',{format:'png',fromSurface:false});
 return page.evaluate(async png=>{
  const img=new Image();img.src='data:image/png;base64,'+png;await img.decode();
  const canvas=document.createElement('canvas');canvas.width=img.width;canvas.height=img.height;
  const g=canvas.getContext('2d');g.drawImage(img,0,0);
  const samples=[];
  for(const y of [.1,.4,.6,.9])for(const x of [.1,.4,.6,.9])samples.push(Array.from(g.getImageData(Math.floor(img.width*x),Math.floor(img.height*y),1,1).data).slice(0,3));
  return {width:img.width,height:img.height,samples};
 },data);
}
async function assertFull(page,cdp,vp,dpr,kasm){
 try{await page.waitForFunction(({vp,dpr})=>Math.abs(innerWidth-vp.width)<=1&&Math.abs(innerHeight-vp.height)<=1&&screen.width===vp.width&&screen.height===vp.height&&Math.abs(devicePixelRatio-dpr)<0.001&&navigator.maxTouchPoints===5,{vp,dpr},{timeout:5000});}
 catch(error){console.error('Observed mobile metrics',JSON.stringify(await page.evaluate(()=>({innerWidth,innerHeight,dpr:devicePixelRatio,screenWidth:screen.width,screenHeight:screen.height,touch:navigator.maxTouchPoints,scale:visualViewport.scale}))), 'expected',JSON.stringify({vp,dpr}));throw error;}
 const expected={width:Math.ceil(vp.width*dpr),height:Math.ceil(vp.height*dpr),samples:[]};
 for(let y=0;y<4;y++)for(let x=0;x<4;x++)expected.samples.push(colors[(y>=2?2:0)+(x>=2?1:0)]);
 if(kasm){const {stdout}=await exec('/usr/bin/xrandr',['--query'],{env:{...process.env,...kasm.browserEnv}});assert.ok(stdout.includes(`VNC-0 connected ${expected.width}x${expected.height}+0+0`),'the X11 framebuffer must match the requested physical dimensions');}
 // Chromium rounds the native RenderWidgetHost surface at fractional host
 // scale; the XRandR framebuffer is still exact. Permit only one pixel for
 // that case; all color samples must match, even on a narrow device.
 const tolerance=kasm&&kasm.nativeScale!==1?1:0;
 const matches=r=>Math.abs(r.width-expected.width)<=tolerance&&Math.abs(r.height-expected.height)<=tolerance&&JSON.stringify(r.samples)===JSON.stringify(expected.samples);
 let result;
 for(let i=0;i<20;i++){result=await readFrame(page,cdp);if(matches(result))break;await page.waitForTimeout(100);}
 assert.ok(matches(result),`native rendered surface must fill all four quadrants: ${JSON.stringify({result,expected,tolerance})}`);
 console.log('PASS full physical frame',expected.width+'x'+expected.height,`CSS ${vp.width}x${vp.height}@${dpr}`,`native surface ${result.width}x${result.height}`,'16/16 color samples');
}
const frameFailures=[];
for(const dpr of (headed?[2,3,1]:[2,3])){
 const dir=await mkdtemp(join(tmpdir(),'nexus-mobile-frame-'));
 let ctx,kasm;const vp={width:360,height:677};
 try{
  if(headed){const {startKasmLiveRuntime}=await import('./kasm-live-runtime.mjs');kasm=await startKasmLiveRuntime({sessionDir:dir,viewport:vp,scale:dpr});await kasm.prepareBrowserProfile(join(dir,'profile'),{privateProfile:true});}
  ctx=await chromium.launchPersistentContext(join(dir,'profile'),{executablePath:exe,headless:!headed,chromiumSandbox:true,viewport:null,...(headed?{env:{...process.env,...kasm.browserEnv},args:kasm.browserArgs}:{args:[`--window-size=${vp.width*dpr},${vp.height*dpr+87}`,'--force-device-scale-factor=1']})});
  const page=ctx.pages()[0];await page.goto(url);
  const failures=[];
  const mobile=await startMobileEmulation(ctx,{viewport:vp,deviceScaleFactor:dpr,nativeScale:kasm?.nativeScale??1,onError:()=>failures.push('mobile emulation unavailable')});
  const cdp=await ctx.newCDPSession(page);
  await assertFull(page,cdp,vp,dpr,kasm);
  if(headed){
   const next={width:360,height:512};await kasm.resize(next);await mobile.resize(next);
   await assertFull(page,cdp,next,dpr,kasm);
  }
  await page.reload();await assertFull(page,cdp,headed?{width:360,height:512}:vp,dpr,kasm);
  assert.deepEqual(failures,[]);
 }catch(error){frameFailures.push(dpr);console.error('FAIL frame case DPR',dpr,error);}
 finally{await ctx?.close();await kasm?.close();await rm(dir,{recursive:true,force:true});}
}
assert.deepEqual(frameFailures,[],'every density must fill the native frame');
