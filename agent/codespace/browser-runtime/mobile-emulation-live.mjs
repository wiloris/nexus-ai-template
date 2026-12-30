// Actual Chromium regression. Uses a disposable profile and only local data URLs.
import assert from 'node:assert/strict';
import {chromium} from 'playwright';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {startMobileEmulation} from './mobile-emulation.mjs';
const exe=process.env.NEXUS_QA_CHROMIUM;
if(!exe)throw Error('NEXUS_QA_CHROMIUM required');
const dir=await mkdtemp(join(tmpdir(),'nexus-mobile-emulation-'));
let ctx;
const url='data:text/html,'+encodeURIComponent('<meta name="viewport" content="width=device-width, initial-scale=1"><button onclick="this.textContent=\'Clicked\'">Tap target</button>');
const read=page=>page.evaluate(()=>({width:visualViewport.width,height:visualViewport.height,dpr:devicePixelRatio,touch:navigator.maxTouchPoints}));
const expectMobile=async(page,w,h)=>{
 await page.waitForFunction(({w,h})=>visualViewport.width===w&&visualViewport.height===h&&devicePixelRatio===2&&navigator.maxTouchPoints===5,{w,h},{timeout:5000});
 assert.deepEqual(await read(page),{width:w,height:h,dpr:2,touch:5});
};
try{
 ctx=await chromium.launchPersistentContext(dir,{executablePath:exe,headless:true,chromiumSandbox:true,viewport:null,args:['--window-size=720,1354']});
 const first=ctx.pages()[0];await first.goto(url);
 const baseline=await read(first);
 assert.equal(baseline.touch,0);
 const failures=[];
 const mobile=await startMobileEmulation(ctx,{viewport:{width:360,height:677},deviceScaleFactor:2,onError:()=>failures.push('mobile emulation unavailable')});
 await expectMobile(first,360,677);
 // No new setup call: the override must survive navigation and remain attached.
 await first.reload();await expectMobile(first,360,677);
 // Playwright's locator.tap checks the context's initial hasTouch flag,
 // so exercise the browser's real CDP touch input on this emulated page.
 const input=await ctx.newCDPSession(first);
 const button=await first.getByRole('button',{name:'Tap target'}).boundingBox();
 assert.ok(button);
 const point={x:button.x+button.width/2,y:button.y+button.height/2};
 await input.send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[point]});
 await input.send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});
 await input.detach();
 await first.waitForFunction(()=>document.querySelector('button').textContent==='Clicked');
 await expectMobile(first,360,677);
 const second=await ctx.newPage();await second.goto(url);await expectMobile(second,360,677);
 await mobile.resize({width:360,height:512});
 await expectMobile(first,360,512);await expectMobile(second,360,512);
 // Orientation/desktop transition clears native override; mobile works again.
 await mobile.resize({width:720,height:512});
 await first.waitForFunction(()=>navigator.maxTouchPoints===0);
 assert.equal((await read(first)).dpr,baseline.dpr);
 const third=await ctx.newPage();await third.goto(url);assert.equal((await read(third)).touch,0);
 await mobile.resize({width:400,height:670});
 for(const page of [first,second,third])await expectMobile(page,400,670);
 await second.close();await mobile.resize({width:360,height:677});
 await expectMobile(first,360,677);await expectMobile(third,360,677);
 assert.deepEqual(failures,[]);
 console.log('PASS real Chromium: retained mobile metrics/touch across reload, tab, resize, desktop/mobile transition, and actual button tap',JSON.stringify(await read(first)));
}finally{await ctx?.close();await rm(dir,{recursive:true,force:true});}
