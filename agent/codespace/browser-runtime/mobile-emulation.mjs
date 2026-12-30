// Own one CDP session per page for as long as mobile emulation is active.
// Closing that session resets metrics and touch in Chromium; never detach
// after applying the override. All calls remain inside the browser container.
export async function startMobileEmulation(context,{viewport,deviceScaleFactor,nativeScale=1,onError=()=>{}}){
 // The X11 framebuffer is already sized in physical pixels by Kasm. Keep
 // Chromium's native visible surface intact and scale the emulated CSS view
 // to that surface; DPR alone does not set the visible view's render scale.
 const renderScale=deviceScaleFactor/nativeScale;
 let activeViewport=viewport;
 const records=new WeakMap();
 const update=page=>{
  if(page.isClosed())return Promise.resolve();
  let entry=records.get(page);
  if(!entry){entry={cdp:null,tail:Promise.resolve()};records.set(page,entry);page.once('close',()=>records.delete(page));}
  // New-page and resize events can overlap. Serialize overrides for a page;
  // take the current logical viewport when each queued update begins.
  entry.tail=entry.tail.then(async()=>{
   if(page.isClosed())return;
   const vp=activeViewport;
   try{
    if(vp.width>540){
     if(entry.cdp){await entry.cdp.detach();entry.cdp=null;}
     return;
    }
    entry.cdp??=await context.newCDPSession(page);
    await entry.cdp.send('Emulation.setDeviceMetricsOverride',{width:vp.width,height:vp.height,deviceScaleFactor,mobile:true,screenWidth:vp.width,screenHeight:vp.height,dontSetVisibleSize:true,scale:renderScale});
    await entry.cdp.send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:5});
   }catch{
    const cdp=entry.cdp;entry.cdp=null;
    await cdp?.detach().catch(()=>{});
    if(!page.isClosed())onError();
   }
  });
  return entry.tail;
 };
 context.on('page',page=>{void update(page);});
 await Promise.all(context.pages().map(update));
 return {async resize(nextViewport){activeViewport=nextViewport;await Promise.all(context.pages().map(update));}};
}
