const KEY='nhAssignmentCache';
const MAX_AGE=120*864e5;   // v43: opdrachten die 120 dagen niet zijn bijgewerkt opruimen
const MAX_ITEMS=400;       // en nooit meer dan 400 opdrachten bewaren
let mem=null;              // kopie in het geheugen van de worker: niet bij elke vraag de hele opslag lezen
const load=()=>mem?Promise.resolve(mem):new Promise(res=>chrome.storage.local.get([KEY],r=>{mem=r?.[KEY]||{};res(mem);}));
const prune=all=>{const now=Date.now();let e=Object.entries(all).filter(([,v])=>v&&now-(v.updated||0)<MAX_AGE);if(e.length>MAX_ITEMS)e=e.sort((a,b)=>(b[1].updated||0)-(a[1].updated||0)).slice(0,MAX_ITEMS);return Object.fromEntries(e);};
chrome.storage.onChanged.addListener((ch,area)=>{if(area==='local'&&ch[KEY])mem=ch[KEY].newValue||{};});
chrome.runtime.onMessage.addListener((m,sender,sendResponse)=>{
  if(m?.nh==='cache-get'){
    load().then(cache=>sendResponse({ok:true,cache})); return true;
  }
  // v45: voortgang van een registratie doorgeven aan het bovenste frame van hetzelfde tabblad.
  if(m?.nh==='reg-step'){ if(sender?.tab?.id!=null) chrome.tabs.sendMessage(sender.tab.id,m,{frameId:0}).catch(()=>{}); return; }
  // v45: opdracht die zich onder een ander nummer meldde ook onder het kolomnummer bewaren.
  if(m?.nh==='cache-alias'){
    const from=String(m.from||''), to=String(m.to||'');
    if(!/^\d+$/.test(from)||!/^\d+$/.test(to)){sendResponse({ok:false});return;}
    load().then(cur=>{if(!cur[from]){sendResponse({ok:false});return;}const all=prune({...cur,[to]:{...cur[from],elementId:to}});mem=all;chrome.storage.local.set({[KEY]:all},()=>{sendResponse({ok:!chrome.runtime.lastError});if(sender?.tab?.id!=null)chrome.tabs.sendMessage(sender.tab.id,{nh:'cache-changed'},{frameId:0}).catch(()=>{});});});
    return true;
  }
  if(m?.nh==='cache-put'){
    const c=m.cache, id=String(c?.elementId||'');
    if(!/^\d+$/.test(id)||!Array.isArray(c?.rows)){sendResponse({ok:false,error:'ongeldige cache'});return;}
    load().then(cur=>{const all=prune({...cur,[id]:c});mem=all;chrome.storage.local.set({[KEY]:all},()=>{const e=chrome.runtime.lastError;if(e){mem=null;sendResponse({ok:false,error:e.message});return;}sendResponse({ok:true});chrome.tabs.query({url:'https://*.itslearning.com/*'},tabs=>tabs.forEach(t=>chrome.tabs.sendMessage(t.id,{nh:'cache-changed'},{frameId:0}).catch(()=>{})));});});
    return true;
  }
});
