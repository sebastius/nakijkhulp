// itslearning Nakijkhulp versie 59
// Draait in alle itslearning-frames.
// - Bovenste frame (beoordelingsoverzicht): knop, paneel, statuscontrole en filter.
// - assignment.itslearning.com (opdracht in nakijkmodus): meldt concept / definitief / nieuw / beoordeeld aan het bovenste frame.
// - Overige subframes: beantwoorden alleen fingerprint-verzoeken (diagnose), en alleen als diagnose aan staat.
// Beveiliging (v24): berichten tussen frames alleen van en naar itslearning, links en adressen alleen naar
// https://*.itslearning.com, back-ups worden gecontroleerd voordat ze worden teruggezet.
(() => {
  if (window.__nh59) return;
  window.__nh59 = 1;

  const VER = '59';
  const isTop = window === window.top;
  const n = s => (s || '').replace(/\s+/g, ' ').trim();
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const store = (typeof chrome !== 'undefined' && chrome.storage?.local) || null;

  // Alleen https en alleen itslearning.com of een subdomein daarvan.
  const isItslHost = h => h === 'itslearning.com' || /\.itslearning\.com$/i.test(h || '');
  const isItslUrl = u => { try { const x = new URL(u, location.href); return x.protocol === 'https:' && isItslHost(x.hostname); } catch (e) { return false; } };
  const isItslOrigin = o => { try { const x = new URL(o); return x.protocol === 'https:' && isItslHost(x.hostname) && x.origin === o; } catch (e) { return false; } };
  const ALLOWED_STATES = /^(concept|definitief|nieuw|beoordeeld|onvolledig|onbekend)$/;
  const BAD_KEYS = /^(__proto__|constructor|prototype)$/;
  const KEY_RX = /^[\w-]{1,64}:[\w-]{1,64}$/; // learningToolElementId:ViewPersonId

  // Haal gevoelige gegevens weg voordat iets naar het klembord gaat.
  const SECRET_FIELDS = /^(__VIEWSTATE|__EVENTVALIDATION|__ITSL_CSRF_TOKEN__|__VIEWSTATEGENERATOR|access_token|access_token_ttl)$/i;
  const redact = s => (s || '')
    .replace(/[\w.+-]+(?:@|%40)[\w-]+\.[\w.-]+/gi, '[email]')
    .replace(/(Signature|Token|SyncKey|Ticket|code|state|ApiSessionId|access_token|UserName|FirstName|LastName)=[^&"'\s]+/gi, '$1=[weg]')
    .replace(/\/wE[A-Za-z0-9+/=]{40,}/g, '[viewstate]')
    // persoonsnummers van studenten
    .replace(/((?:View)?PersonId(?:%22|&quot;|")?\s*(?:%3A|:|=)\s*(?:%22|&quot;|")?)\d+/gi, '$1[id]')
    .replace(/(data-personid=(?:\\?"|&quot;)?)\d+/gi, '$1[id]');

  // ---------- Fingerprint van één document (diagnose) ----------
  function collect(d, label) {
    const url = redact(d.location?.href || '');
    const attrs = e => [...e.attributes]
      .filter(a => !(a.name === 'value' && SECRET_FIELDS.test(e.name || e.id || '')))
      .map(a => `${a.name}=${JSON.stringify(redact(a.value).slice(0, 300))}`).sort().join(' ');
    const KEY = /status|state|draft|concept|submit|inlever|ingeleverd|complete|final|attempt|assessment|answer|result|response|save|submission|beoordeel|goedgekeurd|voltooid|gestart|bezig/i;

    let rows = [];
    [...d.querySelectorAll('*')]
      .filter(e => !/^(HTML|BODY|HEAD)$/.test(e.tagName) && !(e.tagName === 'INPUT' && e.type === 'hidden') && !e.closest('#nh-panel,#nh-launch'))
      .filter(e => e.matches('input,button,a,form,select,span,div,td,li,p,label') || [...e.attributes].some(a => a.name.startsWith('data-')))
      .forEach(e => {
        const own = n([...e.childNodes].filter(c => c.nodeType === 3).map(c => c.textContent).join(' '));
        const t = n(e.innerText || e.value || '').slice(0, 200);
        const a = attrs(e);
        if (/^(DIV|SPAN|TD|LI|P|LABEL)$/.test(e.tagName) && !KEY.test(a + ' ' + own)) return;
        if (KEY.test(a + ' ' + t)) rows.push(`<${e.tagName.toLowerCase()} ${a}> ${t}`);
      });
    d.querySelectorAll('input[type="hidden"]').forEach(e => {
      if (SECRET_FIELDS.test(e.name || e.id || '')) return;
      rows.push(`HIDDEN name=${JSON.stringify(e.name)} id=${JSON.stringify(e.id)} value=${JSON.stringify(redact(e.value || '').slice(0, 300))}`);
    });

    const scripts = [...d.scripts].map(x => x.textContent || '').join('\n').slice(0, 400000);
    const rx = /(.{0,120}(?:status|state|draft|concept|submit|submission|attempt|assessment|answer|response|result|complete|final).{0,200})/ig;
    let m, ss = [];
    while ((m = rx.exec(scripts)) && ss.length < 40) ss.push(redact(n(m[1])));

    rows = [...new Set(rows)].slice(0, 160);
    ss = [...new Set(ss)];
    const frames = [...d.querySelectorAll('iframe,frame,embed,object')].map(f => {
      const raw = f.getAttribute('src') || f.getAttribute('data') || (f.srcdoc ? '(srcdoc)' : '(leeg)');
      let where = raw;
      try { const u = new URL(raw, d.location.href); where = `${u.origin}${u.pathname} params=[${[...u.searchParams.keys()].join(',')}]`; } catch (e) { }
      return `<${f.tagName.toLowerCase()} id=${JSON.stringify(f.id)} name=${JSON.stringify(f.name || '')} class=${JSON.stringify(f.className || '')}> ${where}`;
    });
    return [
      `===== FRAME: ${label} =====`,
      `ORIGIN=${d.location?.origin || ''}`,
      '--- IFRAMES ---', ...frames,
      `URL=${url}`,
      `TITLE=${d.title || ''}`,
      `VISIBLE=${redact(n(d.body?.innerText || '').replace(n(d.querySelector('#nh-panel')?.innerText || '') || '\u0000', '').replace(n(d.querySelector('#nh-launch')?.innerText || '') || '\u0000', '')).slice(0, 4000)}`,
      '--- ELEMENTS ---', ...rows,
      '--- SCRIPT SNIPPETS ---', ...ss
    ].join('\n');
  }

  // ---------- Subframes ----------
  if (!isTop) {
    // Diagnose staat standaard uit. Alleen als hij aan staat, en alleen op verzoek van het bovenste
    // itslearning-venster, stuurt een subframe zijn fingerprint terug, en dan alleen naar dat venster.
    let diagOn = false;
    try {
      store?.get(['nhDiag'], r => { diagOn = r?.nhDiag === true; });
      chrome.storage?.onChanged?.addListener((ch, area) => { if (area === 'local' && ch.nhDiag) diagOn = ch.nhDiag.newValue === true; });
    } catch (e) { }
    window.addEventListener('message', e => {
      if (e.data?.nh !== 'fp-req' || !diagOn) return;
      if (e.source !== window.top || !isItslOrigin(e.origin)) return;
      if (typeof e.data.id !== 'string' || !/^[a-z0-9]{4,20}$/.test(e.data.id)) return;
      let text;
      try { text = collect(document, location.hostname + location.pathname); }
      catch (err) { text = `===== FRAME: ${location.hostname} =====\nFOUT: ${err.message}`; }
      e.source.postMessage({ nh: 'fp-res', id: e.data.id, text }, e.origin);
    });

    // Statusberichten gaan alleen naar het bovenste venster als dat itslearning is.
    // Handdruk: vraag het bovenste venster om zich te melden; zijn origin (gecontroleerd) wordt het doel.
    // Het hallo-bericht zelf bevat geen gegevens.
    let topOrigin = '';
    const pendingMsgs = [];
    const toTop = msg => { if (topOrigin) window.top.postMessage(msg, topOrigin); else pendingMsgs.push(msg); };
    const onAck = e => {
      if (e.data?.nh !== 'hello-ack' || e.source !== window.top || !isItslOrigin(e.origin)) return;
      topOrigin = e.origin;
      window.removeEventListener('message', onAck);
      pendingMsgs.splice(0).forEach(m => window.top.postMessage(m, topOrigin));
    };

    // v45: voortgangsmeldingen voor de registratie. Het bovenste frame gebruikt ze alleen tijdens het registreren.
    const regStep = (step, extra = {}) => { try { chrome.runtime.sendMessage({ nh: 'reg-step', step: String(step).slice(0, 200), host: location.hostname, path: location.pathname.slice(0, 120), ...extra }, () => void chrome.runtime.lastError); } catch (e) { } };
    if (/LoginSSO/i.test(location.pathname)) regStep('inloggen bij de opdrachtomgeving…');
    else if (/learningToolElement/i.test(location.pathname + location.search)) regStep('opdracht openen in itslearning…');
    else if (location.hostname === 'assignment.itslearning.com' && /\/Read\.aspx/i.test(location.pathname) && !(document.querySelector('tr[data-id]') || document.querySelector('#ctl00_Content_ResultsGrid_GTB_FilterByDropDownList, [id^="ctl00_Content_ResultsGrid"]')))
      regStep('opdrachtpagina bereikt, maar daarop staat geen overzicht van inleveringen', { soft: true });
    else if (location.hostname === 'assignment.itslearning.com' && !/\/Read\.aspx/i.test(location.pathname))
      regStep(`opdrachtomgeving bereikt, maar niet het overzicht (${location.pathname.slice(0, 60)})`, { soft: true });

    // Een handmatig geopende assignment-overzichtspagina registreert zichzelf en scant lokaal.
    if (location.hostname === 'assignment.itslearning.com' && /\/Read\.aspx/i.test(location.pathname) && (document.querySelector('tr[data-id]') || document.querySelector('#ctl00_Content_ResultsGrid_GTB_FilterByDropDownList, [id^="ctl00_Content_ResultsGrid"]'))) {
      const html=document.documentElement.innerHTML;
      const elementId=(html.match(/LearningToolElementId[=&quot;"'%: ]+(\d+)/i)||html.match(/ElementId[=&quot;"'%: ]+(\d+)/i))?.[1]||'';
      const parseDate=t=>{const m=n(t).match(/^(\d{1,2})-(\d{1,2})-(\d{4})\s+(\d{1,2}):(\d{2})$/);if(!m)return 0;const d=new Date(+m[3],+m[2]-1,+m[1],+m[4],+m[5]);return Number.isNaN(+d)?0:+d};
      const rowsOf=d=>{const rows=[];let completed=false,count=0;for(const tr of d.querySelectorAll('tr[data-id]')){count++;const td=tr.querySelectorAll('td'),status=n(tr.querySelector('.ccl-submission-status')?.textContent).toLowerCase();if(status==='voltooid')continue; /* v56: niet stoppen, statussen staan door elkaar */const name=n(tr.querySelector('.as-person-reference-name')?.textContent||td[1]?.textContent||''),uid=String(tr.dataset.id||''),date=status==='ingeleverd'?parseDate(td[4]?.textContent||''):0,checked=status==='ingeleverd'?parseDate(td[5]?.textContent||''):0;const lk=[...tr.querySelectorAll('a[href]')].filter(a=>!a.closest('.as-person-reference')&&isItslUrl(a.href)),href=(lk.find(a=>/assess|answer|submission|read\.aspx|view/i.test(a.href))||lk[0])?.href||'';if(uid&&status)rows.push({uid,name,status,date,checked,href})}return{rows,completed,count}};
      const formData=d=>{const f=d.querySelector('form'),b=new URLSearchParams();f?.querySelectorAll('input[name],select[name],textarea[name]').forEach(el=>{if(el.disabled||((el.type==='checkbox'||el.type==='radio')&&!el.checked))return;if(el.tagName==='SELECT')[...el.selectedOptions].forEach(o=>b.append(el.name,o.value));else b.append(el.name,el.value||'')});return b};
      const bodyOf=(d,page)=>{const b=formData(d);b.set('__EVENTTARGET','ctl00$Content$ResultsGrid');b.set('__EVENTARGUMENT','');b.set('ctl00$Content$ResultsGrid$HPN',String(page));b.set('ctl00$Content$ResultsGrid$HPS','100');b.set('ctl00$Content$ResultsGrid$HSO','AssessmentStatusItemTitle:desc');b.set('ctl00$Content$ResultsGrid$HCO','Name,ExtraInfoValue,Status,Submitted,Reviewed,Assessment,PlagiarismStatus');return b};
      const filterBody=d=>{const b=formData(d);b.set('ctl00$Content$ResultsGrid$GTB$FilterByDropDownList','2');b.set('__EVENTTARGET','ctl00$Content$ResultsGrid$GTB$FilterByDropDownList');b.set('__EVENTARGUMENT','');return b};
      regStep('overzicht van inleveringen geopend');
      (async()=>{if(!elementId){regStep('opdrachtnummer niet gevonden op de overzichtspagina',{fail:true});return;}if(!store)return;try{let d=document,url=location.href,page=1,all=new Map();const sel=d.querySelector('#ctl00_Content_ResultsGrid_GTB_FilterByDropDownList');if(sel&&sel.value!=='2'){regStep('filter op ingeleverd zetten…');const fr=await fetch(url,{method:'POST',credentials:'include',cache:'no-store',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:filterBody(d).toString()});if(!fr.ok)throw new Error(`filter HTTP ${fr.status}`);url=fr.url;d=new DOMParser().parseFromString(await fr.text(),'text/html')}while(page<=20){regStep(`pagina ${page} met inleveringen lezen…`);const part=rowsOf(d);part.rows.forEach(r=>all.set(r.uid,r));if(part.count<100)break;page++;const r=await fetch(url,{method:'POST',credentials:'include',cache:'no-store',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:bodyOf(d,page).toString()});if(!r.ok)throw new Error(`HTTP ${r.status}`);url=r.url;d=new DOMParser().parseFromString(await r.text(),'text/html')}const cache={elementId,url:location.href,updated:Date.now(),rows:[...all.values()]};regStep(`${cache.rows.length} studenten gevonden, opslaan…`);await new Promise((resolve,reject)=>chrome.runtime.sendMessage({nh:'cache-put',cache},r=>{const e=chrome.runtime.lastError;if(e)reject(new Error(e.message));else if(!r?.ok)reject(new Error(r?.error||'cache-put mislukt'));else resolve()}));regStep('opgeslagen',{done:true,elementId});console.info(`[Nakijkhulp] opdracht ${elementId} CENTRAAL OPGESLAGEN: ${cache.rows.filter(r=>r.status==='ingeleverd').length} ingeleverd`)}catch(e){regStep('fout: '+(e?.message||e),{fail:true});console.warn('[Nakijkhulp] lokale opdrachtscan mislukt',e)}})();
      return;
    }

    // Statusmelder in de nakijkweergave van de opdracht.
    if (location.hostname === 'assignment.itslearning.com') {
      window.addEventListener('message', onAck);
      let hellos = 0;
      const hello = () => { if (topOrigin || hellos++ > 60) return; try { window.top.postMessage({ nh: 'hello' }, '*'); } catch (e) { } setTimeout(hello, 500); };
      hello();
      const param = name => { for (const [k, v] of new URLSearchParams(location.search)) if (k.toLowerCase() === name) return v; return ''; };
      let vpid = '';
      try { vpid = String(JSON.parse(param('extraqueryparams') || '{}').ViewPersonId || ''); } catch (e) { }
      const t0 = Date.now();
      let graderSince = 0, sent = false;
      const check = () => {
        if (sent) return;
        const grader = document.querySelector('#as-assessment-items, .as-grader-answer-container');
        // Alleen de eigen CSS van het element; een ingeklapte zijbalk mag de uitkomst niet beïnvloeden.
        const shown = el => !!el && getComputedStyle(el).display !== 'none' && getComputedStyle(el).visibility !== 'hidden';
        const dw = document.querySelector('#DraftWarning_container');
        const isDraft = dw && /concept/i.test(dw.textContent || '') && getComputedStyle(dw).display !== 'none';
        // Huidig cijfer (leesweergave) en modus van het nakijkpaneel.
        const grade = n(document.querySelector('#as-assessment-items-text')?.textContent || '');
        const graded = !!grade && !/niet beoordeeld/i.test(grade);
        const saveBtn = document.querySelector('#as-assessment-save'), editBtn = document.querySelector('#as-assessment-edit');
        const selReq = document.querySelector('#as-assessment-items')?.hasAttribute('aria-required');
        let editMode = shown(saveBtn) && !shown(editBtn);
        let readMode = shown(editBtn) && !shown(saveBtn);
        if (!editMode && !readMode) { editMode = !!selReq; readMode = !selReq; } // reserve: keuzelijst is verplicht in bewerkmodus
        let state = null;
        if (grader && isDraft) state = 'concept';
        else if (grader && (editMode || readMode)) {
          if (!graderSince) graderSince = Date.now();
          // even wachten: conceptmelding en modus worden soms na het laden nog aangepast
          if (Date.now() - graderSince > 800) {
            // Bij een antwoord dat (opnieuw) beoordeeld moet worden maakt itslearning de cijferkeuzelijst verplicht
            // (aria-required). Bewerkmodus alleen is niet genoeg: "Onvolledig" staat ook in bewerkmodus.
            const incomplete = document.querySelector('#as-assessment-complete')?.value === 'false';
            if (!graded) state = 'definitief';
            else if (selReq) state = 'nieuw';
            else state = incomplete ? 'onvolledig' : 'beoordeeld';
          }
        }
        if (state) {
          sent = true;
          toTop({ nh: 'status', state, vpid, grade });
        } else if (Date.now() - t0 < 12000) setTimeout(check, 400);
        else {
          sent = true; // niet kunnen bepalen: meld dat direct, dan hoeft de plugin niet te wachten
          const why = !document.querySelector('#as-assessment-items, .as-grader-answer-container') ? 'nakijkweergave niet gevonden' : 'modus niet te bepalen';
          toTop({ nh: 'status', state: 'onbekend', vpid, grade, why });
        }
      };
      check();
    }
    return;
  }

  // ---------- Bovenste frame ----------
  let items = [], mode = 'student', hideConcepts = true, checkGraded = true, includeFull = false, diagOn = false;
  // key -> {s:'concept'|'definitief'|'nieuw'|'beoordeeld'|'onbekend', t:timestamp, g:cijfer in overzicht}
  let statuses = {};
  const probes = new Map();          // key -> {f: iframe, timer}
  let queue = [];
  const CONCEPT_TTL = 30 * 60 * 1000;  // concept na 30 min opnieuw controleren
  // Hoe vaak een beoordeelde opdracht (zelfde cijfer) opnieuw gecontroleerd wordt op een nieuwe versie. Instelbaar in het paneel.
  const INTERVALS = { '1': ['elk uur', 3600e3], '4': ['elke 4 uur', 4 * 3600e3], '24': ['1× per dag', 24 * 3600e3], '0': ['alleen handmatig', Infinity] };
  let gradedEvery = '4';
  const DETECT_V = 2;                  // ophogen als de herkenning van beoordeelde opdrachten verandert
  const NEW_TTL = 10 * 60 * 1000;       // 'nieuwe versie' vaker opnieuw: na jouw beoordeling moet hij verdwijnen
  const UNKNOWN_TTL = 15 * 60 * 1000;  // mislukte controle pas na 15 min automatisch opnieuw
  const PARALLEL = 4, PROBE_TIMEOUT = 25000, RETRY_TIMEOUT = 45000;
  const retried = new Set(); // opdrachten die deze paginaweergave al een herkansing kregen
  const DAY = 864e5;
  const waitByKey = new Map();
  let columnStatus = 'Opdrachtkolommen zoeken…', columnBusy = false, columnDone = 0, columnTotal = 0, columnSubmitted = 0, columnMatched = 0;
  let columnAbort = null;
  let cachedItems = [];
  let regRunning=false, regFrame=null, regTimer=0;
  const regLog = new Map(); // v45: id -> {task, ok, step, why}
  let regCur = null;        // v45: {id, task, ix, total, step, t0, finish}
  const regTried = new Map(); // v49: opdracht -> tijdstip van de laatste poging (geen eindeloze lus, wel periodiek bijwerken)
  const CACHE_TTL = 15 * 60 * 1000; // v49: inleveroverzicht van een opdracht na 15 minuten opnieuw lezen
  let dirty = new Set();            // v49: opdrachten die je sinds de vorige keer hebt geopend: als eerste bijwerken
  const triedRecently = id => Date.now() - (regTried.get(id) || 0) < CACHE_TTL;
  const needsRead = (cache, id) => {
    if (api.loaded) { // v55
      const sg = api.sig.get(String(id)) || '';
      if (!sg) return false;                                   // geen inleveringen zonder beoordeling: niets te lezen
      if (triedSig.get(String(id)) === sg && !dirty.has(String(id))) return false; // deze stand al geprobeerd
      return !cache[id] || colSig[id] !== sg || dirty.has(String(id));
    }
    return !triedRecently(id) && (!cache[id] || dirty.has(id) || Date.now() - (cache[id].updated || 0) > CACHE_TTL);
  };
  const parseNlDate = text => { const m = n(text).match(/^(\d{1,2})-(\d{1,2})-(\d{4})\s+(\d{1,2}):(\d{2})$/); if (!m) return 0; const d = new Date(+m[3],+m[2]-1,+m[1],+m[4],+m[5]); return Number.isNaN(+d)?0:+d; };
  const waitInfo = date => ({ date, days: Math.max(0, Math.floor((Date.now()-date)/DAY)) });
  // v43: 0-6 dagen groen, 7-13 geel, 14+ rood, meer dan 14 dagen met uitroepteken.
  const waitMark = w => { if (!w) return ''; const level=w.days>=14?'red':w.days>=7?'yellow':'green', old=w.days>14; return `<span class="nh-wait nh-wait-${level}" title="${w.days} ${w.days===1?'dag':'dagen'} geleden ingeleverd · ${new Date(w.date).toLocaleString('nl-NL')}">${old?'<b>!</b>':''}${w.days}d</span>`; };

  // Sleutel = learningToolElementId:ViewPersonId, uit een ContentArea-link of een directe URL.
  function parseLink(href) {
    try {
      const u = new URL(href, location.origin);
      const inner = new URL(u.searchParams.get('TextURL') || u.href, location.origin);
      if (!isItslUrl(u.href) || !isItslUrl(inner.href)) return null; // nooit een adres buiten itslearning
      const el = inner.searchParams.get('learningToolElementId');
      const vp = JSON.parse(inner.searchParams.get('extraQueryParams') || '{}').ViewPersonId;
      const key = `${el}:${vp}`;
      if (el && vp && KEY_RX.test(key)) return { key, inner: inner.href, vpid: String(vp) };
    } catch (e) { }
    return null;
  }

  const itemOf = key => items.find(x => x.key === key);
  const fresh = key => {
    const st = statuses[key], it = itemOf(key);
    if (!st || !it) return false;
    const age = Date.now() - st.t;
    if (st.s === 'onbekend') return age < UNKNOWN_TTL;
    if (it.kind === 'open') {
      if (st.s === 'definitief') return true;
      if (st.s === 'concept') return age < CONCEPT_TTL;
      return false;
    }
    // beoordeeld item: alleen geldig als het cijfer in het overzicht niet veranderd is
    if (!/^(nieuw|beoordeeld|onvolledig|concept)$/.test(st.s) || st.g !== it.gkey) return false;
    if (st.v !== DETECT_V) return false; // uitkomst van een oudere herkenningsregel: opnieuw controleren
    if (st.s === 'concept') return age < CONCEPT_TTL;
    if (st.s === 'nieuw') return age < NEW_TTL;
    return age < INTERVALS[gradedEvery][1];
  };
  const save = () => { try { store?.set({ nhStatus: Object.fromEntries(Object.entries(statuses).filter(([k]) => !k.startsWith('cache:'))), nhHide: hideConcepts, nhGraded: checkGraded, nhFull: includeFull, nhEvery: gradedEvery }); } catch (e) { console.warn('[Nakijkhulp] opslaan mislukt', e); } };

  function setStatus(key, s, why) {
    // Eerste mislukking: nog één keer proberen, via de volledige pagina en met meer tijd.
    if (s === 'onbekend' && !retried.has(key) && itemOf(key)) {
      retried.add(key);
      const p0 = probes.get(key);
      if (p0) { clearTimeout(p0.timer); p0.f?.remove(); probes.delete(key); }
      queue.push(key);
      pump();
      return;
    }
    statuses[key] = { s, t: Date.now(), g: itemOf(key)?.gkey || '', v: DETECT_V };
    if (s === 'onbekend') statuses[key].r = why || 'geen antwoord binnen de tijd';
    save();
    const p = probes.get(key);
    if (p) { clearTimeout(p.timer); p.f?.remove(); probes.delete(key); }
    paint();
    pump();
  }

  // Berichten van de statusmelder.
  // Alleen berichten van itslearning-frames tellen mee; ingesloten inhoud van derden wordt genegeerd.
  window.addEventListener('message', e => {
    if (!isItslOrigin(e.origin)) return;
    if (e.data?.nh === 'hello') { try { e.source?.postMessage({ nh: 'hello-ack' }, e.origin); } catch (err) { } return; }
    if (e.data?.nh !== 'status' || !ALLOWED_STATES.test(e.data.state)) return;
    let key = null;
    for (const [k, p] of probes) {
      try {
        const w = p.f?.contentWindow;
        if (w && (e.source === w || e.source?.parent === w || e.source?.parent?.parent === w)) { key = k; break; }
      } catch (err) { }
    }
    if (!key) key = parseLink(location.href)?.key; // jij opent zelf een opdracht: status meteen onthouden
    if (!key) return;
    if (e.data.vpid && !key.endsWith(':' + e.data.vpid)) return; // hoort niet bij deze student
    setStatus(key, e.data.state, typeof e.data.why === 'string' ? e.data.why.slice(0, 200) : '');
  });

  // Haalt de pagina op zonder hem te tonen en leest daaruit de link naar de opdracht zelf (assignment.itslearning.com).
  // Zo hoeft de zware itslearning-omlijsting niet in de achtergrond gerenderd te worden.
  async function directSrc(inner) {
    if (!isItslUrl(inner)) return null;
    try {
      const r = await fetch(inner, { credentials: 'include' });
      const d = new DOMParser().parseFromString(await r.text(), 'text/html');
      const f = d.querySelector('#ctl00_ContentPlaceHolder_ExtensionIframe, iframe.itsl-lte-expanded-iframe, iframe[src*="LoginSSO"]');
      const src = f?.getAttribute('src');
      if (src) { const u = new URL(src, inner); if (isItslUrl(u.href)) return u.href; }
    } catch (e) { console.warn('[Nakijkhulp] snelle route mislukt, val terug op volledige pagina', e); }
    return inner;
  }
  function pump() { }
  function checkAll(force) { if (force) { regTried.clear(); regLog.clear(); getCentralCache().then(c => { Object.keys(c).forEach(id => dirty.add(id)); scheduleColumns(0); }); } else scheduleColumns(); }
  const stateOf = x => {
    if (!x.key) return 'onbekend';
    if (fresh(x.key) || (statuses[x.key] && !probes.has(x.key) && !queue.includes(x.key))) return statuses[x.key].s;
    return (probes.has(x.key) || queue.includes(x.key)) ? 'bezig' : (statuses[x.key]?.s || 'onbekend');
  };
  // Open inleveringen: alles behalve (verborgen) concepten. Beoordeelde: alleen met nieuwe versie.
  const visible = x => x.kind === 'graded' ? stateOf(x) === 'nieuw' : stateOf(x) === 'definitief'; // v49: nieuwe versies weer tonen

  function btn() {
    let b = document.querySelector('#nh-launch');
    if (!b) {
      b = document.createElement('button');
      b.id = 'nh-launch'; b.innerHTML = '✓'; b.title = 'Nakijkhulp (sleep om te verplaatsen)';
      b.onclick = () => { if (!b.__nhDragged) toggle(); };
      document.body.appendChild(b);
      draggable(b, 'btn', () => true);
      place(b, pos.btn);
    }
    return b;
  }

  // Bewaar de huidige na-te-kijken-lijst (in paneelvolgorde) voor de navigatiebalk op de opdrachtpagina.
  let lastNav = '';
  const onGradebook = () => docs().some(d => /assessmentrecord/i.test(d.location?.pathname || ''));
  const displayItems = () => { const native=items.filter(visible); const cachedKeys=new Set(cachedItems.flatMap(x=>[x.key,x.navKey].filter(Boolean))); return [...native.filter(x=>!cachedKeys.has(x.key)),...cachedItems]; };
  function saveNav() {
    if (!store || !onGradebook() || mode === 'reg') return;
    const list = grouped(displayItems(), mode).flat().map(x => ({ k: x.navKey || x.key, h: x.href, s: x.student, t: taskLabel(x), g: x.i || x.task, kind: x.kind }));
    const nav = { mode, list, t: Date.now() };
    const sig = JSON.stringify([mode, list]);
    if (sig === lastNav) return;
    lastNav = sig;
    try { store.set({ nhNav: nav }); } catch (e) { }
  }

  // Werkt badge, celmarkering en (open) paneel bij.
  function paint() {
    saveNav();
    const shown = displayItems().length;
    const regTodo = mMods.size ? modOverview().todo : 0;
    btn().innerHTML = '✓' + (shown ? `<span class="nh-badge">${shown}</span>` : '') + (regTodo ? `<span class="nh-badge2" title="Modules te registreren">${regTodo}</span>` : '');
    items.forEach(x => {
      const s = stateOf(x);
      if (!x.cell) return;
      x.cell.classList.toggle('nh-concept', x.kind === 'open' && s === 'concept');
      x.cell.classList.toggle('nh-new', x.kind === 'graded' && s === 'nieuw');
      x.cell.title = x.kind === 'open' && s === 'concept' ? 'Nakijkhulp: nog concept, niet definitief ingeleverd'
        : x.kind === 'graded' && s === 'nieuw' ? 'Nakijkhulp: nieuwe versie ingeleverd na beoordeling' : '';
    });
    if (document.querySelector('#nh-panel')) render();
  }

  // Bovenste document plus alle ingesloten frames van hetzelfde domein (het overzicht staat soms in een frame).
  function docs() {
    const out = [];
    const walk = d => {
      out.push(d);
      d.querySelectorAll('iframe,frame').forEach(f => {
        if (f.classList.contains('nh-probe')) return;
        try { const cd = f.contentDocument; if (cd?.documentElement) walk(cd); } catch (e) { }
      });
    };
    walk(document);
    return out;
  }
  const cellsIn = d => [...d.querySelectorAll('td,[role="gridcell"]')].filter(c => !c.querySelector('td,[role="gridcell"]'));

  // known: alle cellen die deze paginaweergave gezien zijn, ook als het overzicht ze buiten beeld weer weggooit.
  const known = new Map();
  const pidVp = new Map(), colTpl = new Map(); // v51: personid -> ViewPersonId en per kolom een voorbeeldlink, uit alle cellen met een link
  function scan() {
    for (const x of known.values()) if (x.cell && !x.cell.isConnected) { x.cell = null; x.img = null; x.link = null; }
    docs().flatMap(cellsIn).forEach(c => {
      const link = c.querySelector('a[href]');
      const pl = parseLink(link?.href || '');
      if (!pl) return;
      { const [el0, vp0] = pl.key.split(':'), pid0 = c.querySelector('[data-personid]')?.dataset.personid; if (pid0) pidVp.set(String(pid0), vp0); if (!colTpl.has(el0)) colTpl.set(el0, link.href); } // v51
      const t = n(c.innerText);
      const im = [...c.querySelectorAll('img[alt]')].find(i => /ingeleverd\s+voor/i.test(i.alt || ''));
      const open = !t || t === '-' || t === '—';
      let pct = null, ok = !!im;
      if (ok && !open) {
        const pm = t.match(/(\d{1,3})\s*%/) || t.match(/^(\d{1,3})(?:[.,]\d+)?$/);
        pct = pm ? +pm[1] : null;
        // Goed = 100% of de beoordeling "Voldaan" (maar niet "Bijna voldaan" / "Niet voldaan").
        const voldaan = /(^|[^a-z])voldaan/i.test(t) && !/(niet|bijna)\s+voldaan/i.test(t);
        const full = (pct !== null && pct >= 100) || (pct === null && voldaan);
        if (!checkGraded) ok = false;
        else if (full && !includeFull) ok = false;
      }
      if (!ok) { known.delete(pl.key); return; } // zichtbaar en voldoet niet (meer)
      const m = (im.alt || '').match(/^Door\s+(.+?)\s+ingeleverd\s+voor\s+(.+)$/i);
      const d = c.querySelector('[data-personid]');
      known.set(pl.key, {
        cell: c, img: im, link: im.closest('a') || link, href: (im.closest('a') || link).href, key: pl.key, inner: pl.inner,
        kind: open ? 'open' : 'graded', grade: open ? '' : t, pct, gkey: open ? '' : (pct !== null ? pct + '%' : t.replace(/\s+/g, '').toLowerCase()),
        student: m?.[1]?.trim() || 'Student', task: m?.[2]?.trim() || 'Opdracht',
        p: d?.dataset.personid || '', i: d?.dataset.itemid || ''
      });
    });
    items = [...known.values()];
    try { scanModules(); } catch (e) { console.warn('[Nakijkhulp] modules lezen mislukt', e); }
    if (mCourse && mCourse !== rowsLoadedFor && onGradebook()) { rowsLoadedFor = mCourse; setTimeout(() => loadAllRows().then(() => { paint(); scheduleColumns(0); }), 800); } // v55
    const sig = items.map(x => x.key + '|' + x.gkey).sort().join(',');
    paint();
    if (sig !== lastSig) {
      lastSig = sig;
      clearTimeout(settleTimer);
      settleTimer = setTimeout(() => checkAll(false), 1500); // pas controleren als het overzicht klaar is met laden
    }
  }
  let lastSig = '', settleTimer = 0;

  // ---------- Lichte kolomscanner: fetch + ASP.NET-postback, geen iframes ----------
  // v50: per opdracht (learningToolElementId) ook de module en de kolomvolgorde onthouden,
  // zodat regels uit het geheugen weer een M1/M2-label krijgen en in de goede volgorde staan.
  const elMod = new Map(), elCol = new Map();
  const unhyphen = t => t.replace(/(\p{L})- (\p{Ll})/gu, '$1$2'); // v59: 'inl- everknop' -> 'inleverknop' (alleen gevolgd door een kleine letter)
  function columnLinks() {
    const out = new Map();
    let order = 0;
    for (const d of docs()) {
      const hs = [...d.querySelectorAll('[role="columnheader"],th,.c-gradebook__header--small')];
      // module-koppen: kolomkoppen zonder link met een naam, bijvoorbeeld "MODULE 1"
      // dezelfde koppen die het tabblad Registreren als module gebruikt
      const mods = [...d.querySelectorAll('.c-gradebook__header--small[role="columnheader"]')].filter(h => !h.querySelector('a[href]'))
        .map(h => ({ el: h, name: n(h.innerText), r: h.getBoundingClientRect() })).filter(m => m.name && m.r.width > 0);
      hs.forEach(h => {
        const a=h.querySelector('a[href]'); if(!a||!isItslUrl(a.href)) return;
        try {
          const u=new URL(a.href), inner=new URL(u.searchParams.get('TextURL')||u.href,location.origin); const id=inner.searchParams.get('learningToolElementId'); const task=api.title?.get(String(id))||unhyphen(n(a.textContent||a.getAttribute('title')||h.textContent))||'Opdracht'; // v59: volledige titel, geen afbreking als 'inl- everknop'
          if(!/^\d+$/.test(id||'') || out.has(id)) return;
          out.set(id,{url:a.href,task});
          elCol.set(id, order++);
          const r = h.getBoundingClientRect(), x = r.left + r.width / 2;
          const m = r.width > 0 && mods.filter(m => m.el !== h && x >= m.r.left && x <= m.r.right).sort((p, q) => p.r.width - q.r.width)[0];
          if (m) elMod.set(id, m.name);
        } catch(e){}
      });
    }
    // reserve: via een cel in het overzicht (opdrachtnummer -> itemId -> module)
    for (const x of items) { const el = x.key?.split(':')[0]; if (el && !elMod.has(el) && mItemMod.has(x.i)) elMod.set(el, mItemMod.get(x.i)); }
    return out;
  }
  async function fetchText(url, opt={}) {
    if (!isItslUrl(url)) throw new Error('adres buiten itslearning geweigerd');
    const req = { nh:'fetch', url, method: opt.method || 'GET', body: typeof opt.body === 'string' ? opt.body : '' };
    const res = await new Promise((resolve,reject) => {
      try { chrome.runtime.sendMessage(req, r => { const err=chrome.runtime.lastError; if(err) reject(new Error(err.message)); else if(!r?.ok) reject(new Error(r?.error || `HTTP ${r?.status || '?'}`)); else resolve(r); }); }
      catch(e){ reject(e); }
    });
    return { text:res.text, url:res.url };
  }
  async function assignmentDocument(wrapper, signal) {
    let r=await fetchText(wrapper,{signal}); let d=new DOMParser().parseFromString(r.text,'text/html');
    // Buitenste itslearning-pagina -> viewLearningToolElement iframe.
    let f=[...d.querySelectorAll('iframe[src]')].find(x=>/learningToolElement|LoginSSO|assignment\.itslearning/i.test(x.src));
    if(f){ r=await fetchText(new URL(f.getAttribute('src'),r.url).href,{signal}); d=new DOMParser().parseFromString(r.text,'text/html'); }
    // viewLearningToolElement -> platform LoginSSO -> redirect naar assignment Read.aspx.
    f=[...d.querySelectorAll('iframe[src]')].find(x=>/LoginSSO|platform\.itslearning/i.test(x.src));
    if(f){ r=await fetchText(new URL(f.getAttribute('src'),r.url).href,{signal}); d=new DOMParser().parseFromString(r.text,'text/html'); }
    if(!/assignment\.itslearning\.com/i.test(r.url) || !d.querySelector('form')) throw new Error('opdrachtoverzicht niet bereikt');
    return {d,url:r.url};
  }
  // v51: link naar de inlevering van één student maken. Een regel uit het geheugen kent alleen het opdrachtnummer
  // en de naam; de link in het beoordelingsoverzicht heeft ook het ViewPersonId nodig. Dat halen we uit cellen
  // die de Nakijkhulp in het overzicht heeft gezien (op naam), en de rest van de link van een cel uit dezelfde kolom.
  const nameKey = x => normName(x).split(' ').filter(Boolean).sort().join(' '); // "Vries, Daan de" = "Daan de Vries"
  function withTarget(href, el, vp) {
    try {
      const u = new URL(href, location.origin), hasT = u.searchParams.has('TextURL');
      const inner = new URL(hasT ? u.searchParams.get('TextURL') : u.href, location.origin);
      const keyOf = name => [...inner.searchParams.keys()].find(k => k.toLowerCase() === name.toLowerCase()) || name;
      let elSet = false;
      for (const k of [...new Set(inner.searchParams.keys())]) if (k.toLowerCase() === 'learningtoolelementid') { inner.searchParams.set(k, String(el)); elSet = true; }
      if (!elSet) inner.searchParams.set('learningToolElementId', String(el));
      const eqK = keyOf('extraQueryParams');
      let eq = {}; try { eq = JSON.parse(inner.searchParams.get(eqK) || '{}') || {}; } catch (e) { }
      eq.ViewPersonId = typeof eq.ViewPersonId === 'number' ? Number(vp) : String(vp); // v53: zelfde vorm als het voorbeeld (itslearning gebruikt tekst)
      inner.searchParams.set(eqK, JSON.stringify(eq));
      if (hasT) { u.searchParams.set('TextURL', inner.href); return isItslUrl(u.href) ? u.href : ''; }
      return isItslUrl(inner.href) ? inner.href : '';
    } catch (e) { return ''; }
  }
  function studentHref(el, uid, name) {
    const all = [...known.values()];
    // 1. de cel zelf
    let hit = all.find(x => x.key === `${el}:${uid}`) || (name && all.find(x => x.key?.startsWith(el + ':') && nameKey(x.student) === nameKey(name)));
    if (hit) return { href: hit.href, key: hit.key, link: hit.link, route: 'cel' };
    // 2. ViewPersonId van deze student uit een andere kolom (op naam), of uit de rijkoppen van het overzicht
    let vp = '', route = '';
    if (name) { const o = all.find(x => nameKey(x.student) === nameKey(name)); if (o) { vp = o.key.split(':')[1]; route = 'naam in andere cel'; } }
    // v52: het studentnummer uit het inleveroverzicht is mogelijk hetzelfde als het personid in het beoordelingsoverzicht
    if (!vp && uid && pidVp.has(String(uid))) { const st = mStud.get(String(uid)); if (!st?.name || !name || nameKey(st.name) === nameKey(name)) { vp = pidVp.get(String(uid)); route = 'studentnummer = personid'; } }
    if (!vp && name) {
      const pidIsVp = all.length && all.every(x => !x.p || x.key.split(':')[1] === String(x.p)); // alleen als personid en ViewPersonId gelijk blijken
      for (const [pid, st] of mStud) if (st.name && nameKey(st.name) === nameKey(name)) { vp = pidVp.get(String(pid)) || (pidIsVp ? pid : ''); if (vp) route = 'naam in rijkop'; break; }
      // v54: studenten uit de aanvraag van het overzicht; PersonId is daar hetzelfde als ViewPersonId
      if (!vp) for (const [pid, names] of apiPersons) if (names.some(v => nameKey(v) === nameKey(name))) { vp = pidVp.get(pid) || pid; route = 'naam uit studentenlijst'; break; }
    }
    if (!vp) return null;
    // 3. link opbouwen vanuit een cel uit dezelfde kolom, anders uit een willekeurige cel
    const tpl = colTpl.get(String(el)) || all.find(x => x.key?.startsWith(el + ':'))?.href || colTpl.values().next().value || all[0]?.href;
    const href = tpl && withTarget(tpl, el, vp);
    return href ? { href, key: `${el}:${vp}`, link: null, route: route + (colTpl.has(String(el)) ? ', link uit dezelfde kolom' : ', link uit andere kolom') } : null;
  }
  const normName = x => n(x).toLocaleLowerCase('nl-NL').replace(/^\.?\s*/, '').replace(/[,.'’`-]/g,' ').replace(/\s+/g,' ').trim();
  function readRows(d) { return [...d.querySelectorAll('tr[data-id]')].map(tr=>{ const st=n(tr.querySelector('.ccl-submission-status')?.textContent).toLowerCase(), td=tr.querySelectorAll('td'), uid=String(tr.dataset.id||''), name=n(tr.querySelector('.as-person-reference-name')?.textContent || td[1]?.textContent || ''), date=st==='ingeleverd'?parseNlDate(td[4]?.textContent||''):0; return /^\d+$/.test(uid)&&st?{uid,name,st,date}:null; }).filter(Boolean); }
  function formBody(d,page) {
    const form=d.querySelector('form'); if(!form) throw new Error('formulier ontbreekt');
    const body=new URLSearchParams();
    form.querySelectorAll('input[name],select[name],textarea[name]').forEach(el=>{ if(el.disabled) return; if((el.type==='checkbox'||el.type==='radio')&&!el.checked) return; if(el.tagName==='SELECT') [...el.selectedOptions].forEach(o=>body.append(el.name,o.value)); else body.append(el.name,el.value||''); });
    body.set('__EVENTTARGET','ctl00$Content$ResultsGrid'); body.set('__EVENTARGUMENT','');
    body.set('ctl00$Content$ResultsGrid$HPN',String(page)); body.set('ctl00$Content$ResultsGrid$HPS','100');
    body.set('ctl00$Content$ResultsGrid$HSO','AssessmentStatusItemTitle:desc');
    body.set('ctl00$Content$ResultsGrid$HCO','Name,ExtraInfoValue,Status,Submitted,Reviewed,Assessment,PlagiarismStatus');
    return {body,action:new URL(form.getAttribute('action')||'',location.href).href};
  }
  async function scanOneColumn(taskId,wrapper,signal) {
    let {d,url}=await assignmentDocument(wrapper,signal), all=new Map(), page=1;
    while(page<=20){ const rows=readRows(d); rows.forEach(r=>all.set(r.uid,r)); if(rows.length<100) break; page++; const fp=formBody(d,page); const r=await fetchText(new URL(d.querySelector('form')?.getAttribute('action')||'',url).href,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:fp.body.toString(),signal}); url=r.url; d=new DOMParser().parseFromString(r.text,'text/html'); }
    // Koppel de assignment-UserId niet blind aan ViewPersonId. Gebruik de bestaande regels uit
    // het beoordelingsoverzicht als bron van waarheid en match binnen deze opdracht ook op studentnaam.
    const taskItems = items.filter(x => x.key?.startsWith(taskId + ':'));
    for(const it of taskItems){ delete statuses[it.key]; waitByKey.delete(it.key); }
    let matched=0, submitted=0;
    for(const r of all.values()){
      let it = taskItems.find(x => x.key === `${taskId}:${r.uid}`);
      if(!it && r.name) it = taskItems.find(x => normName(x.student) === normName(r.name));
      if(!it) continue;
      matched++;
      statuses[it.key]={s:r.st==='ingeleverd'?'definitief':'beoordeeld',t:Date.now(),g:it.gkey||'',v:DETECT_V};
      if(r.st==='ingeleverd'){ submitted++; if(r.date) waitByKey.set(it.key,waitInfo(r.date)); }
    }
    return {rows:all.size, matched, submitted};
  }
  async function getCentralCache(){ return await new Promise(resolve=>{try{chrome.runtime.sendMessage({nh:'cache-get'},r=>resolve(r?.cache||{}))}catch(e){resolve({})}}); }
  const REG_TIMEOUT = 10000; // v46: pagina's zonder gegevens melden zich nooit; niet langer wachten
  const regStatus = () => { if (!regCur) return; const sec = Math.round((Date.now() - regCur.t0) / 1000); columnStatus = `${regCur.refresh ? 'Bijwerken' : 'Registreren'} ${regCur.ix}/${regCur.total}: “${regCur.task}” · ${regCur.step} (${sec}s)`; };
  function onRegStep(m) {
    if (m?.nh !== 'reg-step' || !regRunning || !regCur) return;
    const step = typeof m.step === 'string' ? m.step : '';
    if (m.done && m.elementId && String(m.elementId) !== regCur.id) {
      // Pagina meldde zich onder een ander opdrachtnummer: koppel dat aan deze kolom.
      regCur.alias = String(m.elementId);
      regCur.step = `opgeslagen als opdracht ${m.elementId}, koppelen…`;
      try { chrome.runtime.sendMessage({ nh: 'cache-alias', from: regCur.alias, to: regCur.id }, () => void chrome.runtime.lastError); } catch (e) { }
    } else if (m.fail) { regCur.why = step; regCur.step = step; regStatus(); paint(); regCur.finish(); return; }
    else if (m.soft) { regCur.why = step; regCur.step = step; }
    else regCur.step = step;
    regStatus(); paint();
  }
  async function autoRegisterMissing() {
    if(regRunning) return;
    const links=columnLinks(); if(!links.size) return;
    regRunning=true;
    const tick=setInterval(()=>{regStatus();paint()},1000);
    try {
      let cache=await getCentralCache();
      // v49: eerst nieuwe opdrachten, dan opdrachten die je net geopend hebt, dan de oudste gegevens
      const missing=[...links].filter(([id])=>needsRead(cache,id)).sort(([a],[b])=>(!!cache[a]-!!cache[b])||(dirty.has(b)-dirty.has(a))||((cache[a]?.updated||0)-(cache[b]?.updated||0)));
      missing.forEach(([id])=>{regTried.set(id,Date.now());if(api.loaded)triedSig.set(String(id),api.sig.get(String(id))||'');});
      for(let ix=0;ix<missing.length;ix++){
        const [id,meta]=missing[ix];
        if(document.hidden) break; // v49: niet bijwerken in een tabblad dat je niet bekijkt
        regCur={id,task:meta.task,ix:ix+1,total:missing.length,step:'itslearning-pagina laden…',t0:Date.now(),why:'',refresh:!!cache[id]};
        regStatus(); paint();
        await new Promise(resolve=>{
          let done=false;
          const finish=ok=>{if(done)return;done=true;clearTimeout(regTimer);chrome.runtime.onMessage.removeListener(onMsg);try{if(regFrame){regFrame.src='about:blank';regFrame.remove()}}catch(e){}regFrame=null;
            dirty.delete(id);saveDirty();if(ok&&api.loaded){colSig[id]=api.sig.get(String(id))||'';saveColSig();}if(!ok&&regCur.refresh){regLog.delete(id);resolve();return;}regLog.set(id,{task:meta.task,ok:!!ok,step:regCur.step,why:ok?'':(regCur.why||`geen antwoord binnen ${REG_TIMEOUT/1000} s (laatste stap: ${regCur.step})`)});resolve()};
          regCur.finish=()=>finish(false);
          const t0=regCur.t0;const onMsg=m=>{if(m?.nh!=='cache-changed')return;getCentralCache().then(c=>{if(c[id]&&(c[id].updated||0)>=t0-1000){cache=c;finish(true)}})};
          chrome.runtime.onMessage.addListener(onMsg);
          const f=document.createElement('iframe');f.className='nh-probe';regFrame=f;f.title=`Nakijkhulp registratie ${id}`;f.setAttribute('aria-hidden','true');
          f.addEventListener('load',()=>{if(regCur?.id===id&&/laden/.test(regCur.step)){regCur.step='itslearning-pagina geladen, wachten op de opdracht…';regStatus();paint();}},{once:true});
          f.src=meta.url;document.documentElement.appendChild(f);
          regTimer=setTimeout(()=>finish(false),REG_TIMEOUT);
        });
        await new Promise(r=>setTimeout(r,500));
      }
    } finally { clearInterval(tick); regCur=null; regRunning=false; if(regFrame){regFrame.src='about:blank';regFrame.remove();regFrame=null;} scheduleColumns(); }
  }
  // Lijst in het paneel: welke opdrachten niet geregistreerd konden worden, en waarom.
  function regFailHtml() {
    const fails = [...regLog].filter(([, v]) => !v.ok);
    if (!fails.length || regRunning) return '';
    return `<details class="nh-settings nh-regfail"><summary>${fails.length} opdracht${fails.length === 1 ? '' : 'en'} niet geregistreerd</summary>
      ${fails.map(([id, v]) => `<p class="nh-sum"><b>${esc(v.task)}</b> <small>(${esc(id)})</small><br>${esc(v.why)}</p>`).join('')}
      <button id="nh-regretry" class="nh-small">Opnieuw proberen</button></details>`;
  }


  let columnsTimer = 0, columnsRunning = false, columnsAgain = false;
  function scheduleColumns(ms=400) { clearTimeout(columnsTimer); columnsTimer = setTimeout(async () => {
    if (columnsRunning) { columnsAgain = true; return; }
    columnsRunning = true; try { await scanColumns(false); } finally { columnsRunning = false; if (columnsAgain) { columnsAgain = false; scheduleColumns(); } }
  }, ms); }
  async function scanColumns(force=false) {
    columnBusy=true;
    await loadAllRows(force?0:60000); // v59: eerst de gegevens (met volledige titels), dan de kolommen
    const links=columnLinks(); columnTotal=links.size; // v55: hooguit één keer per minuut opnieuw ophalen (v56: bij een gewijzigde instelling meteen)
    const reply=await new Promise(resolve=>{try{chrome.runtime.sendMessage({nh:'cache-get'},r=>resolve(r||{cache:{}}))}catch(e){resolve({cache:{}})}});
    const cache=reply?.cache||{}; let registered=0, submitted=0; cachedItems=[];
    for (const k of Object.keys(statuses)) if (k.startsWith('cache:')) delete statuses[k];
    let candidates=0, newVersions=0, gradedCand=0;
    for(const [taskId,meta] of links){
      const cand=api.loaded?(api.open.get(String(taskId))||[]):null;
      if(cand){ candidates+=cand.filter(c=>!c.grade).length; gradedCand+=cand.filter(c=>c.grade).length; if(!cand.length){ registered++; continue; } } // v55: niets zonder beoordeling in deze kolom
      const data=cache[taskId]; if(!data) continue; registered++;
      const candPid=cand?new Map(cand.map(c=>[c.pid,c])):null;
      for(const r of data.rows||[]){
        if(r.status!=='ingeleverd') continue;
        let apiDate=0, grade='';
        if(candPid){ if(!inFilter(r.name)) continue; /* v58: student valt buiten het filter van het overzicht */ const pid=pidOfName(r.name); if(pid){ if(!candPid.has(pid)) continue; apiDate=candPid.get(pid).date; grade=candPid.get(pid).grade||''; } } // v55: inmiddels (voldoende) beoordeeld? dan niet tonen
        if(grade && r.checked && r.date && r.date<=r.checked) continue; // v57: beoordeeld na de laatste inlevering: geen nieuwe versie
        if(grade) newVersions++; else submitted++;
        const key=`cache:${taskId}:${r.uid}`;
        // v47: koppel aan de cel in het overzicht als die bekend is (opent de opdracht zoals een klik in het overzicht)
        const nat=studentHref(taskId,r.uid,r.name);
        const href=[nat?.href,parseLink(r.href||'')?r.href:'',data.url,meta.url].find(u=>u&&isItslUrl(u))||''; // v53: rijlink alleen als het een echte inleveringslink is
        // v56: al een (onvoldoende) beoordeling en toch 'Ingeleverd' = nieuwe versie na beoordeling
        cachedItems.push({key,cacheOnly:true,navKey:nat?.key||'',student:r.name||`Student ${r.uid}`,task:meta.task,i:taskId,p:r.uid,kind:grade?'graded':'open',grade,gkey:grade,href,inner:href,cell:null,link:nat?.link||null});
        statuses[key]={s:grade?'nieuw':'definitief',t:data.updated||Date.now(),g:grade,v:DETECT_V};
        if(apiDate||r.date) waitByKey.set(key,waitInfo(apiDate||r.date));
      }
    }
    const concepts=api.loaded?Math.max(0,candidates-submitted):0;
    const failed=[...regLog].filter(([id,v])=>!v.ok&&!cache[id]&&links.has(id)).length;
    columnStatus=`${registered}/${links.size} opdrachten bijgewerkt · ${submitted} ingeleverd`+(newVersions?` · ${newVersions} nieuwe versie`:'')+(concepts&&registered===links.size?` · ${concepts} concept`:'')+(failed?` · ${failed} mislukt, zie hieronder`:''); columnBusy=false; paint();
    if(!regRunning && !document.hidden && [...links.keys()].some(id=>needsRead(cache,id))) setTimeout(autoRegisterMissing,300);
  }

  // ---------- Modules: gehaald en geregistreerd ----------
  // Een module is gehaald als elke opdracht onder de module-kop "Voldaan" of 100% heeft.
  // regs[cursus][persoonId][module] = tijdstip waarop jij hem als geregistreerd hebt afgevinkt.
  let regs = {};
  const isFull = t => {
    t = n(t);
    if (!t || t === '-' || t === '—') return false;
    const pm = t.match(/(\d{1,3})\s*%/);
    if (pm) return +pm[1] >= 100;
    return /(^|[^a-z])voldaan/i.test(t) && !/(niet|bijna)\s+voldaan/i.test(t);
  };
  let mCourse = '', mMods = new Map(), mStud = new Map(), mItemMod = new Map(), mCol = new Map(); // module -> Set(itemId); persoonId -> {name, cells: Map(itemId -> tekst)}
  function courseKey() {
    for (const d of docs()) {
      try { for (const [k, v] of new URLSearchParams(d.location.search)) if (k.toLowerCase() === 'courseid' && v) return 'c' + v; } catch (e) { }
    }
    const h = docs().map(d => n(d.querySelector('h1')?.innerText || '')).find(Boolean);
    return h ? 't' + h : '';
  }
  function scanModules() {
    const ck = courseKey();
    if (ck !== mCourse) { mCourse = ck; mMods = new Map(); mStud = new Map(); mItemMod = new Map(); mCol = new Map(); }
    for (const d of docs()) {
      const heads = [...d.querySelectorAll('.c-gradebook__header--small[role="columnheader"]')]
        .map(h => ({ name: n(h.innerText), r: h.getBoundingClientRect() })).filter(h => h.name && h.r.width > 0);
      if (!heads.length) continue;
      const names = [...d.querySelectorAll('.c-gradebook__rowheader--name')].map(e => ({ top: e.getBoundingClientRect().top, name: n(e.innerText) }));
      const nameAt = top => { let best = null, bd = 1e9; names.forEach(x => { const dd = Math.abs(x.top - top); if (dd < bd) { bd = dd; best = x; } }); return bd < 15 ? best.name : ''; };
      d.querySelectorAll('[role="row"]').forEach(r => {
        const cells = [...r.querySelectorAll('[role="gridcell"]')];
        if (!cells.length) return;
        const top = r.getBoundingClientRect().top;
        cells.forEach((c, ci) => {
          const dd = c.querySelector('[data-itemid][data-personid]');
          if (!dd) return;
          mCol.set(dd.dataset.itemid, ci); // kolomvolgorde zoals in het beoordelingsoverzicht
          const b = c.getBoundingClientRect(), x = b.left + b.width / 2;
          const h = heads.find(h => x > h.r.left && x < h.r.right);
          if (!h) return;
          if (!mMods.has(h.name)) mMods.set(h.name, new Set());
          mMods.get(h.name).add(dd.dataset.itemid);
          mItemMod.set(dd.dataset.itemid, h.name);
          const pid = dd.dataset.personid;
          let st = mStud.get(pid);
          if (!st) { st = { name: '', cells: new Map() }; mStud.set(pid, st); }
          if (!st.name) st.name = nameAt(top) || items.find(x => x.p === pid)?.student || '';
          st.cells.set(dd.dataset.itemid, n(c.innerText));
        });
      });
      break;
    }
  }
  const regOf = (pid, m) => regs[mCourse]?.[pid]?.[m];
  function setReg(pid, m, on) {
    const c = regs[mCourse] = regs[mCourse] || {};
    const p = c[pid] = c[pid] || {};
    if (on) p[m] = Date.now(); else { delete p[m]; if (!Object.keys(p).length) delete c[pid]; }
    saveReg(); paint();
  }
  const saveReg = () => { try { store?.set({ nhReg: regs }); } catch (e) { console.warn('[Nakijkhulp] registraties opslaan mislukt', e); } };
  // Per student: welke modules gehaald zijn, en of ze al geregistreerd zijn.
  function modOverview() {
    const mods = [...mMods.keys()];
    const studs = [...mStud.entries()].map(([pid, st]) => {
      const done = mods.filter(m => { const ids = [...mMods.get(m)]; return ids.length && ids.every(i => isFull(st.cells.get(i))); });
      return { pid, name: st.name || 'Student', done, todo: done.filter(m => !regOf(pid, m)), reg: mods.filter(m => regOf(pid, m)) };
    }).sort((a, b) => a.name.localeCompare(b.name, 'nl'));
    const perMod = mods.map(m => [m, studs.filter(s => s.done.includes(m)).length]);
    return { mods, studs, perMod, todo: studs.reduce((a, s) => a + s.todo.length, 0) };
  }
  function regHtml(ov) {
    const todo = ov.studs.filter(s => s.todo.length), done = ov.studs.filter(s => s.reg.length);
    const row = (s, m, on) => `<label class="nh-reg${on ? ' nh-reg-on' : ''}"><input type="checkbox" class="nh-regbox" data-p="${esc(s.pid)}" data-m="${esc(m)}" ${on ? 'checked' : ''}> ${esc(m)}${on ? `<small>${new Date(regOf(s.pid, m)).toLocaleDateString('nl-NL')}</small>` : '<span class="nh-st nh-st-definitief">gehaald</span>'}</label>`;
    return `<p><b>${ov.todo}</b> module${ov.todo === 1 ? '' : 's'} te registreren</p>
      <p class="nh-sum">${ov.mods.length ? ov.perMod.map(([m, k]) => `${esc(m)}: ${k} gehaald`).join(' · ') + ` <small>(${mStud.size} studenten)</small>` : 'Geen modules gevonden in dit overzicht.'}</p>
      ${todo.length ? '' : `<p class="nh-sum">${ov.mods.length ? 'Alles wat gehaald is, is geregistreerd.' : ''}</p>`}
      ${todo.map(s => `<section><strong>${esc(s.name)}</strong><em>${s.todo.length}</em>${s.todo.map(m => row(s, m, false)).join('')}</section>`).join('')}
      <details class="nh-settings" id="nh-regdone" ${regDoneOpen ? 'open' : ''}><summary>Al geregistreerd (${done.reduce((a, s) => a + s.reg.length, 0)})</summary>
      ${done.length ? done.map(s => `<div class="nh-regdone"><b>${esc(s.name)}</b>${s.reg.map(m => row(s, m, true)).join('')}</div>`).join('') : '<p class="nh-sum">Nog niets afgevinkt.</p>'}</details>`;
  }
  let regDoneOpen = false;
  // Korte modulenaam voor in de lijst: "MODULE 1" -> "M1".
  const modShort = m => { if (!m) return ''; const d = m.match(/\d+/); return d ? 'M' + d[0] : m; };
  const elOf = x => x.cacheOnly ? x.i : (x.key || '').split(':')[0];
  const modOf = x => mItemMod.get(x.i) || elMod.get(elOf(x)) || '';
  const modTag = x => { const m = modOf(x); return m ? `<span class="nh-mod" title="${esc(m)}">${esc(modShort(m))}</span>` : ''; };
  const colOf = x => elCol.has(elOf(x)) ? elCol.get(elOf(x)) : 1e6; // v50: overal dezelfde kolomvolgorde (ook voor regels uit het geheugen)
  const taskLabel = x => (modOf(x) ? modShort(modOf(x)) + ' · ' : '') + x.task;
  // Groepen voor paneel en navigatie. Per opdracht: op kolomvolgorde van het overzicht (dus per module).
  // De groepssleutel is het opdrachtnummer, zodat twee opdrachten met dezelfde titel in verschillende modules apart blijven.
  // v46: sortering. 'column' = volgorde van het beoordelingsoverzicht, 'wait' = langst wachtend eerst (inleverdatum).
  let sortBy = 'column';
  const LATE_DAYS = 14; // meer dan 14 dagen in afwachting = te laat (zelfde grens als het uitroepteken)
  const dateOf = x => waitByKey.get(x.key)?.date || Infinity;
  const isLate = x => (waitByKey.get(x.key)?.days ?? -1) > LATE_DAYS;
  const saveDirty = () => { try { store?.set({ nhDirty: [...dirty].slice(-200) }); } catch (e) { } };
  const saveSort = () => { try { store?.set({ nhSort: sortBy }); } catch (e) { } };
  function grouped(list, m) {
    const g = new Map();
    list.forEach(x => { const k = m === 'student' ? x.student : (x.i || x.task); if (!g.has(k)) g.set(k, []); g.get(k).push(x); });
    const out = [...g.values()].map(a => a.sort((p, q) => colOf(p) - colOf(q) || p.task.localeCompare(q.task, 'nl') || p.student.localeCompare(q.student, 'nl')));
    if (m !== 'student') out.sort((a, b) => colOf(a[0]) - colOf(b[0]) || a[0].task.localeCompare(b[0].task, 'nl'));
    if (sortBy === 'wait') {
      out.forEach(a => a.sort((p, q) => dateOf(p) - dateOf(q)));
      out.sort((a, b) => dateOf(a[0]) - dateOf(b[0]));
    }
    return out;
  }

  // Vervangt bekende studentnamen door "Student 1", "Student 2", ... (langste naam eerst).
  function anonymize(text) {
    const names = [...new Set([...items.map(x => x.student), ...[...mStud.values()].map(x => x.name)])]
      .filter(x => x && x !== 'Student' && x.length > 2).sort((a, b) => b.length - a.length);
    names.forEach((nm, i) => {
      const rx = new RegExp(nm.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+'), 'gi');
      text = text.replace(rx, `Student ${i + 1}`);
    });
    return text;
  }

  function copy(text, label) {
    if (!diagOn) return;
    text = anonymize(text);
    const b = document.querySelector(label === 'Fingerprint' ? '#nh-fp' : '#nh-cells');
    const done = msg => { if (b) b.textContent = msg; };
    navigator.clipboard.writeText(text)
      .then(() => done(`${label} gekopieerd (${text.length} tekens)`))
      .catch(() => {
        const ta = document.createElement('textarea');
        ta.value = text;
        Object.assign(ta.style, { position: 'fixed', left: '10px', bottom: '10px', width: '80vw', height: '180px', zIndex: '2147483647' });
        document.body.appendChild(ta); ta.focus(); ta.select();
        const ok = document.execCommand('copy');
        done(ok ? `${label} gekopieerd via fallback` : `${label}: selecteer de tekst onderin en kopieer met Ctrl+C`);
        setTimeout(() => ta.remove(), ok ? 1500 : 30000);
      });
  }

  function fp() {
    if (!diagOn) return;
    const b = document.querySelector('#nh-fp');
    try {
      const id = Math.random().toString(36).slice(2);
      const parts = [`Nakijkhulp fingerprint v${VER}`, collect(document, 'top')];
      const onMsg = e => { if (e.data?.nh === 'fp-res' && e.data.id === id && isItslOrigin(e.origin) && typeof e.data.text === 'string') parts.push(e.data.text.slice(0, 200000)); };
      window.addEventListener('message', onMsg);
      let count = 0;
      const walk = w => {
        for (let i = 0; i < w.length; i++) {
          try { w[i].postMessage({ nh: 'fp-req', id }, '*'); count++; walk(w[i]); } catch (e) { }
        }
      };
      walk(window);
      if (b) b.textContent = `Bezig… (${count} frames gevraagd)`;
      setTimeout(() => {
        window.removeEventListener('message', onMsg);
        parts.splice(1, 0, `FRAMES_GEVRAAGD=${count} ANTWOORDEN=${parts.length - 2}`);
        copy(parts.join('\n\n'), 'Fingerprint');
      }, 2500);
    } catch (e) {
      console.error('[Nakijkhulp] fingerprint mislukt', e);
      if (b) b.textContent = 'Fout: ' + (e?.message || e);
    }
  }

  // Diagnose: alle cellen met een link of afbeelding, met wat de plugin ervan gemaakt heeft.
  function cellsAll() {
    if (!diagOn) return;
    const ds = docs();
    const all = ds.flatMap(cellsIn).filter(c => c.querySelector('a,img'));
    const rank = c => (n(c.innerText) && n(c.innerText) !== '-' ? 0 : 1);
    all.sort((a, b) => rank(a) - rank(b));
    const out = [`Nakijkhulp alle cellen v${VER}`, `CELLEN_MET_LINK=${all.length} OPGEPAKT=${items.length} (${items.filter(x => x.kind === 'graded').length} beoordeeld)`,
      `INSTELLINGEN graded=${checkGraded} ook100=${includeFull} interval=${gradedEvery} opslag=${store ? 'ja' : 'NEE'} bewaard=${Object.keys(statuses).length}`,
      `PAGINA=${redact(location.pathname + location.search).slice(0, 200)}`,
      ...ds.map((d, k) => `DOC${k}=${redact(d.location?.pathname || '')} cellen=${cellsIn(d).length}`), ''];
    all.slice(0, 80).forEach((c, k) => {
      const it = items.find(x => x.cell === c);
      const st = it?.key && statuses[it.key];
      const mem = st ? ` GEHEUGEN=${st.s}${st.r ? ` (${st.r})` : ''} ${Math.round((Date.now() - st.t) / 60000)}min g=${JSON.stringify(st.g)} nu=${JSON.stringify(it.gkey)} geldig=${fresh(it.key)}` : (it ? ' GEHEUGEN=geen' : '');
      out.push(`#${k + 1} TEKST=${JSON.stringify(n(c.innerText))} PLUGIN=${it ? `${it.kind}/${stateOf(it)}` : 'niet opgepakt'}${mem}`,
        ...[...c.querySelectorAll('img')].map(i => `  IMG alt=${JSON.stringify(i.alt || '')} title=${JSON.stringify(i.title || '')} src=${(i.getAttribute('src') || '').split('/').pop()}`),
        `  CELL ${redact(c.outerHTML).replace(/\s+/g, ' ').replace(/href="[^"]*"/g, m => m.length > 120 ? m.slice(0, 117) + '…"' : m).slice(0, 1200)}`, '');
    });
    // v52: hoe ziet een cellink eruit, en kan de Nakijkhulp per regel uit het geheugen een link maken?
    out.push('', '===== LINKS =====');
    const ids = new Map(); const anon = v => { v = String(v ?? ''); if (!v) return '-'; if (!ids.has(v)) ids.set(v, 'ID' + (ids.size + 1)); return ids.get(v); };
    all.slice(0, 5).forEach((c, k) => {
      const a = c.querySelector('a[href]'), pid = c.querySelector('[data-personid]')?.dataset.personid || '';
      try {
        const u = new URL(a.href), inner = new URL(u.searchParams.get('TextURL') || u.href, location.origin);
        const ps = [...inner.searchParams.entries()].map(([k2, v]) => { if (/extraqueryparams/i.test(k2)) { let o = {}; try { o = JSON.parse(v); } catch (e) { } return `${k2}={${Object.entries(o).map(([a2, b2]) => `${a2}:${/^\d+$/.test(String(b2)) ? anon(b2) : JSON.stringify(b2).slice(0, 30)}`).join(',')}}`; } return `${k2}=${/^\d+$/.test(v) ? anon(v) : v.slice(0, 40)}`; });
        out.push(`LINK${k + 1} buiten=${u.pathname} [${[...u.searchParams.keys()].join(',')}] binnen=${inner.pathname} ${ps.join(' ')} personid=${anon(pid)} itemid=${anon(c.querySelector('[data-itemid]')?.dataset.itemid)}`);
      } catch (e) { out.push(`LINK${k + 1} FOUT ${e.message}`); }
    });
    out.push(`personid->ViewPersonId bekend: ${pidVp.size} · kolommen met voorbeeldlink: ${colTpl.size} · rijkoppen met naam: ${[...mStud.values()].filter(x => x.name).length} · opgepakte cellen: ${known.size}`);
    cachedItems.slice(0, 15).forEach((x, k) => {
      const sh = studentHref(x.i, x.p, x.student);
      const inRow = [...mStud.values()].some(st => st.name && nameKey(st.name) === nameKey(x.student));
      const inCell = [...known.values()].some(y => nameKey(y.student) === nameKey(x.student));
      out.push(`REGEL${k + 1} opdracht=${anon(x.i)} studentnr=${anon(x.p)} studentnr-is-personid=${pidVp.has(String(x.p))} naam-in-rijkop=${inRow} naam-in-cel=${inCell} kolomlink=${colTpl.has(String(x.i))} => ${sh ? 'LINK (' + sh.route + ')' : 'GEEN LINK, valt terug op inleveroverzicht'}`);
    });
    copy(out.join('\n'), 'Alle cellen');
  }

  // ---------- Back-up ----------
  const backupText = () => JSON.stringify({ nakijkhulp: 'backup', v: 1, versie: VER, gemaakt: new Date().toISOString(),
    regs, statuses, settings: { hideConcepts, checkGraded, includeFull, gradedEvery, mode, panelOpen, pos } });
  // ---------- Controle van opgeslagen en teruggezette gegevens ----------
  const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
  const okKey = (k, max = 200) => typeof k === 'string' && k.length > 0 && k.length <= max && !BAD_KEYS.test(k);
  const okTime = t => Number.isFinite(+t) && +t > 0 && +t < 4102444800000 ? +t : 0; // tot 2100
  // Eén status: alleen bekende velden, met de juiste soort en lengte.
  function cleanStatus(v) {
    if (!isObj(v) || !ALLOWED_STATES.test(v.s) || !okTime(v.t)) return null;
    const o = { s: v.s, t: okTime(v.t), g: typeof v.g === 'string' ? v.g.slice(0, 100) : '' };
    if (Number.isInteger(v.v)) o.v = v.v;
    if (typeof v.r === 'string') o.r = v.r.slice(0, 200);
    return o;
  }
  const STATUS_MAX_AGE = 180 * 24 * 3600e3; // statussen die een half jaar niet zijn bijgewerkt worden opgeruimd
  function cleanStatuses(src) {
    const out = {};
    if (!isObj(src)) return out;
    const now = Date.now();
    for (const [key, v] of Object.entries(src)) {
      if (!KEY_RX.test(key)) continue;
      const c = cleanStatus(v);
      if (c && now - c.t < STATUS_MAX_AGE) out[key] = c;
    }
    return out;
  }
  // regs[cursus][persoonId][module] = tijdstip
  function cleanRegs(src) {
    const out = {};
    if (!isObj(src)) return out;
    for (const [c, ps] of Object.entries(src)) {
      if (!okKey(c) || !isObj(ps)) continue;
      for (const [pid, ms] of Object.entries(ps)) {
        if (!okKey(pid, 64) || !isObj(ms)) continue;
        for (const [m, t] of Object.entries(ms)) {
          if (!okKey(m) || !okTime(t)) continue;
          ((out[c] = out[c] || {})[pid] = out[c][pid] || {})[m] = okTime(t);
        }
      }
    }
    return out;
  }
  const NAV_MAX_AGE = 14 * 24 * 3600e3; // navigatielijst ouder dan twee weken niet meer gebruiken
  const cleanPos = p => isObj(p) && Number.isFinite(p.x) && Number.isFinite(p.y) ? { x: Math.round(p.x), y: Math.round(p.y) } : null;

  // Voegt een back-up samen met wat er al is. Ook de registraties-export van v22 wordt geaccepteerd.
  // Alles wordt eerst gecontroleerd; onbekende of verkeerde waarden worden overgeslagen.
  function restore(txt) {
    if (typeof txt !== 'string' || txt.length > 5e6) throw new Error('geen back-up');
    const d = JSON.parse(txt);
    if (!isObj(d) || !/^(backup|registraties)$/.test(d.nakijkhulp)) throw new Error('geen back-up');
    let k = 0, st = 0;
    for (const [c, ps] of Object.entries(cleanRegs(d.regs))) for (const [pid, ms] of Object.entries(ps)) for (const [m, t] of Object.entries(ms)) {
      const cc = regs[c] = regs[c] || {}, pp = cc[pid] = cc[pid] || {};
      if (!pp[m]) { pp[m] = t; k++; }
    }
    for (const [key, v] of Object.entries(cleanStatuses(d.statuses))) if (!statuses[key] || v.t > (statuses[key].t || 0)) { statuses[key] = v; st++; }
    const S = isObj(d.settings) ? d.settings : {};
    if (typeof S.hideConcepts === 'boolean') hideConcepts = S.hideConcepts;
    if (typeof S.checkGraded === 'boolean') checkGraded = S.checkGraded;
    if (typeof S.includeFull === 'boolean') includeFull = S.includeFull;
    if (typeof S.gradedEvery === 'string' && Object.hasOwn(INTERVALS, S.gradedEvery)) gradedEvery = S.gradedEvery;
    if (isObj(S.pos)) { pos = { btn: cleanPos(S.pos.btn) || pos.btn, panel: cleanPos(S.pos.panel) || pos.panel }; savePos(); applyPos(); }
    // diagnose-instelling wordt bewust niet uit een back-up overgenomen
    saveReg(); save();
    known.clear(); scan();
    return `Teruggezet: ${k} registratie${k === 1 ? '' : 's'} en ${st} status${st === 1 ? '' : 'sen'} toegevoegd.`;
  }

  // ---------- Verslepen van knop en paneel ----------
  let pos = { btn: null, panel: null };
  const savePos = () => { try { store?.set({ nhPos: pos }); } catch (e) { } };
  function place(el, p) {
    if (!el || !p) return;
    const w = Math.min(el.offsetWidth || 40, innerWidth), h = Math.min(el.offsetHeight || 40, innerHeight);
    const x = Math.max(0, Math.min(innerWidth - w, p.x)), y = Math.max(0, Math.min(innerHeight - Math.min(h, 40), p.y));
    el.style.setProperty('left', x + 'px', 'important');
    el.style.setProperty('top', y + 'px', 'important');
    el.style.setProperty('right', 'auto', 'important');
  }
  const applyPos = () => { place(document.querySelector('#nh-launch'), pos.btn); place(document.querySelector('#nh-panel'), pos.panel); };
  addEventListener('resize', applyPos);
  // Slepen vanaf 'handle'. Pas na 5 px bewegen telt het als slepen, zodat een gewone klik een klik blijft.
  function draggable(el, which, canStart) {
    el.addEventListener('pointerdown', e => {
      if (e.button !== 0 || !canStart(e)) return;
      const r = el.getBoundingClientRect(), sx = e.clientX, sy = e.clientY;
      let moved = false;
      const mv = ev => {
        const dx = ev.clientX - sx, dy = ev.clientY - sy;
        if (!moved && Math.hypot(dx, dy) < 5) return;
        if (!moved) { moved = true; try { el.setPointerCapture(e.pointerId); } catch (err) { } el.classList.add('nh-dragging'); }
        place(el, { x: r.left + dx, y: r.top + dy });
      };
      const up = () => {
        el.removeEventListener('pointermove', mv); el.removeEventListener('pointerup', up); el.removeEventListener('pointercancel', up);
        if (!moved) return;
        el.classList.remove('nh-dragging');
        pos[which] = { x: Math.round(parseFloat(el.style.left) || 0), y: Math.round(parseFloat(el.style.top) || 0) }; savePos();
        el.__nhDragged = true; setTimeout(() => { el.__nhDragged = false; }, 0); // de klik na het slepen negeren
      };
      el.addEventListener('pointermove', mv); el.addEventListener('pointerup', up); el.addEventListener('pointercancel', up);
    });
  }

  let panelOpen = true; // standaard open op het beoordelingsoverzicht; jouw keuze wordt onthouden
  const savePanel = () => { try { store?.set({ nhPanel: panelOpen }); } catch (e) { } };
  function toggle() {
    const p = document.querySelector('#nh-panel');
    if (p) { p.remove(); panelOpen = false; savePanel(); return; }
    panelOpen = true; savePanel();
    render();
  }

  const LABEL = { concept: 'concept', definitief: 'ingeleverd', nieuw: 'nieuwe versie', beoordeeld: 'beoordeeld', onvolledig: 'onvolledig', bezig: 'controleren…', onbekend: '?' };

  let settingsOpen = false, diagOpen = false, renderLater = 0;
  function render() {
    let p = document.querySelector('#nh-panel');
    if (p && p.contains(document.activeElement) && document.activeElement.tagName === 'SELECT') {
      clearTimeout(renderLater); renderLater = setTimeout(render, 1000); return; // keuzelijst open: later bijwerken
    }
    let fresh0 = false;
    if (!p) {
      p = document.createElement('aside'); p.id = 'nh-panel'; document.body.appendChild(p); fresh0 = true;
      draggable(p, 'panel', e => !!e.target.closest('header') && !e.target.closest('button'));
    }
    const open = items.filter(x => x.kind === 'open'), gr = items.filter(x => x.kind === 'graded');
    const count = (arr, s) => arr.filter(x => stateOf(x) === s).length;
    const busy = probes.size + queue.length;
    const list = displayItems();
    const ov = modOverview();
    const g = grouped(list, mode);
    const late = list.filter(isLate).length;
    const scroll = p.scrollTop;
    const html = `<header><b title="Sleep om het paneel te verplaatsen"><svg class="nh-logo" width="22" height="22" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#642580"/><path d="M8 5h10l5 5v13a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z" fill="#fff"/><circle cx="22" cy="22" r="8" fill="#2e7d32" stroke="#fff" stroke-width="2"/><path d="M18.3 22l2.6 2.6 4.8-5" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg> Nakijkhulp <small>v${VER}</small></b><span class="nh-hbtns"><button id="nh-gear" class="${settingsOpen ? 'on' : ''}" title="Instellingen"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></button><button id="x" title="Paneel sluiten">×</button></span></header>
      <div class="nh-stats"><div class="nh-stat"><b>${list.length}</b><span>na te kijken</span></div><div class="nh-stat ${late ? 'nh-stat-late' : 'nh-stat-ok'}" title="Meer dan ${LATE_DAYS} dagen geleden ingeleverd"><b>${late}</b><span>te laat (&gt;${LATE_DAYS} dagen)</span></div></div>
      <nav><button id="s" class="${mode === 'student' ? 'on' : ''}">Per student</button><button id="o" class="${mode === 'task' ? 'on' : ''}">Per opdracht</button><button id="r" class="${mode === 'reg' ? 'on' : ''}">Registreren${ov.todo ? ` <span class="nh-navcount">${ov.todo}</span>` : ''}</button></nav>
      ${mode === 'reg' ? '' : `${busy ? `<p class="nh-sum">${busy} nog te controleren</p>` : ''}
      <p class="nh-workstatus"><span class="nh-dot ${columnBusy || regRunning ? 'busy' : 'done'}"></span><span class="nh-wstxt">${esc(columnStatus)}</span><span class="nh-sortbtns"><button id="nh-sort-col" class="${sortBy === 'column' ? 'on' : ''}" title="Sorteren: volgorde van het overzicht">abc</button><button id="nh-sort-wait" class="${sortBy === 'wait' ? 'on' : ''}" title="Sorteren: langst wachtend eerst"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg></button></span></p>${regFailHtml()}
`}
      <div class="nh-setpanel" id="nh-settings" ${settingsOpen ? '' : 'hidden'}>
      <label class="nh-filter"><input type="checkbox" id="nh-hide" ${hideConcepts ? 'checked' : ''}> Concepten verbergen</label>
      <label class="nh-filter"><input type="checkbox" id="nh-graded" ${checkGraded ? 'checked' : ''}> Beoordeelde opdrachten controleren op nieuwe versie</label>
      <label class="nh-filter nh-sub"><input type="checkbox" id="nh-full" ${includeFull ? 'checked' : ''} ${checkGraded ? '' : 'disabled'}> ook opdrachten met 100% / Voldaan</label>
      <label class="nh-filter nh-sub">opnieuw controleren bij gelijk cijfer: <select id="nh-every" ${checkGraded ? '' : 'disabled'}>${Object.entries(INTERVALS).map(([k, [l]]) => `<option value="${k}" ${k === gradedEvery ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
      <p class="nh-sum">${items.filter(x => x.key && fresh(x.key)).length} van ${items.length} uit geheugen</p>
      <button id="nh-recheck" class="nh-small">Status opnieuw controleren</button>
      <div class="nh-regio"><b>Back-up</b> van vinkjes, onthouden statussen en instellingen<br><button id="nh-bk-file" class="nh-small">Downloaden</button><button id="nh-bk-copy" class="nh-small">Kopiëren</button><button id="nh-rs-file" class="nh-small">Terugzetten uit bestand</button><button id="nh-rs-clip" class="nh-small">Plakken van klembord</button><input type="file" id="nh-rs-input" accept=".json,application/json,text/plain" hidden><small id="nh-regmsg"></small></div>
      <label class="nh-filter"><input type="checkbox" id="nh-diagon" ${diagOn ? 'checked' : ''}> Diagnosefuncties aan (alleen bij het melden van een probleem)</label>
      ${diagOn ? `<details class="nh-netbox" id="nh-diag" ${diagOpen ? 'open' : ''}><summary>Diagnose</summary><small>Kopieert paginagegevens naar het klembord. Namen, e-mailadressen, persoonsnummers en toegangscodes worden zoveel mogelijk weggehaald, maar controleer de tekst voordat je hem deelt. Zet diagnose daarna weer uit.</small><br><button id="nh-fp">Kopieer fingerprint</button><button id="nh-cells">Kopieer alle cellen</button></details>` : ''}
      </div>
      ${mode === 'reg' ? regHtml(ov) : g.map(a => `<section><strong title="${esc(mode === 'student' ? a[0].student : taskLabel(a[0]))}">${mode === 'student' ? esc(a[0].student) : modTag(a[0]) + esc(a[0].task)}</strong><em>${a.length}</em>${a.map(x => {
        const s = stateOf(x);
        const g = x.kind === 'graded' ? ` <small>(${esc(x.grade)})</small>` : '';
        const tip = s === 'onbekend' && statuses[x.key]?.r ? ` title="Niet gelukt: ${esc(statuses[x.key].r)}. Open de opdracht om de status direct bij te werken."` : '';
        const lbl = mode === 'student' ? taskLabel(x) : x.student;
        const sc = LABEL[s] ? s : 'onbekend'; // alleen bekende statussen in class en label
        return `<button class="go" data-k="${esc(x.key)}" title="${esc(lbl + (x.kind === 'graded' ? ` (${x.grade})` : ''))}"><span class="nh-t">${mode === 'student' ? modTag(x) + esc(x.task) : esc(x.student)}${g}</span>${waitMark(waitByKey.get(x.key))}<span class="nh-dotst nh-dotst-${sc}"${tip || ` title="${esc(LABEL[sc])}"`}>${sc === 'nieuw' ? '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 12a8 8 0 1 1-2.34-5.66"/><path d="M20 4v5h-5"/></svg>' : sc === 'onbekend' ? '?' : ''}</span></button>`;
      }).join('')}</section>`).join('')}`;
    if (!fresh0 && p.__nhHtml === html) return;
    p.__nhHtml = html;
    p.innerHTML = html;
    p.scrollTop = scroll;
    if (fresh0) place(p, pos.panel);
    p.querySelector('#x').onclick = () => { p.remove(); panelOpen = false; savePanel(); };
    p.querySelector('#nh-gear').onclick = () => { settingsOpen = !settingsOpen; render(); };
    const dg = p.querySelector('#nh-diag'); if (dg) dg.ontoggle = e => { diagOpen = e.target.open; e.stopPropagation(); };
    p.querySelector('#nh-diagon').onchange = e => { diagOn = e.target.checked; try { store?.set({ nhDiag: diagOn }); } catch (err) { } render(); };
    p.querySelector('#s').onclick = () => { mode = 'student'; saveMode(); paint(); };
    p.querySelector('#o').onclick = () => { mode = 'task'; saveMode(); paint(); };
    const sc0 = p.querySelector('#nh-sort-col'); if (sc0) sc0.onclick = () => { sortBy = 'column'; saveSort(); paint(); };
    const sw0 = p.querySelector('#nh-sort-wait'); if (sw0) sw0.onclick = () => { sortBy = 'wait'; saveSort(); paint(); };
    p.querySelector('#r').onclick = () => { mode = 'reg'; saveMode(); scan(); };
    p.querySelectorAll('.nh-regbox').forEach(b => b.onchange = () => setReg(b.dataset.p, b.dataset.m, b.checked));
    const rr = p.querySelector('#nh-regretry'); if (rr) rr.onclick = () => { regTried.clear(); regLog.clear(); autoRegisterMissing(); };
    const rd = p.querySelector('#nh-regdone'); if (rd) rd.ontoggle = e => { regDoneOpen = e.target.open; };
    const regMsg = t => { const m = p.querySelector('#nh-regmsg'); if (m) m.textContent = ' ' + t; };
    p.querySelector('#nh-bk-file').onclick = () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([backupText()], { type: 'application/json' }));
      a.download = `nakijkhulp-backup-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      regMsg('Back-up gedownload. Bewaar het bestand op een veilige plek.');
    };
    p.querySelector('#nh-bk-copy').onclick = () => navigator.clipboard.writeText(backupText()).then(() => regMsg('Back-up gekopieerd naar het klembord.')).catch(() => regMsg('Kopiëren mislukt.'));
    const restoreTxt = txt => { try { regMsg(restore(txt)); } catch (e) { regMsg('Dit is geen back-up van de Nakijkhulp.'); } };
    const inp = p.querySelector('#nh-rs-input');
    p.querySelector('#nh-rs-file').onclick = () => inp.click();
    inp.onchange = () => { const f = inp.files?.[0]; if (f) f.text().then(restoreTxt); };
    p.querySelector('#nh-rs-clip').onclick = () => navigator.clipboard.readText().then(restoreTxt).catch(() => regMsg('Het klembord kon niet gelezen worden.'));
    p.querySelector('#nh-hide').onchange = e => { hideConcepts = e.target.checked; save(); paint(); };
    p.querySelector('#nh-graded').onchange = e => { checkGraded = e.target.checked; save(); known.clear(); scan(); scanColumns(true); };
    p.querySelector('#nh-full').onchange = e => { includeFull = e.target.checked; save(); known.clear(); scan(); scanColumns(true); };
    p.querySelector('#nh-every').onchange = e => { gradedEvery = e.target.value; save(); checkAll(false); };
    p.querySelector('#nh-recheck').onclick = () => checkAll(true); // ook 'onbekend' opnieuw
    const fb = p.querySelector('#nh-fp'); if (fb) fb.onclick = fp;
    const cb = p.querySelector('#nh-cells'); if (cb) cb.onclick = cellsAll;
    p.querySelectorAll('.go').forEach(b => b.onclick = async () => {
      const x = itemOf(b.dataset.k) || cachedItems.find(c => c.key === b.dataset.k);
      if (!x) return;
      if (x.cacheOnly) { // v51/v53: op het moment van klikken opnieuw zoeken; zo nodig eerst alle studenten laden
        let sh = studentHref(x.i, x.p, x.student);
        if (!sh) { b.classList.add('nh-wait-load'); await loadAllRows(); b.classList.remove('nh-wait-load'); sh = studentHref(x.i, x.p, x.student); }
        if (sh) { x.href = sh.href; x.link = sh.link; x.navKey = sh.key; }
      }
      if (x.link?.isConnected && isItslUrl(x.link.href)) x.link.click(); else if (isItslUrl(x.href)) window.top.location.href = x.href;
    });
  }

  // Het beoordelingsoverzicht maakt rijen/kolommen pas aan als ze in beeld komen. Scrol er daarom één keer
  // stapsgewijs doorheen (verticaal en horizontaal) en zet daarna de scrollpositie terug.
  let exploring = false;
  // v54: alle studenten van het vak ophalen via dezelfde aanvraag die het beoordelingsoverzicht zelf gebruikt
  // (assessmentrecordpersonitems), maar met een grote pageSize. Geen scrollen nodig.
  // Levert per student het PersonId (= ViewPersonId in de links) en de naam.
  let loadingRows = null, rowsLoadedFor = '';
  const apiPersons = new Map(); // PersonId -> [namen in verschillende volgordes]
  function personsUrl() {
    const e = performance.getEntriesByType('resource').filter(x => /\/assessmentrecord\/assessmentrecordpersonitems\/v1/i.test(x.name)).pop();
    let u = null;
    if (e) u = new URL(e.name);
    else {
      const cid = (courseKey().match(/^c(\d+)$/) || [])[1];
      if (!cid) return null;
      u = new URL(`/restapi/personal/course/${cid}/assessmentrecord/assessmentrecordpersonitems/v1`, location.origin);
    }
    if (!isItslUrl(u.href) || u.origin !== location.origin) return null;
    u.searchParams.set('pageSize', '500'); u.searchParams.set('pageIndex', '0');
    return u;
  }
  // v55: gegevens uit de twee aanvragen van het beoordelingsoverzicht zelf.
  // - assessmentrecordelements: per kolom het GradeBookItemId en ElementId (= learningToolElementId)
  // - assessmentrecordpersonitems: per student en kolom: ingeleverd? wanneer? beoordeling (Scale = AssessmentItemId)
  // Een concept telt hier ook als 'ingeleverd'. Het onderscheid staat alleen in het inleveroverzicht van de opdracht;
  // dat wordt daarom alleen gelezen voor kolommen met inleveringen zonder beoordeling, en alleen als daar iets veranderde.
  const api = { loaded: false, t: 0, open: new Map(), sig: new Map(), nameToPid: new Map() };
  let colSig = {};      // opdracht -> handtekening van de inleveringen toen het inleveroverzicht laatst gelezen werd
  const triedSig = new Map();
  const saveColSig = () => { try { store?.set({ nhColSig: colSig }); } catch (e) { } };
  function apiUrl(kind) {
    const rx = kind === 'persons' ? /\/assessmentrecord\/assessmentrecordpersonitems\/v1/i : /\/assessmentrecord\/assessmentrecordelements\/v1/i;
    const e = performance.getEntriesByType('resource').filter(x => rx.test(x.name)).pop();
    let u = e ? new URL(e.name) : null;
    if (!u && performance.now() < 15000) return null; // v58: wachten op de aanvraag van het overzicht zelf, die het groepsfilter bevat
    if (!u) {
      const cid = (courseKey().match(/^c(\d+)$/) || [])[1]; if (!cid) return null;
      u = new URL(`/restapi/personal/course/${cid}/assessmentrecord/${kind === 'persons' ? 'assessmentrecordpersonitems' : 'assessmentrecordelements'}/v1`, location.origin);
    }
    if (u.origin !== location.origin) return null;
    if (kind === 'persons') { u.searchParams.set('pageSize', '500'); u.searchParams.set('pageIndex', '0'); }
    return u;
  }
  const getJson = async u => { const r = await fetch(u.href, { credentials: 'include', headers: { accept: 'application/json' } }); if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); };
  let apiBusy = null;
  function loadAllRows(maxAge = 0) {
    if (apiBusy) return apiBusy;
    if (api.loaded && Date.now() - api.t < maxAge) return Promise.resolve();
    apiBusy = (async () => {
      const ue = apiUrl('elements'), up = apiUrl('persons'); if (!ue || !up) return;
      if (api.url && api.url !== up.href.replace(/([?&])pageIndex=\d+/, '$1')) { apiPersons.clear(); mStud.clear(); } // v58: ander filter: oude studenten vergeten
      try {
        const ej = await getJson(ue);
        const items = Array.isArray(ej?.AssessmentRecordItems) ? ej.AssessmentRecordItems : [];
        const elOfGb = new Map(items.map(i => [String(i.GradeBookItemId), String(i.ElementId)]));
        api.title = new Map(items.filter(i => n(i.Title)).map(i => [String(i.ElementId), n(i.Title)])); // v59
        const isAssignment = new Map(items.map(i => [String(i.ElementId), !i.LearningToolId || i.LearningToolId === 5006])); // v57: toetsen e.d. hebben geen inleveroverzicht
        const title = new Map((ej?.AssessmentScales || []).flatMap(sc => (sc.Values || []).map(v => [v.AssessmentItemId, n(v.Title)])));
        const persons = [];
        for (let page = 0; page < 20; page++) {
          up.searchParams.set('pageIndex', String(page));
          const pj = await getJson(up);
          const arr = Array.isArray(pj?.EntityArray) ? pj.EntityArray : [];
          persons.push(...arr);
          if (!arr.length || (page + 1) * (pj.PageSize || 500) >= (pj.Total || 0)) break;
        }
        const open = new Map(), nameToPid = new Map();
        for (const x of persons) {
          const pid = String(x?.PersonId ?? ''); if (!/^\d+$/.test(pid)) continue;
          const f = n(x.FirstName), l = n(x.LastName), full = n(x.FullName);
          const names = [full, `${f} ${l}`, `${l}, ${f}`].filter(v => n(v.replace(',', '')));
          apiPersons.set(pid, names);
          for (const v of names) { const k = nameKey(v); if (!k) continue; nameToPid.set(k, nameToPid.has(k) && nameToPid.get(k) !== pid ? null : pid); }
          // ook het tabblad Registreren gebruikt deze cijfers, zodat alle studenten meetellen (niet alleen de eerste 25)
          let st = mStud.get(pid); if (!st) { st = { name: '', cells: new Map() }; mStud.set(pid, st); }
          if (!st.name) st.name = full || `${f} ${l}`;
          for (const a of (x.PersonAssessments || [])) {
            const gb = String(a.GradeBookItemId), el = elOfGb.get(gb);
            const grade = a.Scale ? title.get(a.Scale) : a.OverwrittenAssessmentItemId ? title.get(a.OverwrittenAssessmentItemId) : '';
            if (grade !== undefined) st.cells.set(gb, grade || '');
            // v56: nakijken = geen beoordeling, of een beoordeling die niet 100% Voldaan / Voldaan is (nieuwe versie mogelijk)
            const graded = !!(a.Scale || a.OverwrittenAssessmentItemId);
            const full = graded && isFull(grade || '');
            if (el && isAssignment.get(el) !== false && a.AnswerSubmitted && (!graded || (checkGraded && (!full || includeFull)))) {
              if (!open.has(el)) open.set(el, []);
              open.get(el).push({ pid, date: a.AnswerDateTime ? +new Date(a.AnswerDateTime) || 0 : 0, grade: graded ? (grade || '') : '' });
            }
          }
        }
        const sig = new Map([...open].map(([el, l]) => [el, 'v57|' + l.map(c => c.pid + '@' + c.date + '@' + c.grade).sort().join(',')]));
        Object.assign(api, { loaded: true, t: Date.now(), open, sig, nameToPid, url: up.href.replace(/([?&])pageIndex=\d+/, '$1') });
      } catch (e) { console.warn('[Nakijkhulp] gegevens van het overzicht ophalen mislukt', e); }
    })().finally(() => { apiBusy = null; });
    return apiBusy;
  }
  const inFilter = name => { const k = nameKey(name || ''); return !k || api.nameToPid.has(k); }; // ook bij dubbele namen (waarde null) 'in het filter'
  const pidOfName = name => { const k = nameKey(name || ''); return k ? api.nameToPid.get(k) || '' : ''; };
  const scroller = (el, axis) => {
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      const cs = e.ownerDocument.defaultView.getComputedStyle(e);
      if (axis === 'y' && /(auto|scroll)/.test(cs.overflowY) && e.scrollHeight > e.clientHeight + 20) return e;
      if (axis === 'x' && /(auto|scroll)/.test(cs.overflowX) && e.scrollWidth > e.clientWidth + 20) return e;
    }
    const se = el?.ownerDocument?.scrollingElement;
    if (se && (axis === 'y' ? se.scrollHeight > se.clientHeight + 20 : se.scrollWidth > se.clientWidth + 20)) return se;
    return null;
  };
  async function explore() {
    if (exploring) return;
    const first = docs().flatMap(cellsIn).find(c => c.querySelector('a[href]'));
    if (!first) return;
    const sy = scroller(first, 'y'), sx = scroller(first, 'x');
    if (!sy && !sx) return;
    exploring = true; paint();
    const wait = ms => new Promise(r => setTimeout(r, ms));
    const y0 = sy?.scrollTop || 0, x0 = sx?.scrollLeft || 0;
    const ys = sy ? Math.ceil(sy.scrollHeight / Math.max(200, sy.clientHeight * 0.8)) : 0;
    const xs = sx ? Math.ceil(sx.scrollWidth / Math.max(200, sx.clientWidth * 0.8)) : 0;
    try {
      for (let yi = 0; yi <= ys; yi++) {
        if (sy) sy.scrollTop = yi * sy.clientHeight * 0.8;
        for (let xi = 0; xi <= xs; xi++) {
          if (sx) sx.scrollLeft = xi * sx.clientWidth * 0.8;
          await wait(250);
          scan();
        }
      }
    } finally {
      if (sy) sy.scrollTop = y0;
      if (sx) sx.scrollLeft = x0;
      exploring = false;
      setTimeout(scan, 300);
    }
  }
  let rescanTimer = 0;
  const observed = new WeakSet();
  const ours = node => node?.nodeType === 1 && (node.matches?.('#nh-panel,#nh-launch,iframe.nh-probe') || node.closest?.('#nh-panel,#nh-launch'));
  const onMut = muts => {
    if (muts.every(m => ours(m.target) || [...m.addedNodes, ...m.removedNodes].every(ours))) return;
    clearTimeout(rescanTimer);
    rescanTimer = setTimeout(scan, 1500);
  };
  // Houd top en (later geladen) frames in de gaten.
  function observeAll() {
    docs().forEach(d => {
      if (observed.has(d)) return;
      observed.add(d);
      try { new MutationObserver(onMut).observe(d.documentElement, { childList: true, subtree: true }); } catch (e) { }
      d.defaultView?.addEventListener?.('load', () => setTimeout(() => { observeAll(); scan(); }, 500));
    });
  }
  const saveMode = () => { try { store?.set({ nhMode: mode }); } catch (e) { } };

  // Op een geopende opdracht: balk met vorige/volgende binnen dezelfde opdracht of dezelfde student.
  function navBar(nav) {
    const cur = parseLink(location.href)?.key;
    if (!cur || !nav?.list?.length) return;
    const me = nav.list.find(x => x.k === cur);
    if (!me) return;
    const byStudent = nav.mode === 'student';
    const gk = x => byStudent ? x.s : (x.g ?? x.t);       // groepssleutel: student of opdracht
    const gname = x => byStudent ? x.s : x.t;             // naam van de groep
    const other = x => byStudent ? x.t : x.s;             // naam binnen de groep
    const noun = byStudent ? 'student' : 'opdracht';
    // Sla over wat inmiddels niet meer na te kijken is (beoordeeld, onvolledig, concept).
    const still = x => {
      if (x.k === cur) return true;
      const st = statuses[x.k]?.s;
      if (x.kind === 'open') return !(hideConcepts && st === 'concept');
      return st === 'nieuw';
    };
    const live = nav.list.filter(still);
    const group = live.filter(x => gk(x) === gk(me));
    const i = group.findIndex(x => x.k === cur);
    // Groepen in paneelvolgorde, zodat je aan het eind door kunt naar de volgende student of opdracht.
    const keys = [...new Set(live.map(gk))];
    const gi = keys.indexOf(gk(me));
    const nextGroup = gi >= 0 && gi < keys.length - 1 ? live.find(x => gk(x) === keys[gi + 1]) : null;
    const prevGroupItems = gi > 0 ? live.filter(x => gk(x) === keys[gi - 1]) : [];
    const prevGroup = prevGroupItems[prevGroupItems.length - 1] || null;
    const prevIn = group[i - 1], nextIn = group[i + 1];
    const prev = prevIn || prevGroup, next = nextIn || nextGroup;
    const jumpPrev = !prevIn && !!prevGroup, jumpNext = !nextIn && !!nextGroup;
    let bar = document.querySelector('#nh-nav');
    if (!bar) { bar = document.createElement('div'); bar.id = 'nh-nav'; document.body.appendChild(bar); }
    const title = gname(me);
    const Noun = noun[0].toUpperCase() + noun.slice(1);
    const prevTip = prevIn ? esc(other(prevIn)) : prevGroup ? `Vorige ${noun}: ${esc(gname(prevGroup))}` : 'Dit is de eerste';
    const nextTip = nextIn ? esc(other(nextIn)) : nextGroup ? `Volgende ${noun}: ${esc(gname(nextGroup))}` : 'Dit is de laatste';
    const info = nextIn ? ' · volgende: ' + esc(other(nextIn)) : nextGroup ? ` · laatste · daarna ${noun}: ${esc(gname(nextGroup))}` : ' · alles gehad';
    bar.innerHTML = `<button id="nh-prev" class="${jumpPrev ? 'nh-jump' : ''}" ${prev ? '' : 'disabled'} title="${prevTip}">${jumpPrev ? '«' : '‹'}</button>
      <span class="nh-nav-txt"><small>${Noun}${keys.length > 1 && gi >= 0 ? ` ${gi + 1} van ${keys.length}` : ''}</small><b title="${esc(title)}">${esc(title)}</b><small>${i + 1} van ${group.length}${info}</small></span>
      <button id="nh-next" class="${jumpNext ? 'nh-jump nh-jump-txt' : ''}" ${next ? '' : 'disabled'} title="${nextTip}">${jumpNext ? `Volgende ${noun} »` : '›'}</button>
      <button id="nh-nav-x" title="Balk verbergen">×</button>`;
    const go = x => { if (x && isItslUrl(x.h)) window.top.location.href = x.h; };
    bar.querySelector('#nh-prev').onclick = () => go(prev);
    bar.querySelector('#nh-next').onclick = () => go(next);
    bar.querySelector('#nh-nav-x').onclick = () => bar.remove();
  }

  const start = () => {
    btn();
    setTimeout(() => { observeAll(); scan(); if (panelOpen && onGradebook() && !document.querySelector('#nh-panel')) render(); }, 700);
    setTimeout(() => { observeAll(); scan(); scheduleColumns(0); }, 2500);
    setInterval(observeAll, 3000); // nieuwe frames na navigatie binnen itslearning
    try { // v58: filter in het overzicht aangepast? dan meteen opnieuw ophalen
      new PerformanceObserver(list => {
        const e = list.getEntries().find(x => /\/assessmentrecord\/assessmentrecordpersonitems\/v1/i.test(x.name));
        if (!e) return;
        const u = new URL(e.name); u.searchParams.set('pageSize', '500'); u.searchParams.set('pageIndex', '0');
        if (u.href.replace(/([?&])pageIndex=\d+/, '$1') !== api.url) { api.t = 0; setTimeout(() => scanColumns(true), 300); }
      }).observe({ type: 'resource', buffered: false });
    } catch (e) { }
    setInterval(() => { if (!document.hidden && onGradebook()) scheduleColumns(); }, 5 * 60 * 1000); // v49: oude gegevens bijwerken
    try { chrome.runtime.onMessage.addListener(onRegStep); } catch(e){}
    try { chrome.runtime.onMessage.addListener(m=>{if(m?.nh==='cache-changed'&&!regRunning){columnDone=0;scheduleColumns()}}); } catch(e){}
    window.addEventListener('focus',()=>scheduleColumns()); document.addEventListener('visibilitychange',()=>{if(!document.hidden)scheduleColumns()});
  };
  if (store) store.get(['nhStatus', 'nhHide', 'nhGraded', 'nhFull', 'nhEvery', 'nhMode', 'nhNav', 'nhPanel', 'nhReg', 'nhPos', 'nhDiag', 'nhSort', 'nhDirty', 'nhColSig'], r => {
    if (isObj(r?.nhColSig)) colSig = Object.fromEntries(Object.entries(r.nhColSig).filter(([k, v]) => /^\d+$/.test(k) && typeof v === 'string' && v.length < 20000));
    if (Array.isArray(r?.nhDirty)) dirty = new Set(r.nhDirty.filter(x => /^\d+$/.test(String(x))).map(String));
    { const ck = parseLink(location.href)?.key; const el = ck?.split(':')[0]; if (el && /^\d+$/.test(el) && !dirty.has(el)) { dirty.add(el); saveDirty(); } } // v49: deze opdracht is geopend, dus straks bijwerken
    if (r?.nhSort === 'column' || r?.nhSort === 'wait') sortBy = r.nhSort;
    if (typeof r?.nhPanel === 'boolean') panelOpen = r.nhPanel;
    if (typeof r?.nhEvery === 'string' && Object.hasOwn(INTERVALS, r.nhEvery)) gradedEvery = r.nhEvery;
    if (r?.nhMode === 'student' || r?.nhMode === 'task' || r?.nhMode === 'reg') mode = r.nhMode;
    regs = cleanRegs(r?.nhReg);
    if (isObj(r?.nhPos)) pos = { btn: cleanPos(r.nhPos.btn), panel: cleanPos(r.nhPos.panel) };
    diagOn = r?.nhDiag === true;
    // Navigatielijst (met studentnamen) alleen gebruiken als hij recent is; anders opruimen.
    const nav = r?.nhNav;
    if (isObj(nav) && Array.isArray(nav.list) && Date.now() - (okTime(nav.t) || 0) < NAV_MAX_AGE) setTimeout(() => navBar(nav), 0);
    else if (nav) { try { store.remove('nhNav'); } catch (e) { } }
    const raw = r?.nhStatus;
    statuses = cleanStatuses(raw);
    if (typeof r?.nhHide === 'boolean') hideConcepts = r.nhHide;
    if (typeof r?.nhGraded === 'boolean') checkGraded = r.nhGraded;
    if (typeof r?.nhFull === 'boolean') includeFull = r.nhFull;
    if (isObj(raw) && Object.keys(raw).length !== Object.keys(statuses).length) save(); // opgeruimd: meteen bewaren
    start();
  });
  else start();
})();
