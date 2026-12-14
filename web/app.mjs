import * as M from './model.mjs';
import * as C from './check.mjs';

const $ = (s) => document.querySelector(s);
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'style') el.style.cssText = v;
    else el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter((x) => x !== null && x !== undefined && x !== false));
  return el;
}
const fmt = new Intl.NumberFormat('en-CA');
const pct = (x) => (x === null ? '—' : `${Math.round(x * 100)}%`);
const when = (iso) => new Date(iso).toLocaleString('en-CA', { year:'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short' });
const cell = (v) => h('td', { class: `v ${v}`, title: v }, C.labels[v]);

let config, index, capture, latestSinkholes, displayedId, revision=0;

async function getJson(path) {
  const r = await fetch(path, { cache: 'no-cache' });
  if (!r.ok) throw new Error(`${r.status} for ${path}`);
  return r.json();
}

const label = r => r.short || r.name;
const feeds = {control:'Familiar sites',urlhaus:'URLhaus · malware'};
const controlsOnly = () => capture.rows.every(r=>r.control);
const securityIds = () => capture.resolvers.filter(r=>r.baseline && r.level==='security').map(r=>r.id);
const pairIds = () => [$('#left').value,$('#right').value];
const selectedFeed = row => !$('#feed').value || row.feed === $('#feed').value;
let pairGroup = '', pairDescription = '';
function excluded(c) {
  const reasons=[];
  if(c.failed) reasons.push(c.failed+' with a failed or missing comparison');
  if(c.noIP) reasons.push(c.noIP+' without an unfiltered IPv4 address');
  return reasons.length ? 'Excluded '+reasons.join(' and ')+'.' : 'No names were excluded from this comparison.';
}
const initial = new URLSearchParams(location.search);

function inspect(mode, group='', description='') {
  pairGroup=group;
  pairDescription=description;
  $('#filter option[value="pair"]').disabled=mode!=='pair';
  $('#filter').value=mode;
  $('#search').value='';
  renderDomains();
  $('#domains-title').focus();
  $('#domains-title').scrollIntoView();
}

function findings() {
  const ids=securityIds(), c=M.overlap(capture.rows,ids,controlsOnly());
  $('#findings').hidden=false;
  $('#agreement').textContent=ids.length<2 ? 'This measurement has fewer than two security profiles.' :
    c.usable ? `The ${ids.length} security filters disagreed on ${c.split} of ${c.usable} comparable names (${pct(c.split/c.usable)}). Choose a count to inspect the saved rows.` :
    'No name had a usable comparison for every security filter.';
  $('#breakdown').replaceChildren(...(ids.length<2 || !c.usable?[]:[
    ['Signal from all',c.all,'unanimous'],['Filters disagreed',c.split,'split'],['Signal from none',c.none,'missed']
  ].map(([text,n,mode])=>h('button',{disabled:!n,onclick:()=>inspect(mode)},h('strong',{},String(n)),text))));
  $('#coverage').replaceChildren('Security profiles only. '+excluded(c)+' ',
    c.failed+c.noIP ? h('button',{class:'text-action',onclick:()=>inspect('incomplete')},'Inspect excluded rows') : null);
  const options=capture.resolvers.filter(r=>r.baseline);
  $('#compare').hidden=options.length<2;
  $('#contrast').replaceChildren();
  if(options.length>=2) {
    const defaults=[ids[0]||options[0].id,ids.at(-1)||options[1].id];
    for(const [i,key] of ['left','right'].entries()) {
      const select=$('#'+key), value=select.value||initial.get(key);
      select.replaceChildren(...options.map(r=>h('option',{value:r.id},label(r))));
      select.value=options.some(r=>r.id===value)?value:defaults[i];
    }
    if($('#left').value===$('#right').value) $('#right').value=options.find(r=>r.id!==$('#left').value).id;
    const feed=$('#feed'), previous=feed.value || (feed.options.length ? '' : initial.get('feed'));
    const keys=[...new Set(capture.rows.map(r=>r.feed))];
    feed.replaceChildren(...keys.map(k=>h('option',{value:k},feeds[k]||k)));
    feed.value=keys.includes(previous)?previous:keys[0];
    feed.disabled=keys.length===1;
    renderPair();
  }
  const controls=capture.rows.filter(r=>r.control);
  const google=controls.find(r=>r.domain==='www.google.com');
  const aliases=options.filter(r=>google?.answers?.[r.id]?.aliases?.includes('forcesafesearch.google.com'));
  const box=$('#control-story');
  box.hidden=!controls.length;
  const tests=controls.flatMap(row=>options.map(r=>row.v[r.id]));
  const flags=tests.filter(v=>v==='blocked').length;
  const missing=tests.filter(v=>!['allowed','blocked'].includes(v)).length;
  box.replaceChildren(h('h3',{},'What happened on familiar sites?'),
    h('p',{},`${controls.length} control names produced ${flags} block signals across ${tests.length} filter checks. ${missing} checks were inconclusive.`),
    aliases.length ? h('p',{},`For www.google.com, ${aliases.map(label).join(', ')} returned the alias forcesafesearch.google.com. A name can resolve while a family setting changes search results. `) : null,
    aliases.length ? h('details',{},h('summary',{},'Inspect saved Google replies'),resultCard(google,capture.resolvers)) : null,
    h('button',{class:'text-action',onclick:()=>inspect('controls')},'Inspect controls'));
}

function renderPair() {
  const ids=pairIds(), [a,b]=ids.map(id=>label(capture.resolvers.find(r=>r.id===id)));
  $('#pair-date').textContent='Saved '+when(capture.captured);
  const c=M.overlap(capture.rows.filter(selectedFeed),ids,$('#feed').value==='control');
  const feed=$('#feed').selectedOptions[0].textContent;
  $('#pair-summary').textContent=c.usable ?
    `${a} signalled a block on ${c.all+c.left} of ${c.usable} comparable names. ${b} did so on ${c.all+c.right}. Their results differed on ${c.split}.` :
    'No usable comparisons for this pair and sample. Try another selection.';
  $('#pair-bars').replaceChildren(...(c.usable ? [
    ['all','Both signalled a block'],['left',a+' only'],['right',b+' only'],['none','Neither signalled a block']
  ].map(([key,text])=>h('button',{class:'pair-row',disabled:!c[key],
    onclick:()=>inspect('pair',key,`${a} and ${b} · ${feed} · ${text}`)},
    h('span',{},text),h('span',{class:'pair-track','aria-hidden':'true'},h('i',{style:'width:'+100*c[key]/c.usable+'%'})),
    h('strong',{},`${c[key]} · ${pct(c[key]/c.usable)}`))) : []));
  $('#pair-coverage').textContent=excluded(c)+(c.usable?' Choose a bar to inspect its rows.':'');
  const contrast=$('#contrast');
  contrast.replaceChildren();
  if(c.usable) {
    contrast.append(h('strong',{},'How much overlap was there? '),
      a+' and '+b+' both signalled a block on '+c.all+' of '+c.usable+' comparable names ('+feed+'). Exactly one signalled on '+c.split+'. ',
      h('a',{href:'#compare'},'Inspect this pair'));
  }
  const link=new URL(location.pathname,location.origin);
  for(const [key,value] of [['capture',displayedId],['left',ids[0]],['right',ids[1]],['feed',$('#feed').value]]) if(value) link.searchParams.set(key,value);
  link.hash='compare';
  $('#share-pair').href=link.href;
  if($('#filter').value==='pair') $('#filter').value='all';
  $('#filter option[value="pair"]').disabled=true;
  for (const key of ['left','right']) $('#'+key).dataset.previous=$('#'+key).value;
}
function syncPairLink() {
  // Only persist public filter IDs. Never include domain searches or live input.
  const url=new URL(location.href);
  if (!url.searchParams.has('left') && !url.searchParams.has('right')) return;
  const saved=new URL($('#share-pair').href);
  saved.hash=url.hash;
  history.replaceState(null,'',saved);
}
for(const key of ['left','right','feed']) $('#'+key).addEventListener('change',()=>{
  if($('#left').value===$('#right').value) {
    const other=$(key==='left'?'#right':'#left');
    other.value=$('#'+key).dataset.previous;
  }
  renderPair();
  renderDomains();
  syncPairLink();
});

function renderScore() {
  const familiar = controlsOnly();
  const s = familiar ? M.summarize(capture.rows,capture.resolvers,true) : capture.summary;
  const sampleSize = capture.rows.filter(row => Boolean(row.control)===familiar).length;
  $('#score-lede').textContent = `${fmt.format(sampleSize)} ${familiar?'familiar sites':'URLhaus names'} tested. Each fraction counts block signals among that filter’s usable comparisons.`;
  const ops = [...new Set(s.map((x) => x.operator))];
  $('#scoreboard').replaceChildren(...ops.map((op) => h('div', { class: 'op' }, h('h3', {}, op), h('div', { class: 'bars' },
    ...s.filter((x) => x.operator === op).flatMap((x) => [
      h('span', { class: 'name', title: x.name }, x.name.includes('·') ? x.name.split('·').pop().trim() : x.name),
      h('div', { class: 'track', role: 'img', 'aria-label': `${x.name}: ${pct(x.rate)} blocked` }, h('div', { class: `fill ${x.level}`, style: `width:${Math.round((x.rate || 0) * 100)}%` })),
      h('span', { class: 'num' }, `${pct(x.rate)} · ${x.blocked}/${x.live}`,
        x.unique !== null ? ` · ${x.unique} only here` : '',
        sampleSize-x.live-x.errors ? h('span',{},` · ${sampleSize-x.live-x.errors} no baseline IP`) : '',
        x.errors ? h('span', { class: 'warn' }, ` · ${x.errors} failed`) : '',
        x.controlBlocks.length ? h('span', { class: 'warn', title: x.controlBlocks.join(', ') }, ` · ${x.controlBlocks.length} control blocked`) : ''),
    ])))));
}

function renderSpeed() {
  $('#speed-title').closest('section').hidden=!index.tracked_domains;
  const bt = index.block_times || {};
  const rows = capture.resolvers.filter((r) => r.baseline && bt[r.id]);
  const anyNew = rows.some((r) => bt[r.id].blockedAtFirstCheck + bt[r.id].blockedLater + bt[r.id].notBlocked > 0);
  $('#speed-lede').textContent = anyNew
    ? `History through ${when(index.built)}, independent of the date selector. This counts names first sampled after tracking began (${when(index.tracking_since)}) and seen within ${config.history_days} days. “First” means our first check. The median covers names with a recorded signal. Gaps, failures and names leaving the feed can hide later changes.`
    : `Tracking began ${when(index.tracking_since)}. Block times appear once domains that are new since then have been checked in later captures.`;
  $('#speed').replaceChildren(
    h('thead', {}, h('tr', {}, ...['Filter', 'Signal at first check', 'First signal later', 'Median hours from first check', 'No recorded signal'].map((t) => h('th', { scope: 'col' }, t)))),
    h('tbody', {}, ...rows.map((r) => { const b = bt[r.id]; return h('tr', {}, h('td', {}, r.name), h('td', {}, fmt.format(b.blockedAtFirstCheck)), h('td', {}, fmt.format(b.blockedLater)), h('td', {}, b.medianHours === null ? '—' : b.medianHours.toFixed(1)), h('td', {}, fmt.format(b.notBlocked))); })));
}

function renderDomains() {
  const filtered = capture.resolvers.filter((r) => r.baseline);
  const security = filtered.filter((r) => r.level === 'security');
  const mode = $('#filter').value, q = $('#search').value.trim().toLowerCase();
  const ids=security.map(r=>r.id);
  const nBlocked = (r) => security.filter((x) => r.v[x.id] === 'blocked').length;
  const familiar = controlsOnly();
  const rows = capture.rows.filter((r) => {
    if (q && !r.domain.includes(q)) return false;
    if (mode === 'controls') return r.control;
    if (mode === 'pair') return selectedFeed(r) && M.overlapGroup(r,pairIds())===pairGroup;
    if (r.control && !familiar) return false;
    const group=M.overlapGroup(r,ids);
    if (mode === 'missed') return group==='none';
    if (mode === 'unanimous') return group==='all';
    if (mode === 'split') return ['left','right','mixed'].includes(group);
    if (mode === 'incomplete') return ['failed','noIP'].includes(group);
    if (mode === 'unique') return !['failed','noIP'].includes(group) && nBlocked(r)===1;
    if (mode === 'offline') return filtered.every((x) => r.v[x.id] === 'offline');
    return true;
  });
  $('#domain-scope').textContent=mode==='pair'?pairDescription:'';
  $('#count').textContent = rows.length>500 ? 'First 500 of '+fmt.format(rows.length)+' matches' : `${fmt.format(rows.length)} shown`;
  $('#domains').replaceChildren(
    h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Domain'), h('th', { scope: 'col' }, 'Sample'), ...filtered.map((r) => h('th', { scope: 'col', title: r.name }, r.short || r.name)))),
    h('tbody', {}, ...rows.slice(0, 500).map((r) => h('tr', {}, h('td', { class: 'dom', title: r.domain }, r.domain), h('td', {}, r.feed), ...filtered.map((x) => cell(r.v[x.id]))))));
}

async function show(id) {
  const ticket=++revision;
  $('#capture-note').textContent = 'Loading the selected measurement…';
  $('#saved').disabled=true;
  try {
    const next=await getJson(`./data/captures/${encodeURIComponent(id)}.json`);
    if(ticket!==revision)return;
    // Re-read the saved replies under one set of rules. Historical totals
    // in index.block_times cannot be reconstructed from a single capture.
    M.classifyRows(next.rows,next.resolvers,next.sinkholes||{});
    next.summary=M.summarize(next.rows,next.resolvers);
    capture=next;
    displayedId=id;
  } catch {
    if(ticket!==revision)return;
    $('#capture').value=displayedId||'';
    $('#saved').disabled=!capture;
    $('#capture-note').textContent='Could not load '+id+'. '+(capture ?
      'Still showing '+when(capture.captured)+'. Select another date to retry.' :
      'Only the page summary is available. Reload to retry or use a live check below.');
    return;
  }
  $('#archive-note').textContent='';
  $('#saved').disabled=false;
  if (id===index.captures[0].id) latestSinkholes=capture.sinkholes;
  const familiar=controlsOnly();
  $('#capture-note').textContent = `Checked ${when(capture.captured)} · ` + (familiar
    ? 'Familiar sites only. No usable URLhaus sample. These checks can reveal unexpected filtering but cannot measure malware detection.'
    : 'URLhaus sample. Familiar sites are shown separately.');
  $('#filter option[value="all"]').textContent=familiar?'All familiar sites':'All URLhaus names';
  $('#filter option[value="controls"]').hidden=familiar;
  if(familiar && $('#filter').value==='controls') $('#filter').value='all';
  if ($('#result-saved')) { $('#result-saved').remove(); $('#live-status').textContent='Measurement changed. Select saved results again to compare this date.'; }
  updateEvidence();
  renderScore(); renderSpeed(); findings(); renderDomains();
  const url = new URL(location.href);
  if (id === index.captures[0].id && initial.get('capture')!==id) url.searchParams.delete('capture');
  else url.searchParams.set('capture', id);
  if (url.href !== location.href) history.replaceState(null, '', url);
  if(!$('#compare').hidden) syncPairLink();
}

// Keep each vantage point separate. A relay result must never fill a browser cell.
let active;
const completed = {};
const dialog = $('#relay-dialog');
function previewRelay() {
  const value=$('#live-input').value;
  const {hosts}=M.parseList(value,config.live_max_domains);
  if(!hosts.length) {
    $('#live-status').textContent='Enter at least one domain or URL.';
    return;
  }
  $('#relay-names').replaceChildren(...hosts.map(host=>h('li',{},host)));
  $('#relay-confirm').onclick=()=>{
    dialog.close();
    if(value===$('#live-input').value) liveCheck('relay');
  };
  dialog.showModal();
}
$('#relay-cancel').addEventListener('click',()=>dialog.close());
dialog.addEventListener('close',()=>{
  $('#relay-confirm').onclick=null;
  $('#relay-names').replaceChildren();
});

// Read only data already in this tab. A missing saved row or a different
// historical baseline must not be interpreted as a filter verdict.
function updateEvidence() {
  const out=$('#evidence');
  out.replaceChildren();
  out.hidden=true;
  const direct=completed.direct;
  if(!direct)return;
  const point=(title,stamp,text)=>h('div',{},
    h('dt',{},title),h('dd',{},text,stamp && h('small',{},when(stamp))));
  const items=[];
  for(const row of direct.rows) {
    const gaps=config.resolvers.filter(r=>r.baseline && ['error','offline'].includes(row.v[r.id]));
    if(!gaps.length)continue;
    const saved=capture?.rows.find(item=>item.domain===row.domain);
    const relay=completed.relay?.rows.find(item=>item.domain===row.domain);
    items.push(h('h4',{},row.domain));
    for(const r of gaps) {
      const match=capture?.resolvers.some(x=>x.id===r.id && x.baseline===r.baseline);
      const archive=!capture?'No sample loaded':!saved?'Outside this sample':
        !match?'No matching filter pair':C.labels[saved.v[r.id]] || 'Missing result';
      const missing=row.v[r.id]==='offline' ? 'Unfiltered lookup returned no IPv4 address' :
        [r.id,r.baseline].filter(id=>!row.answers[id] || row.answers[id].s==='E')
          .map(id=>(id===r.id?'Filter':'Unfiltered')+' · '+C.describe(row.answers[id])).join(' / ') || 'Incomplete comparison';
      items.push(h('div',{class:'gap'},h('b',{},label(r)),
        h('dl',{},
          point('Your browser',direct.stamp,missing),
          point('Saved · scheduled check',capture?.captured,archive),
          point('Optional relay · Cloudflare',completed.relay?.stamp,relay ? C.labels[relay.v[r.id]] : 'No relay result'))));
    }
  }
  if(!items.length)return;
  out.hidden=false;
  out.append(h('h3',{},'Inconclusive browser comparisons'),
    h('p',{},'A missing reply does not prove blocking. The selected saved sample is compared on this device. Results can differ by time and network.'),
    ...items);
}

const modeName={direct:'From your browser',relay:'From the CoolCode relay',saved:'Saved measurement'};
function resetChecks() {
  active?.abort();
  active=null;
  delete completed.direct;
  delete completed.relay;
  updateEvidence();
  $('#live').replaceChildren();
  $('#live-status').textContent='';
  $('#live-stop').hidden=true;
}

function resultCard(row,resolvers) {
  const filters=resolvers.filter(r=>r.baseline);
  const total=v=>filters.filter(r=>row.v[r.id]===v).length;
  const missing=total('error')+total('offline');
  const card=h('article',{},h('h4',{},row.domain));
  card.append(h('p',{class:'tally'},[
    total('allowed') && `Resolves on ${total('allowed')}`,
    total('blocked') && `Block signal on ${total('blocked')}`,
    missing && `${missing} inconclusive`
  ].filter(Boolean).join(' · ')));
  for (const r of filters) {
    const v=row.v[r.id], base=resolvers.find(x=>x.id===r.baseline);
    const a=row.answers[r.id], b=row.answers[r.baseline];
    const why={
      allowed:'The filter returned an address with no recognised block signal. A family filter may still restrict search results. This cannot tell you whether the site is safe.',
      blocked:'The unfiltered service returned an address. The filter indicated a block, returned no address or pointed to a suspected block page. This is an inference.',
      offline:'The unfiltered service returned no IPv4 address, so there is no working comparison. The site could still be reachable.',
      error:'One or both lookups failed. We cannot tell whether this filter blocked the name.'
    }[v];
    const issue = v==='error' ? (!a || a.s==='E' ? C.describe(a) : !b || b.s==='E' ? 'Unfiltered check failed' : 'DNS error') : '';
    const alias = a?.aliases?.includes('forcesafesearch.google.com') ? 'Google SafeSearch alias returned' : '';
    card.append(h('details',{},
      h('summary',{},r.short || r.name,h('strong',{class:v},C.labels[v]),issue && h('small',{},issue),alias && h('small',{},alias)),
      h('p',{},why),
      h('dl',{},h('dt',{},r.name),h('dd',{},C.describe(a)),h('dt',{},base.name+' (unfiltered)'),h('dd',{},C.describe(b)))));
  }
  return card;
}

function savedResults(hosts) {
  const section=h('div',{id:'result-saved'});
  if(!capture) return h('p',{},'No measurement loaded. Try the browser check.');
  section.append(h('h3',{},modeName.saved+' · '+when(capture.captured)),
    h('p',{},'These are the recorded results from the scheduled check. They can differ from a fresh lookup.'));
  for(const host of hosts) {
    const row=capture.rows.find(r=>r.domain===host);
    section.append(row ? resultCard(row,capture.resolvers) : h('p',{},host+' was outside this sample. Try a live check.'));
  }
  return section;
}

async function liveCheck(mode) {
  active?.abort();
  const task=active=new AbortController();
  const {hosts,invalid,truncated}=M.parseList($('#live-input').value,config.live_max_domains);
  const status=$('#live-status');
  $('#live-stop').hidden=true;
  if(!hosts.length) { status.textContent='Enter at least one domain or URL.'; return; }
  const skipped=[invalid.length ? `Skipped ${invalid.length} invalid entries.` : '',
    truncated ? `Only the first ${config.live_max_domains} names were checked.` : ''].filter(Boolean).join(' ');
  $('#result-'+mode)?.remove();
  if(mode==='saved') {
    $('#live').prepend(savedResults(hosts));
    status.textContent=capture?'Looked in the selected measurement on this device. '+skipped:'No measurement loaded. Try a live check or reload the page.';
    status.scrollIntoView({block:'start'});
    return;
  }
  delete completed[mode];
  updateEvidence();
  const viaRelay=mode==='relay';
  $('#live-stop').hidden=false;
  status.textContent='Checking…';
  status.scrollIntoView({block:'nearest'});
  try {
    const rows=await C.check(hosts,config,viaRelay,task.signal,(done,n)=>{
      status.textContent=`${modeName[mode]} · ${done} of ${n} ${viaRelay?'names':'lookups'} checked…`;
    });
    if(task.signal.aborted) return;
    // Only use block-page addresses from a larger measured sample. Shared CDN
    // addresses in a visitor's short list are poor evidence of a block.
    M.classifyRows(rows,config.resolvers,latestSinkholes || {});
    const stamp=new Date();
    completed[mode]={rows,stamp};
    updateEvidence();
    const panel=h('div',{id:'result-'+mode},h('h3',{},modeName[mode]+' · '+when(stamp)));
    const unknown=rows.reduce((sum,row)=>sum+Object.values(row.v).filter(v=>v==='error').length,0);
    if(unknown) {
      panel.append(h('p',{class:'notice'},viaRelay ?
        'Some comparisons are unknown. Open a filter to see which reply is missing. You can also look in the saved measurement.' :
        'Unknown means the browser could not complete the comparison. CIRA can answer DNS requests without giving this page permission to read the reply (CORS). A timeout, network rule or resolver error can also interrupt a lookup. You can request a separate check below.'));
      if(!viaRelay)panel.append(h('p',{class:'small'},'The relay sends only the hostnames to CoolCode’s Cloudflare Worker and asks the resolvers from there. Your browser results stay visible.'),
        h('button',{type:'button',id:'retry-relay',onclick:previewRelay},'Compare via CoolCode relay'));
    }
    panel.append(h('p',{class:'small'},'Open a filter to compare its reply with the same provider’s unfiltered reply.'),
      ...rows.map(row=>resultCard(row,config.resolvers)));
    $('#live').prepend(panel);
    status.textContent='Checked '+hosts.length+(hosts.length===1?' name. ':' names. ')+(unknown?unknown+(unknown===1?' comparison is unknown. ':' comparisons are unknown. '):'')+skipped;
  } catch {
    if(!task.signal.aborted) status.textContent='The check could not finish. Try the saved measurement.';
  } finally {
    if(!task.signal.aborted) $('#live-stop').hidden=true;
  }
}

$('#live-form').addEventListener('submit',e=>{e.preventDefault(); if(config) liveCheck('direct');});
$('#live-input').addEventListener('input',resetChecks);
$('#live-clear').addEventListener('click',()=>{ resetChecks(); $('#live-input').value=''; $('#live-input').focus(); });
$('#live-stop').addEventListener('click',()=>{
  active?.abort();
  $('#live-stop').hidden=true;
  $('#live-status').textContent='Stopped. Earlier completed checks remain below.';
});
$('#relay').addEventListener('click',previewRelay);
$('#saved').addEventListener('click',()=>liveCheck('saved'));
for(const button of document.querySelectorAll('[data-sample]')) button.addEventListener('click',()=>{
  resetChecks();
  $('#live-input').value=button.dataset.sample;
  liveCheck('saved');
});
$('#filter').addEventListener('change', () => capture && renderDomains());
$('#search').addEventListener('input', () => capture && renderDomains());

try {
  config = await getJson('./config.json');
  $('#live-options').disabled=false;
  $('#live-max').textContent = config.live_max_domains;
  index = await getJson('./data/index.json');
  if (!index.captures?.length) throw new Error('no captures');
  const sel = $('#capture');
  sel.replaceChildren(...index.captures.map((c, n) => h('option', { value: c.id }, `${c.id.replace('T', ' ')}:00 UTC${n === 0 ? ' (latest)' : ''}`)));
  const wanted = new URL(location.href).searchParams.get('capture');
  sel.value = index.captures.some((c) => c.id === wanted) ? wanted : index.captures[0].id;
  sel.disabled = index.captures.length < 2;
  sel.addEventListener('change', () => show(sel.value));
  if (sel.value !== index.captures[0].id) {
    getJson('./data/captures/'+encodeURIComponent(index.captures[0].id)+'.json')
      .then(data=>{ latestSinkholes=data.sinkholes; }).catch(()=>{});
  }
  const expired=wanted && sel.value!==wanted;
  await show(sel.value);
  if (expired && capture) {
    $('#archive-note').textContent='The requested date is unavailable. Showing '+when(capture.captured)+' instead.';
    $('#capture-note').prepend('Requested date unavailable. ');
  }
  if (capture && ['#compare','#findings','#control-story','#score-title','#live-title','#domains-title'].includes(location.hash)) $(location.hash).scrollIntoView();
} catch (e) {
  if (!config) $('#capture-note').textContent = 'Configuration failed to load.';
  else { $('#capture').replaceChildren(h('option', {}, 'Unavailable')); $('#capture-note').textContent = 'The measurement history could not be loaded. You can still use the domain check below.'; }
  console.error(e);
}
