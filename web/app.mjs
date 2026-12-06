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

function renderScore() {
  const s = capture.summary;
  const threatCount = capture.rows.filter(row => !row.control).length;
  $('#score-lede').textContent = `${fmt.format(threatCount)} feed domains tested. Each fraction shows blocked domains out of the live domains with a usable answer for that filter.`;
  const ops = [...new Set(s.map((x) => x.operator))];
  $('#scoreboard').replaceChildren(...ops.map((op) => h('div', { class: 'op' }, h('h3', {}, op), h('div', { class: 'bars' },
    ...s.filter((x) => x.operator === op).flatMap((x) => [
      h('span', { class: 'name', title: x.name }, x.name.includes('·') ? x.name.split('·').pop().trim() : x.name),
      h('div', { class: 'track', role: 'img', 'aria-label': `${x.name}: ${pct(x.rate)} blocked` }, h('div', { class: `fill ${x.level}`, style: `width:${Math.round((x.rate || 0) * 100)}%` })),
      h('span', { class: 'num' }, `${pct(x.rate)} · ${x.blocked}/${x.live}`,
        x.unique !== null ? ` · ${x.unique} unique` : '',
        x.errors ? h('span', { class: 'warn' }, ` · ${x.errors} failed`) : '',
        x.controlBlocks.length ? h('span', { class: 'warn', title: x.controlBlocks.join(', ') }, ` · ${x.controlBlocks.length} control blocked`) : ''),
    ])))));
}

function renderSpeed() {
  const bt = index.block_times || {};
  const rows = capture.resolvers.filter((r) => r.baseline && bt[r.id]);
  const anyNew = rows.some((r) => bt[r.id].blockedAtFirstCheck + bt[r.id].blockedLater + bt[r.id].notBlocked > 0);
  $('#speed-lede').textContent = anyNew
    ? `Domains that first appeared in a feed after tracking began (${when(index.tracking_since)}), across ${fmt.format(index.tracked_domains)} domains seen in the last ${config.history_days} days. Captures run every six hours, so "first check" means within about six hours of the feed listing it.`
    : `Tracking began ${when(index.tracking_since)}. Block times appear once domains that are new since then have been checked in later captures.`;
  $('#speed').replaceChildren(
    h('thead', {}, h('tr', {}, ...['Filter', 'Blocked at first check', 'Blocked later', 'Median hours to block', 'Not blocked yet'].map((t) => h('th', { scope: 'col' }, t)))),
    h('tbody', {}, ...rows.map((r) => { const b = bt[r.id]; return h('tr', {}, h('td', {}, r.name), h('td', {}, fmt.format(b.blockedAtFirstCheck)), h('td', {}, fmt.format(b.blockedLater)), h('td', {}, b.medianHours === null ? '—' : b.medianHours.toFixed(1)), h('td', {}, fmt.format(b.notBlocked))); })));
}

function renderDomains() {
  const filtered = capture.resolvers.filter((r) => r.baseline);
  const security = filtered.filter((r) => r.level === 'security');
  const mode = $('#filter').value, q = $('#search').value.trim().toLowerCase();
  const isLive = (r) => filtered.some((x) => ['blocked', 'allowed'].includes(r.v[x.id]));
  const nBlocked = (r) => security.filter((x) => r.v[x.id] === 'blocked').length;
  const rows = capture.rows.filter((r) => {
    if (q && !r.domain.includes(q)) return false;
    if (mode === 'controls') return r.control;
    if (r.control) return false;
    if (mode === 'missed') return isLive(r) && nBlocked(r) === 0;
    if (mode === 'unique') return nBlocked(r) === 1;
    if (mode === 'offline') return filtered.every((x) => r.v[x.id] === 'offline');
    return true;
  });
  $('#count').textContent = `${fmt.format(rows.length)} shown`;
  $('#domains').replaceChildren(
    h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Domain'), h('th', { scope: 'col' }, 'Feed'), ...filtered.map((r) => h('th', { scope: 'col', title: r.name }, r.short || r.name)))),
    h('tbody', {}, ...rows.slice(0, 500).map((r) => h('tr', {}, h('td', { class: 'dom', title: r.domain }, r.domain), h('td', {}, r.feed), ...filtered.map((x) => cell(r.v[x.id]))))));
}

async function show(id) {
  const ticket=++revision;
  $('#capture-note').textContent = 'Loading the selected measurement…';
  $('#saved').disabled=true;
  try {
    const next=await getJson(`./data/captures/${encodeURIComponent(id)}.json`);
    if(ticket!==revision)return;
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
  $('#saved').disabled=false;
  if (id===index.captures[0].id) latestSinkholes=capture.sinkholes;
  const feeds = Object.entries(capture.feeds).map(([k, v]) => `${k} ${v.status === 'ok' ? `(${v.domains})` : `unavailable: ${v.status}`}`).join(', ');
  $('#capture-note').textContent = `Checked ${when(capture.captured)} · feeds: ${feeds}`;
  if ($('#result-saved')) { $('#result-saved').remove(); $('#live-status').textContent='Measurement changed. Select saved results again to compare this date.'; }
  renderScore(); renderSpeed(); renderDomains();
  const url = new URL(location.href);
  if (id === index.captures[0].id) url.searchParams.delete('capture');
  else url.searchParams.set('capture', id);
  if (url.href !== location.href) history.replaceState(null, '', url);
}

// Keep each vantage point separate. A relay result must never fill a browser cell.
let active;
const modeName={direct:'From your browser',relay:'From the CoolCode relay',saved:'Saved measurement'};
function resetChecks() {
  active?.abort();
  active=null;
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
    const panel=h('div',{id:'result-'+mode},h('h3',{},modeName[mode]+' · '+when(new Date())));
    const unknown=rows.reduce((sum,row)=>sum+Object.values(row.v).filter(v=>v==='error').length,0);
    if(unknown) {
      panel.append(h('p',{class:'notice'},viaRelay ?
        'Some comparisons are unknown. Open a filter to see which reply is missing. You can also look in the saved measurement.' :
        'Unknown means the browser could not complete the comparison. CIRA can answer DNS requests without giving this page permission to read the reply (CORS). A timeout, network rule or resolver error can also interrupt a lookup. You can request a separate check below.'));
      if(!viaRelay)panel.append(h('p',{class:'small'},'The relay sends only the hostnames to CoolCode’s Cloudflare Worker and asks the resolvers from there. Your browser results stay visible.'),
        h('button',{type:'button',id:'retry-relay',onclick:()=>liveCheck('relay')},'Compare via CoolCode relay'));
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
$('#relay').addEventListener('click',()=>liveCheck('relay'));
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
  await show(sel.value);
} catch (e) {
  if (!config) $('#capture-note').textContent = 'Configuration failed to load.';
  else { $('#capture').replaceChildren(h('option', {}, 'Unavailable')); $('#capture-note').textContent = 'The measurement history could not be loaded. You can still use the domain check below.'; }
  console.error(e);
}
