import * as M from './model.mjs';
import * as DNS from './dns.mjs';

export const relay = 'https://coolcode-visitor-api.jeffdyer.workers.dev/api/shieldcheck/compare';
export const labels = {allowed:'Resolves', blocked:'Block signal', offline:'No baseline IP', error:'Unknown'};
const failed = err => ({s:'E', err});

function reason(e, viaRelay) {
  if (e.name === 'TimeoutError') return 'Timed out';
  if (/^HTTP \d{3}$/.test(e.message)) {
    if (viaRelay && e.message === 'HTTP 429') return 'Relay limit reached. Try again in a minute.';
    return (viaRelay ? 'Relay ' : '') + e.message;
  }
  if (e.message === 'Invalid DNS reply') return e.message;
  return viaRelay ? 'Relay unavailable' : 'Browser could not read the reply';
}

function decode(value, domain) {
  if (typeof value !== 'string') {
    const error = value?.error;
    if (/^http_\d{3}$/.test(error)) return failed('HTTP '+error.slice(-3));
    return failed(error === 'timeout' ? 'Timed out' : error === 'invalid_response' ? 'Invalid DNS reply' : 'No reply from resolver');
  }
  try {
    if (value.length > 87380) throw new Error();
    return M.summarizeAnswer(DNS.parseResponse(Uint8Array.from(atob(value), c=>c.charCodeAt(0)), domain));
  } catch { return failed('Invalid DNS reply'); }
}

// Only called on an explicit relay click. URLs, ports and paths never enter this request.
export async function relayAnswers(domain, resolvers, signal, fetchImpl=fetch) {
  if (domain !== M.hostOf(domain)) throw new Error('Expected a hostname');
  try {
    const r = await fetchImpl(relay, {
      method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({domain}),
      credentials:'omit', redirect:'error', referrerPolicy:'no-referrer', cache:'no-store',
      signal:AbortSignal.any([signal, AbortSignal.timeout(22000)])
    });
    if (!r.ok) throw new Error('HTTP '+r.status);
    const data = await r.json();
    if (data.domain !== domain || !data.answers) throw new Error();
    return Object.fromEntries(resolvers.map(({id})=>[id, decode(data.answers[id], domain)]));
  } catch(e) {
    return Object.fromEntries(resolvers.map(({id})=>[id, failed(reason(e,true))]));
  }
}

export async function check(hosts, config, viaRelay, signal, progress) {
  const rows = hosts.map(domain=>({domain,answers:{}}));
  const jobs = viaRelay ? rows.map(row=>async()=>{
    row.answers = await relayAnswers(row.domain,config.resolvers,signal);
  }) : rows.flatMap(row=>config.resolvers.map(r=>async()=>{
    try {
      row.answers[r.id] = M.summarizeAnswer(await DNS.resolve(r.url,row.domain,{timeout:config.timeout_ms,signal}));
    } catch(e) { row.answers[r.id] = failed(reason(e,false)); }
  }));
  let next=0, done=0;
  await Promise.all(Array.from({length:viaRelay ? 3 : config.concurrency},async()=>{
    while (!signal.aborted && next<jobs.length) {
      await jobs[next++]();
      if (!signal.aborted) progress(++done,jobs.length);
    }
  }));
  return rows;
}

export function describe(a) {
  if (!a || a.s === 'E') return a?.err || 'No reply';
  const extended = (a.ede || []).map(code=>DNS.EDE[code] || 'DNS error '+code);
  const aliases = a.aliases?.map(name=>'Alias '+name) || [];
  return [a.rc, ...aliases, a.ips?.join(', ') || 'No IPv4 address', ...extended].filter(Boolean).join(' · ');
}
