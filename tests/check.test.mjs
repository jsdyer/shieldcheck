import test from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../web/check.mjs';
import * as M from '../web/model.mjs';
import * as DNS from '../web/dns.mjs';

const signal = new AbortController().signal;
const domain = 'www.google.com';
const resolvers = ['good','bad','missing','denied'].map(id=>({id}));
const wire = name=>Buffer.from(DNS.buildResponse(name,{addresses:['192.0.2.1']})).toString('base64');

test('relay receives only a hostname, no credentials, and validates each answer independently',async()=>{
  let requests=0;
  async function post(url,opts) {
    requests++;
    assert.equal(url,C.relay);
    assert.equal(opts.method,'POST');
    assert.deepEqual(JSON.parse(opts.body),{domain});
    assert.equal(opts.credentials,'omit');
    assert.equal(opts.referrerPolicy,'no-referrer');
    assert.equal(opts.redirect,'error');
    return Response.json({domain,answers:{good:wire(domain),bad:wire('different.example'),denied:{error:'http_403'}}});
  }
  await assert.rejects(C.relayAnswers('https://www.google.com/path',resolvers,signal,post));
  const a=await C.relayAnswers(domain,resolvers,signal,post);
  assert.equal(requests,1);
  assert.equal(a.good.s,'R');
  assert.equal(a.bad.err,'Invalid DNS reply');
  assert.equal(a.missing.s,'E');
  assert.equal(a.denied.err,'HTTP 403');
  const failed=await C.relayAnswers(domain,resolvers,signal,async()=>new Response('',{status:429}));
  assert.match(failed.good.err,/limit/);
});

test('DNS errors cannot imply a block or dead domain',()=>{
  const live={s:'R',rc:'NOERROR',ips:['192.0.2.1']};
  for (const rc of ['SERVFAIL','REFUSED','FORMERR']) {
    const error={s:'N',rc};
    assert.equal(M.verdict(error,live),'error');
    assert.equal(M.verdict(live,error),'error');
    assert.equal(M.verdict({...error,ede:[17]},live),'blocked');
  }
  assert.equal(M.verdict(live,{s:'N',rc:'NXDOMAIN'}),'offline');
  assert.equal(M.verdict({s:'N',rc:'NXDOMAIN'},live),'blocked');
});

test('reject a mismatched or truncated DNS answer and keep commas in URL paths private',()=>{
  const bytes=new Uint8Array(DNS.buildResponse(domain));
  bytes[2]|=2;
  assert.throws(()=>DNS.parseResponse(bytes,domain),/truncated/);
  assert.deepEqual(M.parseList('https://user:pw@www.google.com/a,private.example?q=x#hash',25).hosts,[domain]);
});
