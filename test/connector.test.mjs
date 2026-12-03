import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm,readdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes,scryptSync} from 'node:crypto';
import {createConnector,configFromEnv,encrypt,decrypt} from '../server.mjs';

const salt='a'.repeat(32),password='test-only-password-very-long';
const admin=`Basic ${Buffer.from(`brian:${password}`).toString('base64')}`;
function config(dataDir){return configFromEnv({PUBLIC_ORIGIN:'http://127.0.0.1:3000',QBO_ENV:'sandbox',TOKEN_ENCRYPTION_KEY_BASE64:randomBytes(32).toString('base64'),ADMIN_PASSWORD_SCRYPT:`${salt}:${scryptSync(password,salt,64).toString('hex')}`,ERP_READ_KEY:'r'.repeat(43),QBO_CLIENT_ID:'test-id',QBO_CLIENT_SECRET:'test-secret',QBO_ALLOWED_REALM_ID:'123456',DATA_DIR:dataDir});}
async function setup(t,vendor){
  const dir=await mkdtemp(join(tmpdir(),'smackin-qbo-'));
  let clock=Date.now();const calls=[];const c=config(dir);
  const app=await createConnector(c,{now:()=>clock,fetchImpl:async(url,opts)=>{calls.push({url:String(url),opts});return vendor(String(url),opts);}});
  await new Promise(r=>app.server.listen(0,'127.0.0.1',r));c.origin=`http://127.0.0.1:${app.server.address().port}`;
  // For tests, the OAuth callback origin is the configured origin at construction.
  const call=(path,options={})=>fetch(c.origin+path,{redirect:'manual',...options});
  t.after(async()=>{await app.close();await rm(dir,{recursive:true,force:true});});
  return {dir,c,app,calls,call,advance:n=>clock+=n,now:()=>clock};
}
async function start(ctx){
  const get=await ctx.call('/quickbooks/connect',{headers:{Authorization:admin}});assert.equal(get.status,200);
  const cookie=get.headers.get('set-cookie').split(';')[0];const body=await get.text();
  const csrf=body.match(/name="csrf" value="([^"]+)"/)[1];
  const post=await ctx.call('/quickbooks/connect',{method:'POST',headers:{Authorization:admin,Cookie:cookie,Origin:ctx.c.origin,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf})});
  assert.ok([200,302].includes(post.status));
  const destination=post.status===302?post.headers.get('location'):(await post.text()).match(/href="(https:\/\/appcenter\.intuit\.com\/connect\/oauth2[^\"]+)"/)?.[1]?.replaceAll('&amp;','&');
  assert.ok(destination,'The authenticated form must hand off to Intuit');const redirect=new URL(destination);
  assert.equal(redirect.origin,'https://appcenter.intuit.com');
  assert.equal(redirect.searchParams.get('scope'),'com.intuit.quickbooks.accounting');
  return {cookie,csrf,state:redirect.searchParams.get('state')};
}
const token=()=>new Response(JSON.stringify({access_token:'secret-access',refresh_token:'secret-refresh',expires_in:3600}),{status:200});
const callback=(ctx,s,realm='123456')=>ctx.call(`/quickbooks/callback?code=one-time-code&realmId=${realm}&state=${s.state}`,{headers:{Cookie:s.cookie}});
const readHeaders={Authorization:`Bearer ${'r'.repeat(43)}`};

test('AES encryption protects tokens and rejects tampering',()=>{
  const key=randomBytes(32);const sealed=encrypt({token:'secret-value'},key);
  assert.ok(!sealed.includes('secret-value'));assert.equal(decrypt(sealed,key).token,'secret-value');
  const obj=JSON.parse(sealed),body=Buffer.from(obj.body,'base64');body[0]^=1;obj.body=body.toString('base64');
  assert.throws(()=>decrypt(JSON.stringify(obj),key));assert.throws(()=>decrypt(sealed,randomBytes(32)));
});
test('production refuses HTTP and unknown environment',()=>{
  assert.throws(()=>configFromEnv({PUBLIC_ORIGIN:'http://127.0.0.1:3000',QBO_ENV:'production'}),/HTTPS/);
  assert.throws(()=>configFromEnv({QBO_ENV:'typo'}),/QBO_ENV/);
});
test('public documents are drafts and secrets/admin endpoints are protected',async t=>{
  const ctx=await setup(t,()=>{throw new Error('No vendor calls expected');});
  assert.equal((await ctx.call('/quickbooks/connect')).status,401);
  assert.equal((await ctx.call('/api/company')).status,401);
  const privacy=await ctx.call('/privacy');assert.equal(privacy.status,200);assert.match(await privacy.text(),/DRAFT/);
  assert.equal((await ctx.call('/data/tokens.aes.json')).status,404);
  assert.equal(ctx.calls.length,0);
});
test('CSRF origin and token checks reject connection attempts',async t=>{
  const ctx=await setup(t,token);const s=await start(ctx);
  for(const [origin,csrf] of [['https://evil.invalid',s.csrf],[ctx.c.origin,'wrong']]){
    const r=await ctx.call('/quickbooks/connect',{method:'POST',headers:{Authorization:admin,Cookie:s.cookie,Origin:origin,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf})});assert.equal(r.status,403);
  }
  assert.equal(ctx.calls.length,0);
});
test('OAuth state requires the original browser and expires',async t=>{
  const ctx=await setup(t,token);const s=await start(ctx);
  assert.equal((await ctx.call(`/quickbooks/callback?state=${s.state}&code=x&realmId=123456`)).status,403);
  assert.equal((await callback(ctx,{...s,state:'wrong'})).status,403);
  ctx.advance(11*60000);assert.equal((await callback(ctx,s)).status,403);assert.equal(ctx.calls.length,0);
});
test('wrong company is refused before exchanging authorization code',async t=>{
  const ctx=await setup(t,token);const s=await start(ctx);
  assert.equal((await callback(ctx,s,'987654')).status,400);assert.equal(ctx.calls.length,0);
});
test('OAuth code is consumed once and saved tokens are encrypted',async t=>{
  const ctx=await setup(t,token);const s=await start(ctx);
  const done=await callback(ctx,s);assert.equal(done.status,302);assert.equal(done.headers.get('location'),'/quickbooks/connect?result=connected');
  assert.equal((await callback(ctx,s)).status,403);assert.equal(ctx.calls.length,1);
  const stored=await readFile(join(ctx.dir,'tokens.aes.json'),'utf8');assert.ok(!stored.includes('secret-access'));assert.ok(!stored.includes('secret-refresh'));
  assert.equal(decrypt(stored,ctx.c.key).realm,'123456');
});
test('ERP write requests and arbitrary paths cannot reach QuickBooks',async t=>{
  const ctx=await setup(t,token);const s=await start(ctx);await callback(ctx,s);const before=ctx.calls.length;
  assert.equal((await ctx.call('/api/entities/Invoice',{method:'POST',headers:readHeaders,body:'{}'})).status,405);
  assert.equal((await ctx.call('/api/entities/Invoice?limit=1%20delete',{headers:readHeaders})).status,400);
  assert.equal((await ctx.call('/api/https://evil.invalid',{headers:readHeaders})).status,404);
  assert.equal((await ctx.call('/api/reports/ProfitAndLoss?url=https://evil.invalid',{headers:readHeaders})).status,400);
  assert.equal((await ctx.call('/api/reports/ProfitAndLoss?start_date=2026-02-30',{headers:readHeaders})).status,400);
  assert.equal((await ctx.call('/api/reports/ProfitAndLoss?start_date=2026-10-01&end_date=2026-09-01',{headers:readHeaders})).status,400);
  assert.equal(ctx.calls.length,before);
});
test('concurrent reads refresh once, save the newest token and use only GET',async t=>{
  let refreshCount=0;
  const ctx=await setup(t,(url,opts)=>{
    if(url.includes('/tokens/bearer')){
      if(opts.body.get('grant_type')==='refresh_token'){refreshCount++;assert.equal(opts.body.get('refresh_token'),'secret-refresh');return new Response(JSON.stringify({access_token:'new-access',refresh_token:'new-refresh',expires_in:3600}));}
      return token();
    }
    assert.equal(opts.method,'GET');assert.equal(opts.headers.Authorization,'Bearer new-access');
    assert.ok(url.startsWith('https://sandbox-quickbooks.api.intuit.com/v3/company/123456/'));
    return new Response(JSON.stringify({ok:true}));
  });
  const s=await start(ctx);await callback(ctx,s);ctx.advance(3600000);
  const responses=await Promise.all([ctx.call('/api/company',{headers:readHeaders}),ctx.call('/api/reports/ProfitAndLoss?accounting_method=Accrual',{headers:readHeaders})]);
  assert.deepEqual(responses.map(r=>r.status),[200,200]);assert.equal(refreshCount,1);
  assert.equal(decrypt(await readFile(join(ctx.dir,'tokens.aes.json'),'utf8'),ctx.c.key).refresh,'new-refresh');
});
test('GET disconnect is informational; POST revokes before deleting tokens',async t=>{
  let revoked=false;
  const ctx=await setup(t,(url,opts)=>{
    if(url.endsWith('/tokens/revoke')){assert.equal(opts.method,'POST');assert.equal(JSON.parse(opts.body).token,'secret-refresh');revoked=true;return new Response('');}
    return token();
  });const s=await start(ctx);await callback(ctx,s);
  assert.equal((await ctx.call('/quickbooks/disconnect',{headers:{Authorization:admin,Cookie:s.cookie}})).status,200);assert.equal(revoked,false);
  const r=await ctx.call('/quickbooks/disconnect',{method:'POST',headers:{Authorization:admin,Cookie:s.cookie,Origin:ctx.c.origin,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:s.csrf})});
  assert.equal(r.status,302);assert.equal(revoked,true);assert.ok(!(await readdir(ctx.dir)).includes('tokens.aes.json'));
  assert.equal((await ctx.call('/api/company',{headers:readHeaders})).status,409);
});
test('failed revoke preserves tokens for an explicit retry',async t=>{
  const ctx=await setup(t,(url)=>url.endsWith('/tokens/revoke')?new Response('',{status:500}):token());
  const s=await start(ctx);await callback(ctx,s);
  const r=await ctx.call('/quickbooks/disconnect',{method:'POST',headers:{Authorization:admin,Cookie:s.cookie,Origin:ctx.c.origin,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf:s.csrf})});
  assert.equal(r.status,502);assert.ok((await readdir(ctx.dir)).includes('tokens.aes.json'));
});
test('a second process cannot open the same token store',async t=>{
  const ctx=await setup(t,token);await assert.rejects(createConnector(ctx.c),{code:'EEXIST'});
});

test('official aging summaries require explicit as-of date and remain GET-only',async t=>{
  const ctx=await setup(t,(url,opts)=>{
    if(url.includes('/tokens/bearer'))return token();
    const u=new URL(url);
    assert.equal(opts.method,'GET');
    assert.ok(['/v3/company/123456/reports/AgedReceivables','/v3/company/123456/reports/AgedPayables'].includes(u.pathname));
    assert.deepEqual(Object.fromEntries(u.searchParams),{report_date:'2026-09-30',aging_method:'Report_Date',aging_period:'30',num_periods:'4'});
    return new Response(JSON.stringify({Header:{ReportName:u.pathname.split('/').at(-1)}}));
  });
  await callback(ctx,await start(ctx));
  for(const report of ['AgedReceivables','AgedPayables']){
    const path=`/api/reports/${report}`;
    const before=ctx.calls.length;
    assert.equal((await ctx.call(path+'?report_date=2026-09-30')).status,401);
    for(const query of ['', '?report_date=2026-02-30','?report_date=2026-09-30&end_date=2026-09-30','?report_date=2026-09-30&report_date=2026-08-31','?report_date=2026-09-30&aging_method=Current']){
      assert.equal((await ctx.call(path+query,{headers:readHeaders})).status,400);
    }
    assert.equal((await ctx.call(path+'?report_date=2026-09-30',{method:'POST',headers:readHeaders})).status,405);
    assert.equal(ctx.calls.length,before);
    const response=await ctx.call(path+'?report_date=2026-09-30',{headers:readHeaders});
    assert.equal(response.status,200);assert.equal((await response.json()).Header.ReportName,report);
  }
});

function readCalls(ctx){return ctx.calls.filter(call=>!call.url.includes('/tokens/bearer'));}
function quickbooksReads(url,opts){
  if(String(url).includes('/tokens/bearer')) return token();
  assert.equal(opts.method,'GET');
  assert.equal(opts.headers.Authorization,'Bearer secret-access');
  const u=new URL(url);
  assert.equal(u.origin,'https://sandbox-quickbooks.api.intuit.com');
  assert.match(u.pathname,/^\/v3\/company\/123456\//);
  return new Response(JSON.stringify({ok:true,path:u.pathname}));
}
const GL_COLUMNS=['tx_date','txn_type','doc_num','name','memo','account_name','split_acc','subt_nat_amount','debt_amt','credit_amt','nat_open_bal','create_by','create_date','last_mod_by','last_mod_date','is_adj','txn_id'];

test('transaction entities accept updated_since and reject unknown or non-GET reads',async t=>{
  const ctx=await setup(t,quickbooksReads);
  await callback(ctx,await start(ctx));
  const since='2026-12-02T04:21:00Z';
  const millis='2026-12-02T04:21:00.100Z';
  const accepted=[
    [`/api/entities/Deposit?start=2&limit=50&updated_since=${encodeURIComponent(since)}`,`select * from Deposit where MetaData.LastUpdatedTime >= '${since}' orderby MetaData.LastUpdatedTime startposition 2 maxresults 50`],
    [`/api/entities/VendorCredit?updated_since=${encodeURIComponent(millis)}`,`select * from VendorCredit where MetaData.LastUpdatedTime >= '${millis}' orderby MetaData.LastUpdatedTime startposition 1 maxresults 100`],
    ['/api/entities/RefundReceipt','select * from RefundReceipt startposition 1 maxresults 100'],
    ['/api/entities/Transfer?start=1&limit=1000','select * from Transfer startposition 1 maxresults 1000'],
    [`/api/entities/Invoice?updated_since=${encodeURIComponent(since)}`,`select * from Invoice where MetaData.LastUpdatedTime >= '${since}' orderby MetaData.LastUpdatedTime startposition 1 maxresults 100`]
  ];
  for(const [path,query] of accepted){
    const before=readCalls(ctx).length;
    const response=await ctx.call(path,{headers:readHeaders});
    assert.equal(response.status,200);
    assert.equal((await response.json()).ok,true);
    const upstream=new URL(readCalls(ctx).at(-1).url);
    assert.equal(upstream.pathname,`/v3/company/123456/query`);
    assert.equal(upstream.searchParams.get('query'),query);
    assert.equal(readCalls(ctx).length,before+1);
  }
  const before=readCalls(ctx).length;
  assert.equal((await ctx.call(`/api/entities/Deposit?updated_since=${encodeURIComponent(since)}`)).status,401);
  for(const query of [
    '?updated_since=2026-12-02',
    '?updated_since=2026-12-02T04:21:00%2B00:00',
    '?updated_since=2026-02-30T00:00:00Z',
    '?updated_since=2026-12-02T24:00:00Z',
    `?updated_since=${encodeURIComponent(since)}&updated_since=${encodeURIComponent(millis)}`,
    '?updated_since=',
    '?foo=1',
    `?updated_since=${encodeURIComponent(since)}&limit=1001`,
    '?start=0',
    '?limit=0'
  ]){
    assert.equal((await ctx.call('/api/entities/Deposit'+query,{headers:readHeaders})).status,400);
  }
  assert.equal((await ctx.call('/api/entities/Deposit',{method:'POST',headers:readHeaders,body:'{}'})).status,405);
  assert.equal((await ctx.call('/api/entities/VendorCredit',{method:'PUT',headers:readHeaders})).status,405);
  for(const path of ['/api/entities/CreditCardCredit','/api/entities/deposit','/api/entities/Transfer/1']){
    const missing=await ctx.call(path,{headers:readHeaders});
    assert.equal(missing.status,404);
    assert.equal((await missing.json()).error,'Read endpoint not available.');
  }
  assert.equal(readCalls(ctx).length,before);
});

test('GeneralLedger accepts a bounded column query and rejects everything else',async t=>{
  const ctx=await setup(t,quickbooksReads);
  await callback(ctx,await start(ctx));
  const columns=GL_COLUMNS.join(',');
  const path='/api/reports/GeneralLedger?start_date=2026-10-01&end_date=2026-11-01&accounting_method=Accrual&account=35,36&columns='+columns;
  const response=await ctx.call(path,{headers:readHeaders});
  assert.equal(response.status,200);
  const upstream=new URL(readCalls(ctx).at(-1).url);
  assert.equal(upstream.pathname,'/v3/company/123456/reports/GeneralLedger');
  assert.deepEqual(Object.fromEntries(upstream.searchParams),{
    start_date:'2026-10-01',end_date:'2026-11-01',accounting_method:'Accrual',account:'35,36',columns
  });
  const cash=await ctx.call('/api/reports/GeneralLedger?start_date=2026-10-01&end_date=2026-10-01&accounting_method=Cash',{headers:readHeaders});
  assert.equal(cash.status,200);
  assert.deepEqual(Object.fromEntries(new URL(readCalls(ctx).at(-1).url).searchParams),{
    start_date:'2026-10-01',end_date:'2026-10-01',accounting_method:'Cash'
  });
  const wide=await ctx.call('/api/reports/ProfitAndLoss?start_date=2026-01-01&end_date=2026-06-30&summarize_column_by=Month',{headers:readHeaders});
  assert.equal(wide.status,200);
  assert.equal(new URL(readCalls(ctx).at(-1).url).pathname,'/v3/company/123456/reports/ProfitAndLoss');
  const before=readCalls(ctx).length;
  assert.equal((await ctx.call('/api/reports/GeneralLedger?start_date=2026-10-01&end_date=2026-11-01')).status,401);
  for(const query of [
    '',
    '?start_date=2026-10-01',
    '?end_date=2026-11-01',
    '?start_date=2026-10-01&end_date=2026-11-02',
    '?start_date=2026-11-01&end_date=2026-10-01',
    '?start_date=2026-02-30&end_date=2026-03-01',
    '?start_date=2026-10-01&end_date=2026-10-31&accounting_method=cash',
    '?start_date=2026-10-01&end_date=2026-10-31&account=35,abc',
    '?start_date=2026-10-01&end_date=2026-10-31&account=35,',
    '?start_date=2026-10-01&end_date=2026-10-31&columns=tx_date,debit_amt',
    '?start_date=2026-10-01&end_date=2026-10-31&columns=tx_date,tx_date',
    '?start_date=2026-10-01&end_date=2026-10-31&columns=',
    '?start_date=2026-10-01&end_date=2026-10-31&summarize_column_by=Month',
    '?start_date=2026-10-01&end_date=2026-10-31&start_date=2026-10-02'
  ]){
    assert.equal((await ctx.call('/api/reports/GeneralLedger'+query,{headers:readHeaders})).status,400,query);
  }
  assert.equal((await ctx.call('/api/reports/GeneralLedger?start_date=2026-10-01&end_date=2026-10-31',{method:'POST',headers:readHeaders})).status,405);
  const missing=await ctx.call('/api/reports/GeneralLedgerDetail?start_date=2026-10-01&end_date=2026-10-31',{headers:readHeaders});
  assert.equal(missing.status,404);
  assert.equal((await missing.json()).error,'Read endpoint not available.');
  assert.equal(readCalls(ctx).length,before);
});

test('change data capture accepts an allowlisted window and rejects the rest',async t=>{
  const ctx=await setup(t,quickbooksReads);
  await callback(ctx,await start(ctx));
  const recent=new Date(ctx.now()-24*60*60*1000).toISOString();
  const edge=new Date(ctx.now()-30*24*60*60*1000).toISOString();
  const entities='Deposit,VendorCredit,RefundReceipt,Transfer';
  const response=await ctx.call(`/api/cdc?entities=${entities}&changedSince=${encodeURIComponent(recent)}`,{headers:readHeaders});
  assert.equal(response.status,200);
  const upstream=new URL(readCalls(ctx).at(-1).url);
  assert.equal(readCalls(ctx).at(-1).opts.method,'GET');
  assert.equal(upstream.pathname,'/v3/company/123456/cdc');
  assert.equal(upstream.searchParams.get('entities'),entities);
  assert.equal(upstream.searchParams.get('changedSince'),recent);
  const boundary=await ctx.call(`/api/cdc?entities=Invoice&changedSince=${encodeURIComponent(edge)}`,{headers:readHeaders});
  assert.equal(boundary.status,200);
  assert.equal(new URL(readCalls(ctx).at(-1).url).searchParams.get('changedSince'),edge);
  const before=readCalls(ctx).length;
  assert.equal((await ctx.call(`/api/cdc?entities=Invoice&changedSince=${encodeURIComponent(edge)}`)).status,401);
  const stale=new Date(ctx.now()-30*24*60*60*1000-1).toISOString();
  const future=new Date(ctx.now()+1000).toISOString();
  for(const query of [
    '',
    '?entities=Invoice',
    `?changedSince=${encodeURIComponent(recent)}`,
    `?entities=Invoice&changedSince=${encodeURIComponent(stale)}`,
    `?entities=Invoice&changedSince=${encodeURIComponent(future)}`,
    '?entities=Invoice&changedSince=2026-12-02',
    `?entities=Invoice&changedSince=${encodeURIComponent('2026-12-02T00:00:00-06:00')}`,
    '?entities=Deposit,CreditCardCredit&changedSince='+encodeURIComponent(recent),
    '?entities=Deposit,Deposit&changedSince='+encodeURIComponent(recent),
    '?entities=&changedSince='+encodeURIComponent(recent),
    `?entities=Invoice&changedSince=${encodeURIComponent(recent)}&start=1`,
    `?entities=Invoice&entities=Bill&changedSince=${encodeURIComponent(recent)}`
  ]){
    assert.equal((await ctx.call('/api/cdc'+query,{headers:readHeaders})).status,400,query);
  }
  assert.equal((await ctx.call(`/api/cdc?entities=Invoice&changedSince=${encodeURIComponent(recent)}`,{method:'POST',headers:readHeaders})).status,405);
  assert.equal((await ctx.call('/api/cdc',{method:'DELETE',headers:readHeaders})).status,405);
  const missing=await ctx.call('/api/cdc/Invoice',{headers:readHeaders});
  assert.equal(missing.status,404);
  assert.equal((await missing.json()).error,'Read endpoint not available.');
  assert.equal(readCalls(ctx).length,before);
});
