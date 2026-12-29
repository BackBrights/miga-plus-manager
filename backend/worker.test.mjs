import test from 'node:test';
import assert from 'node:assert/strict';
import { Manager } from './worker.mjs';

const origin='https://example.workers.dev';
const env={PUBLIC_ORIGIN:origin,MELI_CLIENT_ID:'7240120397578380',MELI_CLIENT_SECRET:'test-only-secret',ADMIN_PASSWORD:'sample-test-long-password',TOKEN_KEY:'test-key-not-real-000000000000000000'};
function storage(){const m=new Map();return {m,get:async k=>m.get(k),put:async(k,v)=>m.set(k,v),delete:async k=>m.delete(k)};}
const req=(path,method='GET',body={},session='',own=true)=>new Request(origin+path,{method,headers:{...(session?{cookie:session}:{}),...(method==='POST'?{origin:own?origin:'https://evil.example','Content-Type':'application/x-www-form-urlencoded'}:{})},...(method==='POST'?{body:new URLSearchParams(body)}:{})});
const cookie = r=>r.headers.get('set-cookie')?.split(';')[0];
const json=(x,status=200)=>new Response(JSON.stringify(x),{status,headers:{'Content-Type':'application/json'}});
const digest=async s=>Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))).toString('base64url');

test('protected flow, PKCE, read-only dashboard and rotating refresh token',async()=>{
  const store=storage(), manager=new Manager({storage:store},env);
  const calls=[];
  let exchangeCount=0, failOnce=false;
  const oldFetch=globalThis.fetch;
  globalThis.fetch=async (url,options)=>{
    assert.equal(options.redirect,'manual');
    const u=new URL(url); calls.push({url:u.pathname,method:options?.method??'GET'});
    if(u.pathname==='/oauth/token'){
      exchangeCount++;
      if(exchangeCount===1){
        assert.equal(options.body.get('grant_type'),'authorization_code');
        assert.equal(options.body.get('redirect_uri'),origin+'/oauth/callback');
        assert.equal(await digest(options.body.get('code_verifier')),challenge);
      }else{
        assert.equal(options.body.get('grant_type'),'refresh_token');
        assert.equal(options.body.get('refresh_token'),'refresh-1');
      }
      return json({access_token:'access-'+exchangeCount,refresh_token:'refresh-'+exchangeCount,expires_in:21600,user_id:12345});
    }
    if(u.pathname==='/users/me'){
      if(failOnce){failOnce=false;return json({},401);}
      return json({id:12345,site_id:'MLC',nickname:'TEST <seller>'});
    }
    if(u.pathname==='/users/12345/items/search')return json({results:['MLC123']});
    if(u.pathname==='/items/bulk')return json([{status_code:200,body:{title:'MIGA+ prueba',price:7990,available_quantity:3,status:'paused'}}]);
    if(u.pathname==='/orders/search')return json({paging:{total:1},results:[{status:'paid',currency_id:'CLP',total_amount:15980,date_created:'2026-12-28',buyer:{name:'PRIVATE BUYER'},order_items:[{item:{title:'MIGA+'},quantity:2}]}]});
    if(u.pathname==='/users/12345/items_visits/time_window')return json({total_visits:25});
    throw new Error('Unexpected URL: '+u.pathname);
  };
  let challenge;
  try{
    assert.match(await (await manager.fetch(req('/'))).text(),/Acceso privado/);
    assert.equal((await manager.fetch(req('/connect','POST',{},'',false))).status,403);
    assert.equal((await manager.fetch(req('/login','POST',{password:'wrong'}))).status,401);
    let r=await manager.fetch(req('/login','POST',{password:env.ADMIN_PASSWORD}));
    assert.equal(r.status,303);const session=cookie(r);
    assert.ok(r.headers.get('set-cookie').includes('HttpOnly'));
    assert.match(await (await manager.fetch(req('/','GET',{},session))).text(),/Conecta Mercado Libre/);
    r=await manager.fetch(req('/connect','POST',{},session));
    assert.equal(r.status,200);const markup=await r.text();
    assert.match(markup,/Continuar a Mercado Libre/);
    const auth=new URL(markup.match(/rel="noreferrer" href="([^"]+)"/)[1].replaceAll('&amp;','&'));
    assert.equal(auth.hostname,'auth.mercadolibre.cl');
    assert.equal(auth.searchParams.get('code_challenge_method'),'S256');challenge=auth.searchParams.get('code_challenge');
    const state=auth.searchParams.get('state');
    assert.equal((await manager.fetch(req('/oauth/callback?code=x&state=wrong','GET',{},session))).headers.get('location'),'/oauth/result?step=callback');
    assert.equal(exchangeCount,0);
    r=await manager.fetch(req('/oauth/callback?code=valid&state='+encodeURIComponent(state),'GET',{},session));
    assert.equal(r.status,303);assert.equal(exchangeCount,1);
    assert.ok(store.m.get('tokens').ciphertext);
    assert.doesNotMatch(JSON.stringify(store.m.get('tokens')),/access-1|refresh-1/);
    assert.equal((await manager.fetch(req('/oauth/callback?code=valid&state='+encodeURIComponent(state),'GET',{},session))).headers.get('location'),'/oauth/result?step=callback');
    let dashboard=await (await manager.fetch(req('/','GET',{},session))).text();
    assert.match(dashboard,/MIGA\+ prueba/);assert.match(dashboard,/15\.980/);assert.match(dashboard,/TEST &lt;seller&gt;/);
    assert.doesNotMatch(dashboard,/PRIVATE BUYER|access-1|refresh-1/);
    failOnce=true;
    dashboard=await (await manager.fetch(req('/','GET',{},session))).text();
    assert.match(dashboard,/Conectado/);assert.equal(exchangeCount,2);
    assert.ok(calls.every(c=>c.method==='GET'||c.url==='/oauth/token'));
    assert.equal((await manager.fetch(req('/disconnect','POST',{},session))).status,303);assert.equal(store.m.has('tokens'),false);
    assert.equal((await manager.fetch(req('/logout','POST',{},session))).status,303);
    assert.match(await (await manager.fetch(req('/','GET',{},session))).text(),/Acceso privado/);
  }finally{globalThis.fetch=oldFetch;}
});
test('unconfigured service never accepts credentials',async()=>{
  const manager=new Manager({storage:storage()},{...env,MELI_CLIENT_SECRET:''});
  assert.equal((await manager.fetch(req('/'))).status,503);
});
test('rate limits failed passwords and refuses foreign origin',async()=>{
  const manager=new Manager({storage:storage()},env);
  for(let n=0;n<5;n++)assert.equal((await manager.fetch(req('/login','POST',{password:'nope'}))).status,401);
  assert.equal((await manager.fetch(req('/login','POST',{password:'nope'}))).status,429);
  assert.equal((await manager.fetch(req('/login','POST',{password:env.ADMIN_PASSWORD},'',false))).status,403);
});

test('same-origin forms send Origin; null and foreign origins remain forbidden',async()=>{
  const manager=new Manager({storage:storage()},env);
  const login=await manager.fetch(req('/'));
  assert.equal(login.headers.get('referrer-policy'),'same-origin');
  for(const supplied of ['null','https://evil.example',null]){
    const headers={'Content-Type':'application/x-www-form-urlencoded'};
    if(supplied!==null)headers.origin=supplied;
    const response=await manager.fetch(new Request(origin+'/login',{method:'POST',headers,body:new URLSearchParams({password:env.ADMIN_PASSWORD})}));
    assert.equal(response.status,403);
  }
  const signedIn=await manager.fetch(req('/login','POST',{password:env.ADMIN_PASSWORD}));
  assert.equal(signedIn.status,303);
  const connect=await manager.fetch(req('/connect','POST',{},cookie(signedIn)));
  assert.equal(connect.status,200);
  assert.equal(connect.headers.get('referrer-policy'),'same-origin');
  assert.match(connect.headers.get('content-security-policy'),/form-action 'self'/);
  assert.equal(connect.headers.get('location'),null);
  assert.match(await connect.text(),/rel="noreferrer" href="https:\/\/auth\.mercadolibre\.cl\/authorization\?/);
});

test('OAuth errors show only allowed diagnostics after clearing authorization code from URL',async()=>{
  const manager=new Manager({storage:storage()},env);
  const signedIn=await manager.fetch(req('/login','POST',{password:env.ADMIN_PASSWORD}));
  const session=cookie(signedIn);
  const oldFetch=globalThis.fetch;
  try{
    const connect=await manager.fetch(req('/connect','POST',{},session));
    const markup=await connect.text();
    const authorization=new URL(markup.match(/rel="noreferrer" href="([^"]+)"/)[1].replaceAll('&amp;','&'));
    globalThis.fetch=async()=>json({error:'invalid_client',message:'PRIVATE-CREDENTIAL'},401);
    const callback=await manager.fetch(req('/oauth/callback?code=PRIVATE-CODE&state='+authorization.searchParams.get('state'),'GET',{},session));
    assert.equal(callback.status,303);
    const location=callback.headers.get('location');
    assert.equal(location,'/oauth/result?step=token&status=401&reason=invalid_client');
    assert.equal(callback.headers.get('referrer-policy'),'no-referrer');
    const diagnostic=await (await manager.fetch(req(location,'GET',{},session))).text();
    assert.match(diagnostic,/Intercambio de autorización.*HTTP 401.*invalid_client/);
    assert.doesNotMatch(diagnostic,/PRIVATE-CREDENTIAL|PRIVATE-CODE/);
    const injected=await (await manager.fetch(req('/oauth/result?step=PRIVATE-CODE&status=PRIVATE-CREDENTIAL&reason=PRIVATE-CODE','GET',{},session))).text();
    assert.doesNotMatch(injected,/PRIVATE-CREDENTIAL|PRIVATE-CODE/);
  }finally{globalThis.fetch=oldFetch;}
});

test('Workers-compatible manual redirects never forward authorization credentials',async()=>{
  const manager=new Manager({storage:storage()},env);
  const signedIn=await manager.fetch(req('/login','POST',{password:env.ADMIN_PASSWORD}));
  const session=cookie(signedIn), oldFetch=globalThis.fetch;
  let calls=0;
  try{
    const connect=await manager.fetch(req('/connect','POST',{},session));
    const markup=await connect.text();
    const authorization=new URL(markup.match(/rel="noreferrer" href="([^"]+)"/)[1].replaceAll('&amp;','&'));
    globalThis.fetch=async(url,options)=>{
      calls++;
      assert.equal(url,'https://api.mercadolibre.com/oauth/token');
      assert.equal(options.redirect,'manual');
      return new Response(null,{status:302,headers:{Location:'https://example.invalid/never-follow'}});
    };
    const callback=await manager.fetch(req('/oauth/callback?code=PRIVATE-CODE&state='+authorization.searchParams.get('state'),'GET',{},session));
    assert.equal(calls,1);
    assert.equal(callback.headers.get('location'),'/oauth/result?step=token&status=302&reason=redirect_blocked');
  }finally{globalThis.fetch=oldFetch;}
});
