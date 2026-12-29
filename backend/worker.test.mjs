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
    if(u.pathname==='/items/bulk')return json([{status_code:200,body:{id:'MLC123',seller_id:12345,shipping:{free_shipping:true},title:'MIGA+ prueba',price:7990,available_quantity:3,status:'paused'}}]);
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

test('workspace CRUD, pricing, live read modules and cancellation ownership',async()=>{
  const store=storage(),manager=new Manager({storage:store},env);
  const signed=await manager.fetch(req('/login','POST',{password:env.ADMIN_PASSWORD})),session=cookie(signed);
  const read=async(path)=>{const r=await manager.fetch(req(path,'GET',{},session));assert.equal(r.status,200,path);return r.text();};
  const post=async(path,body)=>manager.fetch(req(path,'POST',body,session));
  assert.equal((await manager.fetch(req('/marca'))).status,303);
  assert.match(await read('/marca'),/Manual vivo de marca/);
  assert.equal((await post('/marca/guardar',{name:'MIGA+',voice:'Cercana <segura>'})).status,303);
  assert.match(await read('/giulia'),/Cercana &lt;segura&gt;/);
  assert.equal((await post('/operaciones/guardar',{onHand:12,reserved:3})).status,303);
  assert.match(await read('/operaciones'),/Bolsas libres/);
  assert.equal(store.m.get('stock_v1').onHand,12);
  assert.equal((await post('/operaciones/guardar',{onHand:2,reserved:3})).status,400);
  assert.match(await read('/pricing'),/8\.083/);
  let d=await post('/borrador/guardar',{title:'Pan <MIGA>',price:13990,bags:2,stock:3,free:'yes',sku:'PACK2'});
  assert.equal(d.status,303);const loc=d.headers.get('location'),id=new URL(loc,origin).searchParams.get('id');
  assert.match(await read(loc),/Pan &lt;MIGA&gt;/);
  assert.equal((await post('/borrador/guardar',{id,title:'Pack editado',price:13990,bags:2,stock:2,free:'no'})).status,303);
  assert.match(await read('/publicaciones'),/Pack editado/);
  assert.equal((await post('/borrador/eliminar',{id})).status,400);
  assert.equal((await post('/borrador/eliminar',{id,confirm:'yes'})).status,303);
  assert.equal(store.m.get('drafts_v1').length,0);
  await manager.saveTokens({access:'test-access',refresh:'test-refresh',expires:Date.now()+1000000,userId:'12345'});
  const oldFetch=globalThis.fetch,calls=[];
  const canceled={id:'9876543210123456',seller:{id:12345},status:'cancelled',currency_id:'CLP',total_amount:15980,date_created:'2026-12-28',buyer:{name:'SECRET-BUYER'},cancel_detail:{code:'cancel_code',description:'PRIVATE-REASON'},order_items:[{item:{title:'Pan MIGA+'},quantity:2}]};
  globalThis.fetch=async(url,options)=>{
    const u=new URL(url);calls.push(u.pathname);
    assert.equal(options.method??'GET','GET');
    assert.equal(options.headers.Authorization,'Bearer test-access');
    if(u.pathname==='/users/me')return json({id:12345,site_id:'MLC',nickname:'TEST',seller_reputation:{level_id:null,transactions:{canceled:1,completed:0},metrics:{cancellations:{rate:.12,value:1,period:'historic'}}},status:{sell:{allow:false}}});
    if(u.pathname==='/users/12345/items/search')return json({results:['MLC123','MLC456']});
    if(u.pathname==='/items/bulk')return json([123,456].map((id,i)=>({code:200,body:{id:'MLC'+id,seller_id:12345,title:'Pan MIGA+',price:7990,available_quantity:4,status:'paused',shipping:{free_shipping:i===0}}})));
    if(u.pathname.endsWith('/visits/time_window'))return json({total_visits:3});
    if(u.pathname==='/items/MLC123/description')return json({plain_text:'Descripción original'});
    if(u.pathname==='/orders/search')return json({results:u.searchParams.get('order.status')==='cancelled'?[canceled]:[],paging:{total:1}});
    if(u.pathname==='/orders/9876543210123456')return json(canceled);
    if(u.pathname==='/orders/999999')return json({...canceled,seller:{id:9},order_items:[{item:{title:'OTHER-SELLER-PRIVATE'},quantity:2}]});
    if(u.pathname==='/advertising/advertisers')return json({advertisers:[{advertiser_id:555,site_id:'MLC',advertiser_name:'TEST ADS'}]});
    if(u.pathname.includes('/campaigns/search'))return json({results:[{name:'Campaña prueba',status:'paused',metrics:{prints:10,clicks:2,cost:100,roas:2}}]});
    if(u.pathname.startsWith('/seller-promotions/'))return json({error:'forbidden'},403);
    throw new Error('Unexpected URL '+u.pathname);
  };
  try{
    const items=await read('/publicaciones');
    assert.match(items,/MLC123/);assert.match(items,/MLC456/);assert.match(items,/Envío gratis/);assert.match(items,/Sin envío gratis/);
    assert.match(await read('/borrador?source=MLC123'),/Descripción original/);
    const health=await read('/salud');assert.match(health,/No habilitada/);assert.match(health,/12%/);assert.match(health,/Sin nivel informado/);
    const orders=await read('/pedidos?orden=9876543210123456');
    assert.match(orders,/9876543210123456/);assert.match(orders,/cancel_code/);assert.doesNotMatch(orders,/SECRET-BUYER|PRIVATE-REASON/);
    assert.doesNotMatch(await read('/pedidos?orden=999999'),/OTHER-SELLER-PRIVATE/);
    assert.match(await read('/publicidad'),/Campaña prueba/);
    const before=calls.length;await read('/promociones');assert.equal(calls.length,before);
    assert.match(await read('/promociones?consultar=1'),/HTTP 403/);
  }finally{globalThis.fetch=oldFetch;}
});
