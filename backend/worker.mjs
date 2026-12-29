import { esc,money,num,page,table,metric,cta,notice,empty,dateCL,packGuess,listingTable,draftList,draftDefaults,parseDraft,draftForm,brandDefaults,parseBrand,brandForm,pricingPage,stockForm,parseStock,giuliaPage,adsPage,promosPage,healthPage,sanitizeOrder,ordersPage } from './manager-ui.mjs';
const API = 'https://api.mercadolibre.com';
const AUTH = 'https://auth.mercadolibre.cl/authorization';
const COOKIE = '__Host-miga-session';
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const random = (n=32) => b64(crypto.getRandomValues(new Uint8Array(n)));
const hash = async s => b64(await crypto.subtle.digest('SHA-256',encoder.encode(s)));
async function same(a,b) {
  const x = await hash(String(a)), y = await hash(String(b));
  let d=0; for(let i=0;i<x.length;i++) d |= x.charCodeAt(i)^y.charCodeAt(i);
  return d===0;
}
function cookie(value, age=43200) {
  return COOKIE+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+age;
}
function cookieValue(req) {
  return (req.headers.get('cookie')||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(COOKIE+'='))?.slice(COOKIE.length+1)||'';
}
const headers = {
  'Cache-Control':'no-store', 'Referrer-Policy':'no-referrer',
  'X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY',
  'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'Permissions-Policy':'camera=(), microphone=(), geolocation=()'
};
// Allow Origin on same-origin form submissions; do not send referrers to external sites.
// Non-HTML responses (including OAuth redirects) retain no-referrer.
const html = (body,status=200,extra={}) => new Response(body,{status,headers:{...headers,'Referrer-Policy':'same-origin','Content-Type':'text/html; charset=utf-8',...extra}});
const redirect = (location,extra={}) => new Response(null,{status:303,headers:{...headers,Location:location,...extra}});
const loginPage = (message='') => page('Acceso · MIGA+','<section class="panel login"><h2>Acceso privado</h2><p class="muted">Panel interno de MIGA+. No ingreses tu contraseña de Mercado Libre aquí.</p>'+(message?'<p class="warn">'+esc(message)+'</p>':'')+'<form action="/login" method="post"><label for="password">Clave del panel</label><input id="password" name="password" type="password" required maxlength="256" autocomplete="current-password"><button>Ingresar</button></form></section>');
async function aesKey(secret) {
  if(typeof secret!=='string'||secret.length<32) throw new Error('Missing encryption key');
  return crypto.subtle.importKey('raw',await crypto.subtle.digest('SHA-256',encoder.encode(secret)),{name:'AES-GCM'},false,['encrypt','decrypt']);
}
async function seal(value,secret) {
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv},await aesKey(secret),encoder.encode(JSON.stringify(value)));
  return {iv:b64(iv),ciphertext:b64(ciphertext)};
}
async function unseal(blob,secret) {
  return JSON.parse(decoder.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(blob.iv)},await aesKey(secret),unb64(blob.ciphertext))));
}
function configured(env) {
  try {const u=new URL(env.PUBLIC_ORIGIN);return u.protocol==='https:' && !u.hostname.toLowerCase().includes('replace-me') && u.origin===env.PUBLIC_ORIGIN && !!env.MELI_CLIENT_ID && !!env.MELI_CLIENT_SECRET && env.ADMIN_PASSWORD?.length>=16 && env.TOKEN_KEY?.length>=32;}catch{return false;}
}
// Never expose upstream response text, URLs, authorization codes or tokens.
const safeReasons=new Set(['invalid_request','invalid_client','invalid_grant','unauthorized_client','unsupported_grant_type','invalid_scope','access_denied','forbidden','unauthorized','not_found','invalid_token','rate_limit_exceeded','too_many_requests','internal_error','invalid_response','invalid_json','PA_UNAUTHORIZED_RESULT_FROM_POLICIES','pa_unauthorized_result_from_policies','bad_request','redirect_blocked','request_failed']);
class ApiError extends Error {constructor(status,reason=''){super('API '+status);this.status=status;this.reason=safeReasons.has(reason)?reason:'';}}
// Workers compatibility before 2026-12-22 does not support redirect:'error'.
// Manual mode never follows redirects; reject all redirect responses before reading them.
async function responseJson(response){
  if(response.status>=300&&response.status<400)throw new ApiError(response.status,'redirect_blocked');
  if(!response.ok){
    let reason='';try{const data=await response.json();if(typeof data?.error==='string')reason=data.error;}catch{}
    throw new ApiError(response.status,reason);
  }
  try{return await response.json();}catch{throw new ApiError(502,'invalid_json');}
}
const oauthSteps={callback:'Código o sesión de autorización inválidos o vencidos',token:'Intercambio de autorización por credenciales',account:'Consulta de la cuenta en Mercado Libre',mismatch:'La cuenta no coincide con el vendedor de Chile autorizado',storage:'Guardado seguro de credenciales',internal:'Procesamiento interno de la autorización'};
function oauthFailure(step,error){
  const params=new URLSearchParams({step});
  if(error instanceof ApiError){params.set('status',String(error.status));if(error.reason)params.set('reason',error.reason);}
  else if(error)params.set('reason',error.name==='TimeoutError'||error.name==='AbortError'?'timeout':error.name==='TypeError'?'request_failed':'internal_error');
  return redirect('/oauth/result?'+params);
}
function oauthResult(u){
  const step=u.searchParams.get('step'),status=u.searchParams.get('status')||'',reason=u.searchParams.get('reason')||'';
  const label=Object.hasOwn(oauthSteps,step)?oauthSteps[step]:oauthSteps.internal;
  const detail=(/^[1-5][0-9]{2}$/.test(status)?' · HTTP '+status:'')+((safeReasons.has(reason)||reason==='timeout')?' · '+reason:'');
  return html(page('Autorización','<section class="panel"><h2>No se completó la conexión</h2><p>Etapa: '+esc(label)+esc(detail)+'</p><p>No se modificó ninguna publicación. Regresa al panel para iniciar una autorización nueva.</p><a class="cta" href="/">Volver</a></section>',true));
}
async function getApi(path,accessToken,extraHeaders={}) {
  return responseJson(await fetch(API+path,{headers:{Authorization:'Bearer '+accessToken,Accept:'application/json',...extraHeaders},redirect:'manual',signal:AbortSignal.timeout(12000)}));
}
async function exchange(env,params) {
  const body=new URLSearchParams({client_id:env.MELI_CLIENT_ID,client_secret:env.MELI_CLIENT_SECRET,...params});
  const out=await responseJson(await fetch(API+'/oauth/token',{method:'POST',headers:{Accept:'application/json','Content-Type':'application/x-www-form-urlencoded'},body,redirect:'manual',signal:AbortSignal.timeout(12000)}));
  if(typeof out.access_token!=='string'||typeof out.refresh_token!=='string'||!Number.isFinite(Number(out.expires_in)))throw new ApiError(502,'invalid_response');
  return {access:out.access_token,refresh:out.refresh_token,expires:Date.now()+Number(out.expires_in)*1000,userId:String(out.user_id??'')};
}
export class Manager {
  constructor(ctx,env){this.storage=ctx.storage;this.env=env;this.queue=Promise.resolve();}
  fetch(req){
    // Serialize token refresh and session changes. Mercado Libre rotates refresh tokens.
    const task=this.queue.then(()=>this.handle(req));
    this.queue=task.catch(()=>{});
    return task.catch(()=>html(page('Error','<section class="panel"><h2>Algo no salió bien</h2><p>No se modificó ninguna publicación. Intenta nuevamente.</p><a class="cta" href="/">Volver</a></section>'),502));
  }
  async auth(req){
    const token=cookieValue(req), saved=await this.storage.get('session');
    return !!(token && saved && saved.expires>Date.now() && await same(await hash(token),saved.hash));
  }
  async saveTokens(t){await this.storage.put('tokens',await seal(t,this.env.TOKEN_KEY));}
  async loadTokens(){const t=await this.storage.get('tokens');return t?unseal(t,this.env.TOKEN_KEY):null;}
  async activeTokens(force=false){
    const t=await this.loadTokens();if(!t)return null;
    if(!force && t.expires>Date.now()+60000)return t;
    try{
      const renewed=await exchange(this.env,{grant_type:'refresh_token',refresh_token:t.refresh});
      renewed.userId=renewed.userId||t.userId;
      if(t.userId!==renewed.userId)throw new Error('Unexpected account');
      await this.saveTokens(renewed);return renewed;
    }catch(e){
      if(e instanceof ApiError && [400,401,403].includes(e.status)){await this.storage.delete('tokens');return null;}
      throw e;
    }
  }
  async handle(req){
    const env=this.env, u=new URL(req.url), path=u.pathname;
    if(!configured(env))return html(page('Configuración','<section class="panel"><h2>Configuración pendiente</h2><p>Completa las variables y los secretos del servidor antes de iniciar sesión.</p></section>'),503);
    if(u.origin!==env.PUBLIC_ORIGIN) return new Response('Host no autorizado',{status:403,headers});
    if(path==='/health'&&req.method==='GET')return new Response('ok',{headers});
    if(req.method==='POST' && req.headers.get('origin')!==env.PUBLIC_ORIGIN)return new Response('Origen no autorizado',{status:403,headers});
    if(path==='/login'&&req.method==='POST'){
      const now=Date.now(), attempts=await this.storage.get('attempts')||{count:0,until:0};
      if(attempts.until>now&&attempts.count>=5)return html(loginPage('Demasiados intentos. Espera 15 minutos.'),429);
      const form=await req.formData(), password=String(form.get('password')||'').slice(0,256);
      if(!await same(password,env.ADMIN_PASSWORD)){
        await this.storage.put('attempts',{count:attempts.until>now?attempts.count+1:1,until:attempts.until>now?attempts.until:now+900000});
        return html(loginPage('Clave incorrecta.'),401);
      }
      await this.storage.delete('attempts');
      const session=random();
      await this.storage.put('session',{hash:await hash(session),expires:now+43200000});
      await this.storage.delete('pending');
      return redirect('/',{'Set-Cookie':cookie(session)});
    }
    if(!await this.auth(req))return path==='/'&&req.method==='GET'?html(loginPage()):redirect('/');
    if(path==='/logout'&&req.method==='POST'){
      await this.storage.delete('session');await this.storage.delete('pending');
      return redirect('/',{'Set-Cookie':cookie('',0)});
    }
    if(path==='/disconnect'&&req.method==='POST'){
      await this.storage.delete('tokens');await this.storage.delete('pending');
      return redirect('/');
    }
    if(path==='/connect'&&req.method==='POST'){
      const verifier=random(), state=random();
      await this.storage.put('pending',{verifier,state,until:Date.now()+600000,session:await hash(cookieValue(req))});
      const url=new URL(AUTH);
      url.search=new URLSearchParams({response_type:'code',client_id:env.MELI_CLIENT_ID,redirect_uri:env.PUBLIC_ORIGIN+'/oauth/callback',state,code_challenge:await hash(verifier),code_challenge_method:'S256'}).toString();
      // Chrome may block cross-origin redirects following a form POST under form-action 'self'.
      // Keep the strict form policy and let the authenticated user explicitly follow a normal link.
      return html(page('Autorizar Mercado Libre','<section class="panel"><h2>Autoriza MIGA+ en Mercado Libre</h2><p>La conexión está preparada. Continúa al sitio oficial para autorizar tu cuenta vendedora. El enlace vence en 10 minutos.</p><div class="actions"><a class="cta" rel="noreferrer" href="'+esc(url.toString())+'">Continuar a Mercado Libre</a><a class="cta secondary" href="/">Volver</a></div></section>',true));
    }
    if(path==='/oauth/result'&&req.method==='GET')return oauthResult(u);
    if(path==='/oauth/callback'&&req.method==='GET'){
      let step='callback';
      try{
        const pending=await this.storage.get('pending'), code=u.searchParams.get('code'), state=u.searchParams.get('state');
        if(!pending||!state||!code||pending.until<Date.now()||!await same(state,pending.state)||!await same(await hash(cookieValue(req)),pending.session))return oauthFailure('callback');
        await this.storage.delete('pending');
        step='token';
        const t=await exchange(env,{grant_type:'authorization_code',code,redirect_uri:env.PUBLIC_ORIGIN+'/oauth/callback',code_verifier:pending.verifier});
        step='account';
        const me=await getApi('/users/me',t.access);
        if(me.site_id!=='MLC'||String(me.id)!==t.userId||(env.MELI_SELLER_ID&&String(me.id)!==env.MELI_SELLER_ID))return oauthFailure('mismatch');
        step='storage';
        await this.saveTokens(t);
        return redirect('/');
      }catch(e){return oauthFailure(step,e);}
    }
    const workspace=await this.workspace(req,u);if(workspace)return workspace;
    if(path==='/'&&req.method==='GET'){
      const t=await this.activeTokens();
      if(!t)return html(page('Conectar','<section class="panel"><h2>Conecta Mercado Libre</h2><p>El acceso inicial solo consulta información. No hay modificación de publicaciones, ventas ni stock.</p><form method="post" action="/connect"><button>Autorizar en Mercado Libre</button></form></section>',true,'/'));
      try{return html(await this.dashboard(t));}
      catch(e){if(e instanceof ApiError&&e.status===401){const refreshed=await this.activeTokens(true);return refreshed?html(await this.dashboard(refreshed)):redirect('/');}throw e;}
    }
    return html(page('No encontrado','<a href="/">Volver</a>',true),404);
  }
  async who(t){
    const who=await getApi('/users/me',t.access);
    if(who.site_id!=='MLC'||String(who.id)!==t.userId)throw new Error('Account mismatch');
    return who;
  }
  async safe(label,path,t,warnings,extraHeaders={}){
    try{return await getApi(path,t.access,extraHeaders);}catch(e){
      if(e instanceof ApiError&&e.status===401)throw e;
      warnings.push(label+' no disponible'+(e instanceof ApiError?' (HTTP '+e.status+')':'')+'.');
      return null;
    }
  }
  async live(fn,onMissing,onError){
    try{
      let t=await this.activeTokens();if(!t)return onMissing();
      try{return await fn(t);}catch(e){if(!(e instanceof ApiError)||e.status!==401)throw e;}
      t=await this.activeTokens(true);return t?await fn(t):onMissing();
    }catch(e){return onError('Consulta no disponible'+(e instanceof ApiError?' (HTTP '+e.status+')':'')+'.');}
  }
  async listings(t,warnings,withVisits=false){
    const found=await this.safe('Publicaciones','/users/'+encodeURIComponent(t.userId)+'/items/search?limit=50',t,warnings);
    const ids=(Array.isArray(found?.results)?found.results:[]).filter(x=>typeof x==='string'&&/^MLC\d+$/.test(x)).slice(0,50);
    if(num(found?.paging?.total)>50)warnings.push('Se muestran hasta 50 publicaciones.');
    const items=[];
    for(let i=0;i<ids.length;i+=20){
      const requested=ids.slice(i,i+20);
      const batch=await this.safe('Detalle de publicaciones','/items/bulk?ids='+encodeURIComponent(requested.join(',')),t,warnings);
      if(Array.isArray(batch))for(const entry of batch){
        const d=entry?.body;
        if(!d||Number(entry.status_code??entry.code)!==200||!requested.includes(d.id)||(d.seller_id!=null&&String(d.seller_id)!==t.userId))continue;
        items.push({id:d.id,name:d.title,rawPrice:num(d.price),price:money(num(d.price)),stock:num(d.available_quantity),status:d.status,free:typeof d.shipping?.free_shipping==='boolean'?d.shipping.free_shipping:null,visits:null});
      }
    }
    if(items.length<ids.length)warnings.push('No se recuperaron todos los detalles de publicaciones.');
    if(withVisits){
      for(let i=0;i<Math.min(items.length,20);i+=5)await Promise.all(items.slice(i,Math.min(i+5,20)).map(async d=>{
        const v=await this.safe('Visitas de '+d.id,'/items/'+d.id+'/visits/time_window?last=30&unit=day',t,warnings);
        d.visits=num(v?.total_visits);
      }));
      if(items.length>20)warnings.push('Visitas individuales consultadas para las primeras 20 publicaciones.');
    }
    return items;
  }
  orderPath(t,status){
    const now=new Date(),from=new Date(now.getTime()-30*86400000);
    return '/orders/search?'+new URLSearchParams({seller:t.userId,'order.status':status,'order.date_created.from':from.toISOString(),'order.date_created.to':now.toISOString(),sort:'date_desc',limit:'50'});
  }
  async workspace(req,u){
    const path=u.pathname, method=req.method;
    const view=(title,body,active=path,status=200)=>html(page(title,body,true,active),status);
    const brand=async()=>({...brandDefaults,...(await this.storage.get('brand_v1')||{})});
    const drafts=async()=>await this.storage.get('drafts_v1')||[];
    const localPaths=['/borrador/guardar','/borrador/eliminar','/marca/guardar','/operaciones/guardar'];
    if(method==='POST'&&localPaths.includes(path)){
      if(Number(req.headers.get('content-length')||0)>65000)return view('Solicitud demasiado grande',empty('Reduce el contenido.'),'/publicaciones',413);
      if(!req.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded'))return view('Solicitud inválida',empty('Formato inválido.'),'/publicaciones',400);
      const raw=await req.text();if(raw.length>65000)return view('Solicitud demasiado grande',empty('Reduce el contenido.'),'/publicaciones',413);
      const form=new URLSearchParams(raw);
      if(path==='/marca/guardar'){
        const b=parseBrand(form);if(!b.name)return view('Identidad de marca',notice('El nombre es obligatorio.')+brandForm(b,false),'/marca',400);
        await this.storage.put('brand_v1',b);return redirect('/marca?guardado=1');
      }
      if(path==='/operaciones/guardar'){
        const stock=parseStock(form);if(!stock)return view('Inventario',notice('Las cantidades deben ser enteros válidos y las reservas no pueden superar las existencias.')+stockForm(await this.storage.get('stock_v1'),false),'/operaciones',400);
        await this.storage.put('stock_v1',stock);return redirect('/operaciones?guardado=1');
      }
      const list=await drafts();
      if(path==='/borrador/eliminar'){
        if(form.get('confirm')!=='yes'||!list.some(d=>d.id===form.get('id')))return view('Borradores',notice('No se confirmó un borrador válido.'),'/publicaciones',400);
        await this.storage.put('drafts_v1',list.filter(d=>d.id!==form.get('id')));return redirect('/publicaciones');
      }
      const d=parseDraft(form);
      if(!d)return view('Borrador',notice('Revisa título, cantidad, precio y stock.')+draftForm(draftDefaults,await brand()),'/publicaciones',400);
      if(d.id){
        const i=list.findIndex(x=>x.id===d.id);
        if(i<0||list[i].source!==d.source)return view('Borrador',notice('El borrador no existe o cambió de referencia.'),'/publicaciones',404);
        list[i]={...d,updated:new Date().toISOString()};
      }else{
        if(list.length>=50)return view('Borradores',notice('Límite de 50 borradores locales alcanzado.'),'/publicaciones',400);
        d.id=random(16);list.unshift({...d,updated:new Date().toISOString()});
      }
      await this.storage.put('drafts_v1',list);return redirect('/borrador?id='+d.id+'&guardado=1');
    }
    if(method!=='GET')return null;
    const missing=()=>notice('Conecta Mercado Libre desde Resumen para consultar datos reales.');
    const saved=u.searchParams.get('guardado')==='1';
    if(path==='/marca')return view('Identidad de marca',brandForm(await brand(),saved));
    if(path==='/operaciones')return view('Inventario',stockForm(await this.storage.get('stock_v1'),saved));
    if(path==='/pricing')return view('Simulador de precios',pricingPage(u.searchParams));
    if(path==='/giulia')return view('Brief para Giulia',giuliaPage(await brand(),await drafts()));
    if(path==='/publicaciones'){
      const list=await drafts();
      const render=(items,warnings)=>view('Publicaciones','<section class="panel"><div class="heading"><h2>Publicaciones en Mercado Libre</h2>'+cta('/borrador','+ Nueva publicación')+'</div><p class="muted">Consulta real. Identificamos cada publicación por ID y modalidad de envío; el stock corresponde a packs publicados.</p>'+warnings.map(w=>notice(w)).join('')+listingTable(items,true)+'</section><section class="panel"><div class="heading"><h2>Borradores locales</h2>'+cta('/borrador','Nuevo borrador',true)+'</div>'+draftList(list)+'</section>');
      return this.live(async t=>{const warnings=[];return render(await this.listings(t,warnings,true),warnings);},()=>render([],['Cuenta desconectada.']),msg=>render([],[msg]));
    }
    if(path==='/borrador'){
      const b=await brand(),id=u.searchParams.get('id'),source=u.searchParams.get('source');
      const render=(d,msg='',status=200)=>view('Editor de publicaciones',draftForm(d,b,msg|| (saved?'Borrador guardado. No se modificó Mercado Libre.':''),saved&&!msg),'/publicaciones',status);
      if(id){const d=(await drafts()).find(x=>x.id===id);return d?render(d):view('Borrador',notice('No se encontró el borrador.'),'/publicaciones',404);}
      if(!source)return render(draftDefaults);
      if(!/^MLC\d+$/.test(source))return view('Borrador',notice('ID de publicación inválido.'),'/publicaciones',400);
      return this.live(async t=>{
        const warnings=[],items=await this.listings(t,warnings),d=items.find(x=>x.id===source);
        if(!d)return view('Borrador',notice('No se recuperó una publicación de esta cuenta con ese ID.'),'/publicaciones',404);
        const desc=await this.safe('Descripción','/items/'+source+'/description',t,warnings);
        const msg=['Verifica formato y datos antes de guardar.',...warnings,d.free==null?'Modalidad de envío no informada; revisa el campo.':''].filter(Boolean).join(' ');
        return render({...draftDefaults,source,title:d.name,bags:packGuess(d.name),price:d.rawPrice??7990,stock:d.stock??0,free:d.free===true,description:typeof desc?.plain_text==='string'?desc.plain_text.slice(0,6000):''},msg);
      },()=>view('Editor de publicaciones',missing(),'/publicaciones'),msg=>view('Editor de publicaciones',notice(msg),'/publicaciones'));
    }
    if(path==='/salud')return this.live(async t=>view('Salud de la cuenta',healthPage(await this.who(t))),()=>view('Salud de la cuenta',missing()),msg=>view('Salud de la cuenta',notice(msg)));
    if(path==='/pedidos'){
      const lookup=u.searchParams.get('orden')||'';
      return this.live(async t=>{
        const warnings=[];
        const [paid,cancelled,manual]=await Promise.all([
          this.safe('Órdenes pagadas',this.orderPath(t,'paid'),t,warnings),
          this.safe('Canceladas',this.orderPath(t,'cancelled'),t,warnings),
          this.safe('Canceladas manualmente',this.orderPath(t,'manually_cancelled'),t,warnings)
        ]);
        const rows=x=>Array.isArray(x?.results)?x.results.filter(o=>o.seller?.id==null||String(o.seller.id)===t.userId):[];
        const p=rows(paid).filter(o=>o.status==='paid').map(sanitizeOrder);
        const c=[...new Map([...rows(cancelled),...rows(manual)].filter(o=>['cancelled','manually_cancelled'].includes(o.status)).map(o=>[String(o.id),sanitizeOrder(o)])).values()];
        let detail=null;
        if(/^\d{1,30}$/.test(lookup)){
          const o=await this.safe('Detalle de orden','/orders/'+lookup,t,warnings);
          if(o&&String(o.seller?.id)===t.userId)detail=sanitizeOrder(o);
        }
        if([paid,cancelled,manual].some(x=>num(x?.paging?.total)>50))warnings.push('Consulta limitada a 50 órdenes por estado.');
        return view('Pedidos',ordersPage(p,c,detail,warnings,lookup.slice(0,30),!!lookup));
      },()=>view('Pedidos',missing()),msg=>view('Pedidos',notice(msg)));
    }
    if(path==='/promociones'){
      if(u.searchParams.get('consultar')!=='1')return view('Promociones',promosPage([],false,[]));
      return this.live(async t=>{
        const warnings=[],r=await this.safe('Promociones','/seller-promotions/users/'+encodeURIComponent(t.userId)+'?app_version=v2',t,warnings);
        return view('Promociones',promosPage(Array.isArray(r?.results)?r.results.slice(0,50):[],true,warnings));
      },()=>view('Promociones',promosPage([],true,['Cuenta desconectada.'])),msg=>view('Promociones',promosPage([],true,[msg])));
    }
    if(path==='/publicidad'){
      return this.live(async t=>{
        const warnings=[],r=await this.safe('Anunciantes','/advertising/advertisers?product_id=PADS',t,warnings,{'api-version':'1'});
        const advertisers=(Array.isArray(r?.advertisers)?r.advertisers:Array.isArray(r)?r:[]).filter(a=>a.site_id==='MLC'&&/^\d+$/.test(String(a.advertiser_id))).slice(0,5);
        const now=new Date(),from=new Date(now.getTime()-30*86400000),campaigns=[];
        for(const a of advertisers){
          const query=new URLSearchParams({limit:'50',offset:'0',date_from:from.toISOString().slice(0,10),date_to:now.toISOString().slice(0,10),metrics:'prints,clicks,cost,total_amount,roas'});
          const c=await this.safe('Campañas de Product Ads','/advertising/MLC/advertisers/'+a.advertiser_id+'/product_ads/campaigns/search?'+query,t,warnings,{'api-version':'2'});
          if(Array.isArray(c?.results))for(const x of c.results.slice(0,50))campaigns.push({...x,account:a.advertiser_name??a.advertiser_id});
        }
        return view('Publicidad',adsPage(advertisers,campaigns,warnings));
      },()=>view('Publicidad',adsPage([],[],['Cuenta desconectada.'])),msg=>view('Publicidad',adsPage([],[],[msg])));
    }
    return null;
  }
  async dashboard(t){
    const who=await this.who(t);
    const id=encodeURIComponent(t.userId), warnings=[];
    const [items,orders,visits]=await Promise.all([
      this.listings(t,warnings),
      this.safe('Ventas',this.orderPath(t,'paid'),t,warnings),
      this.safe('Visitas','/users/'+id+'/items_visits/time_window?last=30&unit=day',t,warnings)
    ]);
    const allOrders=Array.isArray(orders?.results)?orders.results:[];
    const paid=allOrders.filter(o=>o.status==='paid'&&o.currency_id==='CLP');
    const totalOrders=num(orders?.paging?.total);
    const gross=orders&&paid.length===allOrders.length&&totalOrders===paid.length&&paid.every(o=>num(o.total_amount)!==null)?paid.reduce((s,o)=>s+o.total_amount,0):null;
    const quantities=orders&&totalOrders===paid.length&&paid.every(o=>Array.isArray(o.order_items)&&o.order_items.every(x=>num(x.quantity)!==null))?paid.reduce((s,o)=>s+o.order_items.reduce((v,x)=>v+x.quantity,0),0):null;
    const orderRows=paid.map(o=>({date:String(o.date_created||'').slice(0,10),products:(o.order_items||[]).map(x=>x.item?.title+' × '+x.quantity).join('; '),amount:money(num(o.total_amount))}));
    const report='<section class="panel"><span class="tag">Conectado · Solo lectura</span><h2 style="margin-top:12px">'+esc(who.nickname)+'</h2><p class="muted">Datos solicitados a Mercado Libre en esta visita. Ventana móvil de 30 días.</p><div class="actions"><a class="cta" href="/">Actualizar</a><form method="post" action="/disconnect"><button class="secondary">Desconectar localmente</button></form></div></section>'
      +(warnings.length?'<p class="warn">'+esc(warnings.join(' '))+'</p>':'')
      +'<div class="metrics">'+metric('Visitas · 30 días',num(visits?.total_visits)??'—')+metric('Órdenes pagadas · 30 días',totalOrders??'—')+metric('Facturación bruta · CLP',money(gross))+metric('Unidades de publicación',quantities??'—')+'</div>'
      +'<section class="panel"><h2>Publicaciones</h2><p class="muted">Hasta 50 publicaciones. Stock expresado en unidades de cada publicación, no bolsas físicas.</p>'+listingTable(items)+'</section>'
      +'<section class="panel"><div class="heading"><h2>Ventas pagadas</h2><a href="/pedidos">Ver pedidos y cancelaciones</a></div><p class="muted">Hasta 50 órdenes. Sin datos de compradores. Si el total excede 50, facturación y unidades aparecen sin calcular.</p>'+table(orderRows,['Fecha','Productos','Importe'],['date','products','amount'])+'</section>'
      +'<p class="muted">No se calcula margen ni conversión hasta validar comisiones, envío, impuestos, atribución y cantidades físicas por SKU. Las órdenes canceladas pueden no aparecer en esta consulta.</p>';
    const quick='<section class="panel"><div class="heading"><h2>Salud de la cuenta</h2>'+cta('/salud','Ver monitor',true)+'</div><div class="metrics">'+metric('Reputación',who.seller_reputation?.level_id??'Sin nivel informado')+metric('Cancelaciones históricas informadas',num(who.seller_reputation?.transactions?.canceled))+metric('Habilitada para vender',who.status?.sell?.allow===true?'Sí':who.status?.sell?.allow===false?'No':'No informado')+'</div></section>';
    return page('Resumen',report+quick,true,'/');
  }
}
export default {
  async fetch(req,env){
    // Dedicated host; the Durable Object is not exposed directly to the Internet.
    if(!configured(env))return html(page('Configuración','<section class="panel"><h2>Configuración pendiente</h2><p>Completa los secretos y el origen HTTPS.</p></section>'),503);
    if(new URL(req.url).origin!==env.PUBLIC_ORIGIN)return new Response('Host no autorizado',{status:403,headers});
    return env.MANAGER.get(env.MANAGER.idFromName('single-seller')).fetch(req);
  }
};
