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
const esc = val => String(val??'—').replace(/[&<>"']/g,s=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[s]));
const money = val => Number.isFinite(val)?new Intl.NumberFormat('es-CL',{style:'currency',currency:'CLP',maximumFractionDigits:0}).format(val):'—';
const num = v => typeof v==='number' && Number.isFinite(v)?v:null;
const style = `
*{box-sizing:border-box}body{margin:0;background:#f6f5ef;color:#243125;font-family:system-ui,sans-serif}main{max-width:1100px;margin:auto;padding:30px 22px}header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #d9ded5;padding-bottom:20px;gap:12px}h1{font-size:30px;margin:0}h2{margin:0 0 14px;font-size:22px}h3{font-size:13px;color:#647263;font-weight:500;margin:0 0 8px}small,.muted{color:#61705d;font-size:13px}.panel{background:white;border:1px solid #dae0d5;border-radius:12px;padding:20px;margin-top:20px}.login{max-width:440px;margin:60px auto}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px;margin-top:20px}.metric{background:#fff;padding:18px;border:1px solid #dae0d5;border-radius:10px}.metric b{font-size:25px}.tag{background:#e8efdf;color:#32502e;padding:5px 10px;border-radius:20px;font-size:13px;display:inline-block}button,a.cta{background:#344d2f;color:#fff;border:0;border-radius:7px;padding:11px 16px;font:inherit;text-decoration:none;cursor:pointer}.secondary{background:#e8ebe4;color:#2a3e27}form{display:inline}label{display:block;font-size:14px;font-weight:600;margin-bottom:8px}input{display:block;width:100%;padding:12px;border:1px solid #cdd5c7;border-radius:7px;font:inherit;margin-bottom:18px}table{width:100%;border-collapse:collapse;font-size:14px;text-align:left}td,th{padding:11px 9px;border-bottom:1px solid #e7eae4}th{font-size:12px;color:#626f5f}.scroll{overflow-x:auto}.warn{background:#fff4de;color:#644516;padding:12px;border-radius:6px;margin:12px 0}.actions{display:flex;gap:8px;flex-wrap:wrap}.brand{font-weight:800;letter-spacing:-1px}.brand span{color:#6d8756}
`;
function page(title,content,session=false){
  return '<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+'</title><style>'+style+'</style><main><header><div><h1 class="brand">miga<span>+</span></h1><small>Manager · Mercado Libre Chile</small></div>'+(session?'<form action="/logout" method="post"><button class="secondary">Cerrar sesión</button></form>':'')+'</header>'+content+'</main></html>';
}
const loginPage = (message='') => page('Acceso · MIGA+','<section class="panel login"><h2>Acceso privado</h2><p class="muted">Panel interno de MIGA+. No ingreses tu contraseña de Mercado Libre aquí.</p>'+(message?'<p class="warn">'+esc(message)+'</p>':'')+'<form action="/login" method="post"><label for="password">Clave del panel</label><input id="password" name="password" type="password" required maxlength="256" autocomplete="current-password"><button>Ingresar</button></form></section>');
const rows = (arr,columns)=>arr.map(row=>'<tr>'+columns.map(key=>'<td>'+esc(row[key])+'</td>').join('')+'</tr>').join('');
const table = (arr,head,keys)=>!arr?.length?'<p class="muted">Sin registros disponibles.</p>':'<div class="scroll"><table><thead><tr>'+head.map(h=>'<th>'+esc(h)+'</th>').join('')+'</tr></thead><tbody>'+rows(arr,keys)+'</tbody></table></div>';
const metric = (label,value)=>'<div class="metric"><h3>'+esc(label)+'</h3><b>'+esc(value)+'</b></div>';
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
async function getApi(path,accessToken) {
  return responseJson(await fetch(API+path,{headers:{Authorization:'Bearer '+accessToken,Accept:'application/json'},redirect:'manual',signal:AbortSignal.timeout(12000)}));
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
    if(path==='/'&&req.method==='GET'){
      const t=await this.activeTokens();
      if(!t)return html(page('Conectar','<section class="panel"><h2>Conecta Mercado Libre</h2><p>El acceso inicial solo consulta información. No hay modificación de publicaciones, ventas ni stock.</p><form method="post" action="/connect"><button>Autorizar en Mercado Libre</button></form></section>',true));
      try{return html(await this.dashboard(t));}
      catch(e){if(e instanceof ApiError&&e.status===401){const refreshed=await this.activeTokens(true);return refreshed?html(await this.dashboard(refreshed)):redirect('/');}throw e;}
    }
    return html(page('No encontrado','<a href="/">Volver</a>',true),404);
  }
  async dashboard(t){
    const who=await getApi('/users/me',t.access);
    if(who.site_id!=='MLC'||String(who.id)!==t.userId)throw new Error('Account mismatch');
    const id=encodeURIComponent(t.userId), warnings=[];
    async function safe(label,path){
      try{return await getApi(path,t.access);}catch(e){if(e instanceof ApiError&&e.status===401)throw e;warnings.push(label+' no disponible.');return null;}
    }
    const now=new Date(), from=new Date(now.getTime()-30*86400000);
    let [found,orders,visits]=await Promise.all([
      safe('Publicaciones','/users/'+id+'/items/search?limit=50'),
      safe('Ventas','/orders/search?seller='+id+'&order.status=paid&order.date_created.from='+encodeURIComponent(from.toISOString())+'&order.date_created.to='+encodeURIComponent(now.toISOString())+'&sort=date_desc&limit=50'),
      safe('Visitas','/users/'+id+'/items_visits/time_window?last=30&unit=day')
    ]);
    const ids=(found?.results||[]).filter(x=>typeof x==='string'&&/^MLC\d+$/.test(x)).slice(0,50);
    const items=[];
    for(let i=0;i<ids.length;i+=20){
      const batch=await safe('Detalle de publicaciones','/items/bulk?ids='+encodeURIComponent(ids.slice(i,i+20).join(',')));
      if(Array.isArray(batch))for(const entry of batch){const d=entry.body;if(d&&Number(entry.status_code)===200)items.push({name:d.title,price:money(num(d.price)),stock:num(d.available_quantity),status:d.status});}
    }
    const allOrders=Array.isArray(orders?.results)?orders.results:[];
    const paid=allOrders.filter(o=>o.status==='paid'&&o.currency_id==='CLP');
    const totalOrders=num(orders?.paging?.total);
    const gross=orders&&paid.length===allOrders.length&&totalOrders===paid.length&&paid.every(o=>num(o.total_amount)!==null)?paid.reduce((s,o)=>s+o.total_amount,0):null;
    const quantities=orders&&totalOrders===paid.length&&paid.every(o=>Array.isArray(o.order_items)&&o.order_items.every(x=>num(x.quantity)!==null))?paid.reduce((s,o)=>s+o.order_items.reduce((v,x)=>v+x.quantity,0),0):null;
    const orderRows=paid.map(o=>({date:String(o.date_created||'').slice(0,10),products:(o.order_items||[]).map(x=>x.item?.title+' × '+x.quantity).join('; '),amount:money(num(o.total_amount))}));
    const report='<section class="panel"><span class="tag">Conectado · Solo lectura</span><h2 style="margin-top:12px">'+esc(who.nickname)+'</h2><p class="muted">Datos solicitados a Mercado Libre en esta visita. Ventana móvil de 30 días.</p><div class="actions"><a class="cta" href="/">Actualizar</a><form method="post" action="/disconnect"><button class="secondary">Desconectar localmente</button></form></div></section>'
      +(warnings.length?'<p class="warn">'+esc(warnings.join(' '))+'</p>':'')
      +'<div class="metrics">'+metric('Visitas · 30 días',num(visits?.total_visits)??'—')+metric('Órdenes pagadas · 30 días',totalOrders??'—')+metric('Facturación bruta · CLP',money(gross))+metric('Unidades de publicación',quantities??'—')+'</div>'
      +'<section class="panel"><h2>Publicaciones</h2><p class="muted">Hasta 50 publicaciones. Stock expresado en unidades de cada publicación, no bolsas físicas.</p>'+table(items,['Producto','Precio','Stock','Estado'],['name','price','stock','status'])+'</section>'
      +'<section class="panel"><h2>Ventas pagadas</h2><p class="muted">Hasta 50 órdenes. Sin datos de compradores. Si el total excede 50, facturación y unidades aparecen sin calcular.</p>'+table(orderRows,['Fecha','Productos','Importe'],['date','products','amount'])+'</section>'
      +'<p class="muted">No se calcula margen ni conversión hasta validar comisiones, envío, impuestos, atribución y cantidades físicas por SKU. Las órdenes canceladas pueden no aparecer en esta consulta.</p>';
    return page('Panel de gestión · MIGA+',report,true);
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
