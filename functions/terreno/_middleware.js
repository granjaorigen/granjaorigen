// Granja Origen Terreno — private pilot, development only.
// No credentials in Git. Set TERRENO_ACCESS_KEY as an encrypted Pages secret.
const COOKIE = "__Secure-origen_terreno";
const PREFIX = "/terreno";
const LIFE = 8 * 60 * 60;
const enc = new TextEncoder();
const keyPattern = /^[A-Za-z0-9_-]{43,128}$/;
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64 = text => Uint8Array.from(atob(text.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-text.length%4)%4)), c=>c.charCodeAt(0));
function headers(extra={}) {
  return new Headers({"Cache-Control":"no-store, private","Pragma":"no-cache","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Permissions-Policy":"geolocation=(self), camera=(self), microphone=(self)",...extra});
}
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:headers({"Content-Type":"application/json; charset=utf-8"})});
const redirect=(where,cookie)=>new Response(null,{status:303,headers:headers({Location:where,...(cookie?{"Set-Cookie":cookie}:{})})});
const cookie=(value,age)=>COOKIE+"="+value+"; Path=/terreno; Secure; HttpOnly; SameSite=Strict; Max-Age="+age;
function page(message="",status=200,configured=true) {
  const safe=String(message).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const html='<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Acceso privado · Granja Origen Terreno</title><style>body{margin:0;background:#faf6ef;color:#3d2b1f;font:16px/1.5 system-ui,sans-serif}header{background:#1e3d2a;color:white;border-bottom:3px solid #b8924a;padding:20px}header h1{font:26px Georgia,serif;margin:5px 0}header small{letter-spacing:.1em;text-transform:uppercase}main{max-width:440px;margin:28px auto;padding:16px}section{background:white;border:1px solid #ddcdb6;border-radius:12px;padding:24px;box-shadow:0 3px 12px #3d2b1f0c}h2{font:25px Georgia,serif;margin:0 0 12px}label{display:block;font-weight:600;margin:16px 0 5px}input,button{box-sizing:border-box;width:100%;font:inherit;padding:13px;border-radius:7px}input{border:1px solid #bcb4a4}button{margin-top:15px;background:#2c5438;color:white;border:0;font-weight:600}p{margin:10px 0}.message{color:#8a5827;background:#f8ecd4;padding:12px;border-radius:7px}.note{font-size:13px;color:#736453}</style></head><body><header><small>Fundación Origen · Cartografía</small><h1>Granja Origen Terreno</h1></header><main><section><h2>Acceso de administración</h2><p>Acceso privado al levantamiento cartográfico de desarrollo.</p>'+(safe?'<p class="message" role="status">'+safe+'</p>':'')+(configured?'<form method="post" action="/terreno/login"><label for="key">Clave de acceso</label><input id="key" name="key" type="password" autocomplete="current-password" required minlength="43" maxlength="128" autocapitalize="none" spellcheck="false"><button type="submit">Ingresar</button></form><p class="note">La clave se configura en Cloudflare y no se almacena en el teléfono. La sesión vence después de 8 horas.</p>':'<p class="note">El acceso continúa cerrado hasta que se configure la clave privada en Cloudflare.</p>')+'</section></main></body></html>';
  return new Response(html,{status,headers:headers({"Content-Type":"text/html; charset=utf-8","Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"})});
}
async function hmac(key) {return crypto.subtle.importKey("raw",enc.encode(key),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);}
async function equal(a,b) {
  const x=new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(a)));
  const y=new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(b)));
  let diff=0; for(let i=0;i<x.length;i++)diff|=x[i]^y[i]; return diff===0;
}
async function session(key) {
  const body="v1."+Math.floor(Date.now()/1000+LIFE)+"."+b64(crypto.getRandomValues(new Uint8Array(24)));
  return body+"."+b64(await crypto.subtle.sign("HMAC",await hmac(key),enc.encode("origen-terreno:"+body)));
}
async function validSession(request,key) {
  const raw=(request.headers.get("Cookie")||"").split(";").map(s=>s.trim()).find(s=>s.startsWith(COOKIE+"="))?.slice(COOKIE.length+1);
  if(!raw||!/^v1\.\d{10}\.[A-Za-z0-9_-]{32}\.[A-Za-z0-9_-]{43}$/.test(raw))return false;
  const [v,exp,nonce,sig]=raw.split(".");
  const now=Math.floor(Date.now()/1000);
  if(Number(exp)<=now||Number(exp)>now+LIFE+5)return false;
  try{return await crypto.subtle.verify("HMAC",await hmac(key),unb64(sig),enc.encode("origen-terreno:"+[v,exp,nonce].join(".")));}catch{return false;}
}
async function boundedForm(request) {
  if(!(request.headers.get("Content-Type")||"").toLowerCase().startsWith("application/x-www-form-urlencoded"))return null;
  if(Number(request.headers.get("Content-Length"))>4096)return null;
  const reader=request.body?.getReader();if(!reader)return null;
  const chunks=[];let total=0;
  try {
    for(;;){const {done,value}=await reader.read();if(done)break; total+=value.length;if(total>4096){await reader.cancel();return null;}chunks.push(value);}
    const bytes=new Uint8Array(total);let i=0;for(const c of chunks){bytes.set(c,i);i+=c.length;}
    const p=new URLSearchParams(new TextDecoder().decode(bytes));return p.getAll("key").length===1?p.get("key"):null;
  }catch{return null;}
}
export async function onRequest(context) {
  const {request,env}=context;
  const url=new URL(request.url),path=url.pathname.replace(/\/+$/,"")||"/";
  // No permission to use this code as a production or public data service.
  if(url.hostname!=="granjaorigen-dev.pages.dev")return new Response("Piloto privado disponible solo en el dominio de desarrollo.",{status:403,headers:headers()});
  const key=typeof env.TERRENO_ACCESS_KEY==="string"?env.TERRENO_ACCESS_KEY:"";
  const api=path.startsWith(PREFIX+"/api");
  if(!keyPattern.test(key))return api?json({ok:false,error:"not_configured"},503):page("Acceso pendiente de configuración.",503,false);
  const sameOrigin=request.headers.get("Origin")===url.origin;
  const auth=await validSession(request,key);
  if(path===PREFIX+"/login") {
    if(request.method==="GET"||request.method==="HEAD")return auth?redirect(PREFIX+"/"):page();
    if(request.method!=="POST")return json({ok:false,error:"method_not_allowed"},405);
    if(!sameOrigin)return page("Solicitud no autorizada.",403);
    const provided=await boundedForm(request);
    if(!provided||!keyPattern.test(provided)||!await equal(provided,key))return page("Clave incorrecta. Revisa e intenta nuevamente.",401);
    return redirect(PREFIX+"/",cookie(await session(key),LIFE));
  }
  if(path===PREFIX+"/logout") {
    if(request.method!=="POST"||!sameOrigin)return json({ok:false,error:"not_allowed"},403);
    return redirect(PREFIX+"/login",cookie("",0));
  }
  if(!auth)return api?json({ok:false,error:"unauthorized"},401):redirect(PREFIX+"/login");
  if(api) {
    if(path!==PREFIX+"/api/status"||request.method!=="GET")return json({ok:false,error:"not_found"},404);
    try { if(!env.TERRENO_DB)return json({ok:false,auth:true,database:"not_bound"},503);const row=await env.TERRENO_DB.prepare("SELECT 1 AS ready").first();return json({ok:row?.ready===1,auth:true,database:row?.ready===1?"ready":"unavailable"}); }
    catch{return json({ok:false,auth:true,database:"unavailable"},503);}
  }
  if(request.method!=="GET"&&request.method!=="HEAD")return json({ok:false,error:"method_not_allowed"},405);
  const response=await context.next();
  const h=new Headers(response.headers);
  for(const [name,value] of headers())h.set(name,value);
  return new Response(response.body,{status:response.status,statusText:response.statusText,headers:h});
}
