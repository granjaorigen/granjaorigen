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
  return new Headers({"Cache-Control":"no-store, private","Pragma":"no-cache","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Permissions-Policy":"geolocation=(self), camera=(self), microphone=(self)",...extra});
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

// Isolated demo sync only. Never publishes to the visitor map.
const DEMO_TABLE="terreno_piloto_registros";
const MAX_PAYLOAD=1500000;
const validId=id=>typeof id==="string"&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
const finite=(x,min,max)=>typeof x==="number"&&Number.isFinite(x)&&x>=min&&x<=max;
const validFix=p=>p&&finite(p.lat,-90,90)&&finite(p.lon,-180,180)&&finite(p.accuracy,0,10000)&&finite(p.ts,0,8640000000000000);
const validDate=s=>typeof s==="string"&&s.length<=40&&Number.isFinite(Date.parse(s));
const validRecord=(r,demo=true)=>{
  if(!r||(demo?r.demo!==true:(r.demo!==undefined&&r.demo!==false))||!validId(r.id)||typeof r.name!=="string"||!r.name.trim()||r.name.length>120||!validDate(r.created))return false;
  if(r.type==="point")return r.status==="pendiente"&&["nuevo","confirmacion","correccion","riesgo","observacion"].includes(r.kind)&&validFix(r.fix)&&typeof r.notes==="string"&&r.notes.length<=2000&&(r.reference===null||(typeof r.reference==="string"&&r.reference.length<=160))&&Array.isArray(r.photos)&&r.photos.length<=3&&r.photos.every(p=>typeof p==="string"&&p.length<=450000&&/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(p));
  if(r.type==="track")return r.status==="terminado"&&Array.isArray(r.segments)&&r.segments.length<=500&&r.segments.reduce((n,s)=>n+(Array.isArray(s)?s.length:10001),0)<=10000&&r.segments.every(s=>Array.isArray(s)&&s.length>0&&s.every(validFix));
  return false;
};
async function boundedJSON(request){
  if(!(request.headers.get("Content-Type")||"").toLowerCase().startsWith("application/json")||Number(request.headers.get("Content-Length"))>MAX_PAYLOAD)return null;
  const reader=request.body?.getReader();if(!reader)return null;
  const chunks=[];let total=0;try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>MAX_PAYLOAD){await reader.cancel();return null;}chunks.push(value);}
  const buf=new Uint8Array(total);let i=0;for(const c of chunks){buf.set(c,i);i+=c.length;}return JSON.parse(new TextDecoder().decode(buf));}catch{return null;}
}
async function demoSync(request,url,env,path,sameOrigin) {
  if(!env.TERRENO_DB)return json({ok:false,error:"not_bound"},503);
  const db=env.TERRENO_DB, root=PREFIX+"/api/demo-records";
  if(path!==root&&!path.startsWith(root+"/"))return json({ok:false,error:"not_found"},404);
  if(request.method==="POST"&&(path!==root||!sameOrigin))return json({ok:false,error:"not_allowed"},403);
  if(!["GET","POST"].includes(request.method))return json({ok:false,error:"method_not_allowed"},405);
  try {
    await db.prepare("CREATE TABLE IF NOT EXISTS "+DEMO_TABLE+" (id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, created TEXT NOT NULL, saved TEXT NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL)").run();
    if(request.method==="POST"){
      const r=await boundedJSON(request);if(!validRecord(r))return json({ok:false,error:"invalid_demo_record"},400);
      const payload=JSON.stringify(r);if(enc.encode(payload).length>MAX_PAYLOAD)return json({ok:false,error:"too_large"},413);
      const digest=b64(await crypto.subtle.digest("SHA-256",enc.encode(payload)));
      const existing=await db.prepare("SELECT digest FROM "+DEMO_TABLE+" WHERE id=?").bind(r.id).first();
      if(existing)return existing.digest===digest?json({ok:true,id:r.id,duplicate:true}):json({ok:false,error:"conflict"},409);
      const n=await db.prepare("SELECT COUNT(*) AS n FROM "+DEMO_TABLE).first();if(n.n>=100)return json({ok:false,error:"demo_limit"},409);
      await db.prepare("INSERT OR IGNORE INTO "+DEMO_TABLE+" (id,type,name,created,saved,digest,payload) VALUES (?,?,?,?,?,?,?)").bind(r.id,r.type,r.name,r.created,new Date().toISOString(),digest,payload).run();
      const found=await db.prepare("SELECT digest FROM "+DEMO_TABLE+" WHERE id=?").bind(r.id).first();
      return found?.digest===digest?json({ok:true,id:r.id}):json({ok:false,error:"conflict"},409);
    }
    if(path===root){
      const rows=await db.prepare("SELECT id,type,name,created,saved FROM "+DEMO_TABLE+" ORDER BY saved DESC LIMIT 100").all();
      return json({ok:true,records:rows.results||[]});
    }
    const id=path.slice(root.length+1);if(!validId(id))return json({ok:false,error:"not_found"},404);
    const row=await db.prepare("SELECT payload FROM "+DEMO_TABLE+" WHERE id=?").bind(id).first();
    return row?json({ok:true,record:JSON.parse(row.payload)}):json({ok:false,error:"not_found"},404);
  }catch{return json({ok:false,error:"database_unavailable"},503);}
}


// Private field records: separate from test data; immutable content and independent review status.
const REAL_TABLE="terreno_registros_reales";
const STORAGE_CAP=200000000;
const RECORD_CAP=1000;
function normalizeReal(r){
  if(!validRecord(r,false))return null;
  const point=p=>({lon:p.lon,lat:p.lat,accuracy:p.accuracy,ts:p.ts});
  const common={id:r.id,type:r.type,name:r.name,created:r.created,status:r.status,demo:false};
  if(r.type==="point"){
    if(r.fix.accuracy>20||(["confirmacion","correccion"].includes(r.kind)&&!r.reference))return null;
    return {...common,kind:r.kind,reference:r.reference,notes:r.notes,fix:point(r.fix),photos:r.photos};
  }
  if(!r.segments.length||!r.segments.every(s=>s.every(p=>p.accuracy<=20)))return null;
  return {...common,updated:validDate(r.updated)?r.updated:r.created,segments:r.segments.map(s=>s.map(point))};
}
async function realSync(request,url,env,path,sameOrigin){
  if(!env.TERRENO_DB)return json({ok:false,error:"not_bound"},503);
  const db=env.TERRENO_DB,root=PREFIX+"/api/real-records",tail=path===root?"":path.slice(root.length+1);
  const review=tail.endsWith("/review"),id=review?tail.slice(0,-7):tail;
  if(tail&&!validId(id))return json({ok:false,error:"not_found"},404);
  if(!["GET","POST"].includes(request.method))return json({ok:false,error:"method_not_allowed"},405);
  if(request.method==="POST"&&(!sameOrigin||(tail&&!review)))return json({ok:false,error:"not_allowed"},403);
  try{
    await db.prepare("CREATE TABLE IF NOT EXISTS "+REAL_TABLE+" (id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, created TEXT NOT NULL, saved TEXT NOT NULL, digest TEXT NOT NULL, bytes INTEGER NOT NULL, payload TEXT NOT NULL, review TEXT NOT NULL DEFAULT 'pendiente', reviewed TEXT)").run();
    if(request.method==="POST"&&review){
      const body=await boundedJSON(request);
      if(!body||!["pendiente","validado","requiere_revision"].includes(body.review))return json({ok:false,error:"invalid_review"},400);
      const existing=await db.prepare("SELECT id FROM "+REAL_TABLE+" WHERE id=?").bind(id).first();
      if(!existing)return json({ok:false,error:"not_found"},404);
      await db.prepare("UPDATE "+REAL_TABLE+" SET review=?,reviewed=? WHERE id=?").bind(body.review,new Date().toISOString(),id).run();
      return json({ok:true,id,review:body.review});
    }
    if(request.method==="POST"){
      const r=normalizeReal(await boundedJSON(request));if(!r)return json({ok:false,error:"invalid_real_record"},400);
      const payload=JSON.stringify(r),bytes=enc.encode(payload).length;
      if(bytes>MAX_PAYLOAD)return json({ok:false,error:"too_large"},413);
      const digest=b64(await crypto.subtle.digest("SHA-256",enc.encode(payload)));
      const existing=await db.prepare("SELECT digest FROM "+REAL_TABLE+" WHERE id=?").bind(r.id).first();
      if(existing)return existing.digest===digest?json({ok:true,id:r.id,duplicate:true}):json({ok:false,error:"conflict"},409);
      await db.prepare("INSERT OR IGNORE INTO "+REAL_TABLE+" (id,type,name,created,saved,digest,bytes,payload) SELECT ?,?,?,?,?,?,?,? WHERE (SELECT COALESCE(SUM(bytes),0) FROM "+REAL_TABLE+")+?<=? AND (SELECT COUNT(*) FROM "+REAL_TABLE+")<?").bind(r.id,r.type,r.name,r.created,new Date().toISOString(),digest,bytes,payload,bytes,STORAGE_CAP,RECORD_CAP).run();
      const found=await db.prepare("SELECT digest FROM "+REAL_TABLE+" WHERE id=?").bind(r.id).first();
      return found?found.digest===digest?json({ok:true,id:r.id}):json({ok:false,error:"conflict"},409):json({ok:false,error:"storage_limit"},409);
    }
    if(review)return json({ok:false,error:"not_found"},404);
    if(!tail){
      const result=await db.prepare("SELECT id,type,name,created,saved,review,reviewed,bytes FROM "+REAL_TABLE+" ORDER BY saved DESC LIMIT 1000").all();
      const records=result.results||[];
      return json({ok:true,records,bytes:records.reduce((n,r)=>n+r.bytes,0),capacity:STORAGE_CAP,recordCapacity:RECORD_CAP});
    }
    const row=await db.prepare("SELECT payload,review,reviewed FROM "+REAL_TABLE+" WHERE id=?").bind(id).first();
    return row?json({ok:true,record:JSON.parse(row.payload),review:row.review,reviewed:row.reviewed}):json({ok:false,error:"not_found"},404);
  }catch{return json({ok:false,error:"database_unavailable"},503);}
}

// v1.6: append-only private cartographic drafts, no publishing endpoint.
const DRAFT_TABLE="terreno_editor_versions";
const DRAFT_MAX=300000, DRAFT_COUNT=60;
const featureId=v=>typeof v==="string"&&/^[a-zA-Z0-9_-]{1,160}$/.test(v);
const str=(v,n)=>typeof v==="string"&&v.length<=n;
function cleanDraft(value){
  if(!value||value.type!=="FeatureCollection"||!Array.isArray(value.features)||value.features.length>300)return null;
  const ids=new Set();let count=0;
  // Prevent arbitrary geometry/properties; all geometries must remain near Pirque.
  const coord=p=>Array.isArray(p)&&p.length===2&&finite(p[0],-70.62,-70.57)&&finite(p[1],-33.67,-33.62)&&++count<=12000;
  const line=(a,min)=>Array.isArray(a)&&a.length>=min&&a.every(coord);
  const ring=a=>line(a,4)&&a[0][0]===a.at(-1)[0]&&a[0][1]===a.at(-1)[1];
  const features=[];
  for(const f of value.features){
    if(!f||f.type!=="Feature"||!featureId(f.id)||ids.has(f.id))return null;ids.add(f.id);
    const p=f.properties,g=f.geometry;
    if(!p||!g||!str(p.name,160)||!p.name.trim()||!["boundary","service","house","station","pasture","restricted","trail","risk"].includes(p.category)||!["","service","observe","restricted","guided","public"].includes(p.access??""))return null;
    if((["boundary","restricted"].includes(p.category)&&g.type!=="Polygon")||(p.category==="trail"&&g.type!=="LineString")||(!["boundary","restricted","trail"].includes(p.category)&&g.type!=="Point"))return null;
    if(!(g.type==="Point"?coord(g.coordinates):g.type==="LineString"?line(g.coordinates,2):g.type==="Polygon"?Array.isArray(g.coordinates)&&g.coordinates.length>0&&g.coordinates.every(ring):false))return null;
    const prop={name:p.name,category:p.category,access:p.access??""};
    for(const key of ["stationId","en","description","descriptionEn"]){if(p[key]!==undefined){if(!str(p[key],key.startsWith("description")?4000:160))return null;prop[key]=p[key]}}
    for(const key of ["photoRecords","sourceRecords"]){if(p[key]!==undefined){if(!Array.isArray(p[key])||p[key].length>20||!p[key].every(validId))return null;prop[key]=[...new Set(p[key])]}}
    features.push({type:"Feature",id:f.id,properties:prop,geometry:{type:g.type,coordinates:g.coordinates}});
  }
  return {type:"FeatureCollection",features};
}
async function editorDrafts(request,env,path,sameOrigin){
  if(!env.TERRENO_DB)return json({ok:false,error:"not_bound"},503);
  const root=PREFIX+"/api/editor-versions",tail=path===root?"":path.slice(root.length+1);
  if(tail&&!/^\d{1,2}$/.test(tail))return json({ok:false,error:"not_found"},404);
  if(!["GET","POST"].includes(request.method))return json({ok:false,error:"method_not_allowed"},405);
  if(request.method==="POST"&&(!sameOrigin||tail))return json({ok:false,error:"not_allowed"},403);
  const db=env.TERRENO_DB;
  try{
    await db.prepare("CREATE TABLE IF NOT EXISTS "+DRAFT_TABLE+" (version INTEGER PRIMARY KEY, saved TEXT NOT NULL, note TEXT NOT NULL, payload TEXT NOT NULL, bytes INTEGER NOT NULL)").run();
    if(request.method==="GET"){
      if(tail){const row=await db.prepare("SELECT version,saved,note,payload FROM "+DRAFT_TABLE+" WHERE version=?").bind(Number(tail)).first();return row?json({ok:true,version:row.version,saved:row.saved,note:row.note,draft:JSON.parse(row.payload)}):json({ok:false,error:"not_found"},404)}
      const rows=await db.prepare("SELECT version,saved,note,bytes FROM "+DRAFT_TABLE+" ORDER BY version DESC").all();
      return json({ok:true,versions:rows.results||[],limit:DRAFT_COUNT});
    }
    const body=await boundedJSON(request);
    if(!body||!Number.isInteger(body.parent)||body.parent<0||body.parent>=DRAFT_COUNT||!str(body.note,250)||!body.note.trim())return json({ok:false,error:"invalid_draft"},400);
    const draft=cleanDraft(body.draft);if(!draft)return json({ok:false,error:"invalid_geometry"},400);
    const payload=JSON.stringify(draft),bytes=enc.encode(payload).length;
    if(bytes>DRAFT_MAX)return json({ok:false,error:"too_large"},413);
    // One atomic compare-and-insert; stale sessions cannot overwrite a revision.
    const saved=new Date().toISOString(),next=body.parent+1;
    const result=await db.prepare("INSERT INTO "+DRAFT_TABLE+" (version,saved,note,payload,bytes) SELECT ?,?,?,?,? WHERE (SELECT COALESCE(MAX(version),0) FROM "+DRAFT_TABLE+")=? AND (SELECT COUNT(*) FROM "+DRAFT_TABLE+")<?").bind(next,saved,body.note.trim(),payload,bytes,body.parent,DRAFT_COUNT).run();
    if(!result.meta?.changes)return json({ok:false,error:"revision_conflict"},409);
    return json({ok:true,version:next,saved});
  }catch{return json({ok:false,error:"database_unavailable"},503)}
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
    if(path===PREFIX+"/api/editor-versions"||path.startsWith(PREFIX+"/api/editor-versions/"))return editorDrafts(request,env,path,sameOrigin);
    if(path===PREFIX+"/api/real-records"||path.startsWith(PREFIX+"/api/real-records/"))return realSync(request,url,env,path,sameOrigin);
    if(path===PREFIX+"/api/demo-records"||path.startsWith(PREFIX+"/api/demo-records/"))return demoSync(request,url,env,path,sameOrigin);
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

