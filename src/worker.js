const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store','access-control-allow-origin':'same-origin',...headers}});
const id=()=>`LGM-${Date.now().toString(36).toUpperCase()}-${crypto.randomUUID().slice(0,6).toUpperCase()}`;
async function body(req){try{return await req.json()}catch{return null}}
const b64u=(bytes)=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const unb64u=(s)=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
async function sign(value,secret){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64u(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(value)))}
async function makeSession(payload,secret){const p=b64u(new TextEncoder().encode(JSON.stringify(payload)));return p+'.'+await sign(p,secret)}
async function readSession(req,secret){try{const cookie=req.headers.get('cookie')||'';const token=(cookie.match(/(?:^|; )lgm_session=([^;]+)/)||[])[1];if(!token)return null;const [p,s]=token.split('.');if(!p||!s||!safeEqual(await sign(p,secret),s))return null;const data=JSON.parse(new TextDecoder().decode(unb64u(p)));if(!data.exp||data.exp<Date.now())return null;return data}catch{return null}}
function cookie(value,maxAge){return `lgm_session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`}
function sameOrigin(req){const origin=req.headers.get('origin');return !origin||origin===new URL(req.url).origin}
function safeEqual(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let n=0;for(let i=0;i<a.length;i++)n|=a.charCodeAt(i)^b.charCodeAt(i);return n===0}
export default {async fetch(request,env){const url=new URL(request.url);if(url.pathname.startsWith('/api/'))return api(request,env,url);return env.ASSETS.fetch(request)}};
async function api(req,env,url){
 if(req.method==='OPTIONS')return new Response(null,{headers:{'access-control-allow-origin':'same-origin','access-control-allow-methods':'GET,POST,OPTIONS','access-control-allow-headers':'content-type'}});
 if(!env.DB)return json({error:'Database binding DB is not configured'},503);
 if(req.method==='POST'&&url.pathname==='/api/admin/login'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  if(!env.ADMIN_PASSWORD||!env.SESSION_SECRET)return json({error:'Admin login secrets are not configured'},503);
  const b=await body(req);const identifier=(req.headers.get('cf-connecting-ip')||'unknown').slice(0,80);
  const now=Math.floor(Date.now()/1000);
  await env.DB.prepare('DELETE FROM auth_attempts WHERE attempted_at < ?').bind(now-3600).run();
  const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM auth_attempts WHERE identifier=? AND attempted_at>?').bind(identifier,now-900).first();
  if((count?.n||0)>=8)return json({error:'Too many attempts. Please try again later.'},429);
  if(!b||!safeEqual(String(b.password||''),env.ADMIN_PASSWORD)){
   await env.DB.prepare('INSERT INTO auth_attempts(identifier,attempted_at) VALUES(?,?)').bind(identifier,now).run();
   return json({error:'Invalid login details'},401);
  }
  await env.DB.prepare('DELETE FROM auth_attempts WHERE identifier=?').bind(identifier).run();
  const token=await makeSession({sub:'admin',role:'admin',iat:Date.now(),exp:Date.now()+8*60*60*1000},env.SESSION_SECRET);
  return json({ok:true,role:'admin',expiresIn:28800},200,{'set-cookie':cookie(token,28800)});
 }
 if(req.method==='POST'&&url.pathname==='/api/admin/logout'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  return json({ok:true},200,{'set-cookie':cookie('',0)});
 }
 const session=env.SESSION_SECRET?await readSession(req,env.SESSION_SECRET):null;
 if(url.pathname==='/api/admin/summary'){
  if(session?.role!=='admin')return json({error:'Unauthorized'},401);
  const q=await env.DB.batch([env.DB.prepare('SELECT COUNT(*) n FROM bookings'),env.DB.prepare("SELECT COUNT(*) n FROM bookings WHERE status NOT IN ('COMPLETED','CANCELLED')"),env.DB.prepare('SELECT COUNT(*) n FROM partner_applications'),env.DB.prepare("SELECT COUNT(*) n FROM partner_applications WHERE status='APPROVED'")]);
  return json({'Total bookings':q[0].results[0].n,'Active bookings':q[1].results[0].n,'Partner applications':q[2].results[0].n,'Approved partners':q[3].results[0].n});
 }
 if(req.method==='POST'&&url.pathname==='/api/bookings'){
  const b=await body(req);if(!b||!b.customerName||!/^\d{10}$/.test(b.phone||'')||!b.service||!b.area||!b.address)return json({error:'Required fields missing'},400);
  const bookingId=id();await env.DB.prepare(`INSERT INTO bookings(id,customer_name,phone,service,area,address,details,status,created_at) VALUES(?,?,?,?,?,?,?,'NEW_BOOKING',datetime('now'))`).bind(bookingId,b.customerName,b.phone,b.service,b.area,b.address,b.details||'').run();return json({id:bookingId,status:'NEW_BOOKING'},201);
 }
 if(req.method==='GET'&&url.pathname.startsWith('/api/bookings/')){
  const bid=decodeURIComponent(url.pathname.split('/').pop());const row=await env.DB.prepare('SELECT id,service,area,status,created_at FROM bookings WHERE id=?').bind(bid).first();return row?json(row):json({error:'Booking not found'},404);
 }
 if(req.method==='POST'&&url.pathname==='/api/partners/apply'){
  const b=await body(req);if(!b||!b.name||!/^\d{10}$/.test(b.phone||'')||!b.skill||!b.area)return json({error:'Required fields missing'},400);const pid=id();await env.DB.prepare(`INSERT INTO partner_applications(id,name,phone,experience,skill,area,status,created_at) VALUES(?,?,?,?,?,?,'APPLIED',datetime('now'))`).bind(pid,b.name,b.phone,Number(b.experience||0),b.skill,b.area).run();return json({id:pid,status:'APPLIED'},201);
 }
 return json({error:'API route not found'},404);
}
