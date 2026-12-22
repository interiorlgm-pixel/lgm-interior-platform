const json=(data,status=200,extra={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...extra}});
const id=()=>`LGM-${Date.now().toString(36).toUpperCase()}-${crypto.randomUUID().slice(0,6).toUpperCase()}`;
async function body(req){try{return await req.json()}catch{return null}}
const COOKIE='lgm_customer_session';
const b64url=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function digest(value){return b64url(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value)))}
function cookie(req){const raw=req.headers.get('cookie')||'';for(const part of raw.split(';')){const [k,...v]=part.trim().split('=');if(k===COOKIE)return v.join('=')}return ''}
function sessionCookie(token,maxAge=43200){return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`}
export default {async fetch(request,env){const url=new URL(request.url);if(url.pathname.startsWith('/api/'))return api(request,env,url);return env.ASSETS.fetch(request)}};
async function api(req,env,url){
 if(req.method==='OPTIONS')return new Response(null,{headers:{'access-control-allow-origin':'same-origin','access-control-allow-methods':'GET,POST,OPTIONS','access-control-allow-headers':'content-type,x-admin-key','cache-control':'no-store'}});
 if(!env.DB)return json({error:'Database binding DB is not configured'},503);
 if(req.method==='POST'&&url.pathname==='/api/bookings'){const b=await body(req);if(!b||!b.customerName||!/^[6-9]\d{9}$/.test(b.phone||'')||!b.service||!b.area||!b.address)return json({error:'Required fields missing'},400);const bookingId=id();await env.DB.prepare(`INSERT INTO bookings(id,customer_name,phone,service,area,address,details,status,created_at) VALUES(?,?,?,?,?,?,?,'NEW_BOOKING',datetime('now'))`).bind(bookingId,b.customerName,b.phone,b.service,b.area,b.address,b.details||'').run();return json({id:bookingId,status:'NEW_BOOKING'},201)}
 if(req.method==='POST'&&url.pathname==='/api/customer/login'){
  const b=await body(req);const bid=String(b?.bookingId||'').trim().toUpperCase();const phone=String(b?.phone||'').replace(/\D/g,'');
  if(!/^LGM-[A-Z0-9-]{8,80}$/.test(bid)||!/^[6-9]\d{9}$/.test(phone))return json({error:'सही Mobile Number और Booking ID डालें।'},400);
  const ip=req.headers.get('cf-connecting-ip')||'unknown';const ipHash=await digest(ip);
  await env.DB.prepare("INSERT INTO customer_login_limits(ip_hash,window_started_at,attempts) VALUES(?,datetime('now'),1) ON CONFLICT(ip_hash) DO UPDATE SET attempts=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN 1 ELSE attempts+1 END,window_started_at=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN datetime('now') ELSE window_started_at END").bind(ipHash).run();
  const limit=await env.DB.prepare('SELECT attempts FROM customer_login_limits WHERE ip_hash=?').bind(ipHash).first();
  if(Number(limit?.attempts||0)>10)return json({error:'बहुत अधिक प्रयास हुए हैं। 15 मिनट बाद दोबारा कोशिश करें।'},429);
  const booking=await env.DB.prepare('SELECT id FROM bookings WHERE id=? AND phone=?').bind(bid,phone).first();
  if(!booking)return json({error:'Mobile Number या Booking ID सही नहीं है।'},401);
  const token=b64url(crypto.getRandomValues(new Uint8Array(32)));const tokenHash=await digest(token);const sid=crypto.randomUUID();
  await env.DB.prepare("INSERT INTO customer_sessions(id,booking_id,phone,token_hash,expires_at,created_at) VALUES(?,?,?,?,datetime('now','+12 hours'),datetime('now'))").bind(sid,bid,phone,tokenHash).run();
  return json({ok:true,bookingId:bid},200,{'set-cookie':sessionCookie(token)});
 }
 if(req.method==='POST'&&url.pathname==='/api/customer/logout'){
  const token=cookie(req);if(token)await env.DB.prepare("UPDATE customer_sessions SET revoked_at=datetime('now') WHERE token_hash=? AND revoked_at IS NULL").bind(await digest(token)).run();
  return json({ok:true},200,{'set-cookie':sessionCookie('',0)});
 }
 if(req.method==='GET'&&url.pathname==='/api/customer/portal'){
  const token=cookie(req);if(!token)return json({error:'Login required'},401);
  const s=await env.DB.prepare("SELECT booking_id FROM customer_sessions WHERE token_hash=? AND revoked_at IS NULL AND expires_at>datetime('now')").bind(await digest(token)).first();
  if(!s)return json({error:'Session expired. Please login again.'},401);
  const bid=s.booking_id;
  const [booking,quotations,invoices,payments,updates]=await Promise.all([
   env.DB.prepare('SELECT id,customer_name,service,area,status,created_at,quotation_amount_paise,labour_amount_paise,material_amount_paise,advance_paid_paise,milestone_paid_paise,final_paid_paise FROM bookings WHERE id=?').bind(bid).first(),
   env.DB.prepare("SELECT id,version,labour_amount_paise,material_amount_paise,tax_amount_paise,total_amount_paise,terms,status,created_at FROM quotations WHERE booking_id=? AND status!='DRAFT' ORDER BY version DESC").bind(bid).all(),
   env.DB.prepare('SELECT id,invoice_number,subtotal_paise,tax_paise,total_paise,status,issued_at FROM invoices WHERE booking_id=? ORDER BY issued_at DESC').bind(bid).all(),
   env.DB.prepare("SELECT id,purpose,amount_paise,status,paid_at,created_at FROM payments WHERE booking_id=? AND status IN ('PAID','SUCCESS','CAPTURED') ORDER BY created_at DESC").bind(bid).all(),
   env.DB.prepare('SELECT id,status,note,created_at FROM project_updates WHERE booking_id=? AND visible_to_customer=1 ORDER BY created_at DESC').bind(bid).all()
  ]);
  return json({booking,quotations:quotations.results||[],invoices:invoices.results||[],payments:payments.results||[],updates:updates.results||[]});
 }
 if(req.method==='GET'&&url.pathname.startsWith('/api/bookings/')){const bid=decodeURIComponent(url.pathname.split('/').pop());const row=await env.DB.prepare('SELECT id,service,area,status,created_at FROM bookings WHERE id=?').bind(bid).first();return row?json(row):json({error:'Booking not found'},404)}
 if(req.method==='POST'&&url.pathname==='/api/partners/apply'){const b=await body(req);if(!b||!b.name||!/^[6-9]\d{9}$/.test(b.phone||'')||!b.skill||!b.area)return json({error:'Required fields missing'},400);const pid=id();await env.DB.prepare(`INSERT INTO partner_applications(id,name,phone,experience,skill,area,status,created_at) VALUES(?,?,?,?,?,?,'APPLIED',datetime('now'))`).bind(pid,b.name,b.phone,Number(b.experience||0),b.skill,b.area).run();return json({id:pid,status:'APPLIED'},201)}
 if(url.pathname==='/api/admin/summary'){if(!env.ADMIN_API_KEY||req.headers.get('x-admin-key')!==env.ADMIN_API_KEY)return json({error:'Unauthorized'},401);const q=await env.DB.batch([env.DB.prepare('SELECT COUNT(*) n FROM bookings'),env.DB.prepare("SELECT COUNT(*) n FROM bookings WHERE status NOT IN ('COMPLETED','CANCELLED')"),env.DB.prepare('SELECT COUNT(*) n FROM partner_applications'),env.DB.prepare("SELECT COUNT(*) n FROM partner_applications WHERE status='APPROVED'")]);return json({'Total bookings':q[0].results[0].n,'Active bookings':q[1].results[0].n,'Partner applications':q[2].results[0].n,'Approved partners':q[3].results[0].n})}
 return json({error:'API route not found'},404)
}
