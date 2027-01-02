const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers}});
const enc=new TextEncoder();
const b64url=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const digest=async v=>b64url(await crypto.subtle.digest('SHA-256',enc.encode(v)));
const makePassword=async password=>{const salt=b64url(crypto.getRandomValues(new Uint8Array(16)));const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:210000,hash:'SHA-256'},key,256);return {salt,hash:b64url(bits)}};
const checkPassword=async(password,a)=>{if(!a)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(a.password_salt),iterations:210000,hash:'SHA-256'},key,256);return a.password_hash===b64url(bits)};
const token=()=>b64url(crypto.getRandomValues(new Uint8Array(32)));
const validPhone=p=>/^[6-9]\d{9}$/.test(p);
const validEmail=e=>/^\S+@\S+\.\S+$/.test(e);
async function allowAttempt(req,env,table,max){const ip=req.headers.get('cf-connecting-ip')||'unknown',hash=await digest(ip);await env.DB.prepare(`INSERT INTO ${table}(ip_hash,window_started_at,attempts) VALUES(?,datetime('now'),1) ON CONFLICT(ip_hash) DO UPDATE SET attempts=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN 1 ELSE attempts+1 END,window_started_at=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN datetime('now') ELSE window_started_at END`).bind(hash).run();const row=await env.DB.prepare(`SELECT attempts FROM ${table} WHERE ip_hash=?`).bind(hash).first();return Number(row?.attempts||0)<=max}
const session=(t,age,name)=>name+'='+t+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+age;
const readCookie=(req,name)=>{for(const part of (req.headers.get('cookie')||'').split(';')){const [k,...v]=part.trim().split('=');if(k===name)return v.join('=')}return ''};
async function sendReset(env,email,role,t){if(!env.RESEND_API_KEY||!env.RESEND_FROM)return false;const link='https://lgminterior.com/reset-password.html?token='+encodeURIComponent(t);const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:env.RESEND_FROM,to:[email],reply_to:env.RESEND_REPLY_TO||'interiorlgm@gmail.com',subject:'LGM Interior password reset',html:'<p>आपके LGM Interior '+role+' account के लिए password reset request मिली है।</p><p><a href="'+link+'">नया Password सेट करें</a></p><p>यह link 30 मिनट में expire हो जाएगा। अगर आपने request नहीं की है, तो इस email को ignore करें।</p>'})});return response.ok}
export async function handleAuth(req,env,url){
 const path=url.pathname,method=req.method;
 if(!['/api/bookings','/api/customer/login','/api/partner/login','/api/partner/setup','/api/admin/login','/api/auth/forgot-password','/api/auth/reset-password'].includes(path)||method!=='POST')return null;
 const b=await req.json().catch(()=>null);if(!b)return json({error:'Invalid request'},400);
 if(path==='/api/bookings'){
  const phone=String(b.phone||'').replace(/\D/g,''),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||'');
  const validDate=/^\d{4}-\d{2}-\d{2}$/.test(b.visitDate||''),validTime=['09:00-11:00','11:00-13:00','13:00-15:00','15:00-17:00','17:00-19:00'].includes(b.visitTime);
  if(!String(b.customerName||'').trim()||!validPhone(phone)||!validEmail(email)||password.length<8||password.length>128||!b.service||!b.area||!b.address||!validDate||!validTime)return json({error:'नाम, सही Mobile Number, Email ID, कम से कम 8 अक्षर का Password और site visit details जरूरी हैं।'},400);
  let account=await env.DB.prepare("SELECT * FROM auth_accounts WHERE role='customer' AND phone=?").bind(phone).first();
  if(account){if(account.email!==email||!await checkPassword(password,account))return json({error:'इस Mobile Number का account पहले से है। सही Email/Password डालें या Forgot Password करें।'},409)}
  else{const pw=await makePassword(password);try{await env.DB.prepare("INSERT INTO auth_accounts(id,role,phone,email,password_salt,password_hash,status) VALUES(?,'customer',?,?,?,?, 'ACTIVE')").bind(crypto.randomUUID(),phone,email,pw.salt,pw.hash).run()}catch{return json({error:'इस Mobile Number या Email से account पहले से मौजूद है।'},409)}}
  const bookingId='LGM-'+Date.now().toString(36).toUpperCase()+'-'+crypto.randomUUID().replace(/-/g,'').slice(0,12).toUpperCase();
  const details=[String(b.details||'').trim(),'Site Visit Date: '+b.visitDate,'Site Visit Time: '+b.visitTime].filter(Boolean).join('\n');
  await env.DB.prepare("INSERT INTO bookings(id,customer_name,phone,email,service,area,address,details,status,created_at) VALUES(?,?,?,?,?,?,?,?,'NEW_BOOKING',datetime('now'))").bind(bookingId,String(b.customerName).trim(),phone,email,String(b.service),String(b.area),String(b.address),details).run();
  return json({id:bookingId,status:'NEW_BOOKING'},201);
 }
 if(path==='/api/customer/login'){\n  if(!await allowAttempt(req,env,'customer_login_limits',10))return json({error:'बहुत अधिक प्रयास हुए हैं। 15 मिनट बाद दोबारा कोशिश करें।'},429);
  const phone=String(b.phone||'').replace(/\D/g,''),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||'');
  if(!validPhone(phone)||!validEmail(email)||password.length<8)return json({error:'Mobile Number, Email ID और Password सही डालें।'},400);
  const a=await env.DB.prepare("SELECT * FROM auth_accounts WHERE role='customer' AND phone=? AND email=? AND status='ACTIVE'").bind(phone,email).first();
  if(!await checkPassword(password,a))return json({error:'Mobile Number, Email ID या Password गलत है।'},401);
  const booking=await env.DB.prepare('SELECT id FROM bookings WHERE phone=? AND email=? ORDER BY created_at DESC LIMIT 1').bind(phone,email).first();
  if(!booking)return json({error:'इस account से कोई booking नहीं मिली।'},404);
  const t=token(),sid=crypto.randomUUID();await env.DB.prepare("INSERT INTO customer_sessions(id,booking_id,phone,token_hash,expires_at,created_at) VALUES(?,?,?,?,datetime('now','+12 hours'),datetime('now'))").bind(sid,booking.id,phone,await digest(t)).run();
  return json({ok:true,bookingId:booking.id},200,{'set-cookie':session(t,43200,'lgm_customer_session')});
 }
 if(path==='/api/partner/setup'){
  const phone=String(b.phone||'').replace(/\D/g,''),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||''),pin=String(b.pin||'');
  if(!validPhone(phone)||!validEmail(email)||password.length<8||!/^\d{6}$/.test(pin)||!env.PARTNER_PIN_SECRET)return json({error:'Mobile, Email, कम से कम 8 अक्षर का Password और पुराना 6-digit PIN जरूरी है।'},400);
  const p=await env.DB.prepare("SELECT id,pin_hash FROM partners WHERE phone=? AND status='ACTIVE'").bind(phone).first();
  if(!p||!p.pin_hash||p.pin_hash!==await digest(env.PARTNER_PIN_SECRET+':'+pin))return json({error:'Partner Mobile Number या पुराना PIN गलत है।'},401);
  const pw=await makePassword(password);
  try{await env.DB.prepare("INSERT INTO auth_accounts(id,role,phone,email,password_salt,password_hash,status) VALUES(?,'partner',?,?,?,?, 'ACTIVE')").bind(crypto.randomUUID(),phone,email,pw.salt,pw.hash).run();await env.DB.prepare('UPDATE partners SET email=? WHERE id=?').bind(email,p.id)}catch{return json({error:'इस Partner Mobile या Email से login पहले से बना है।'},409)}
  return json({ok:true,message:'Partner login तैयार है। अब Mobile, Email और Password से login करें।'});
 }
 if(path==='/api/partner/login'){\n  if(!await allowAttempt(req,env,'partner_login_limits',8))return json({error:'बहुत अधिक प्रयास हुए हैं। 15 मिनट बाद कोशिश करें।'},429);
  const phone=String(b.phone||'').replace(/\D/g,''),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||'');
  if(!validPhone(phone)||!validEmail(email)||password.length<8)return json({error:'Mobile Number, Email ID और Password सही डालें।'},400);
  const a=await env.DB.prepare("SELECT * FROM auth_accounts WHERE role='partner' AND phone=? AND email=? AND status='ACTIVE'").bind(phone,email).first();
  if(!await checkPassword(password,a))return json({error:'Mobile Number, Email ID या Password गलत है।'},401);
  const p=await env.DB.prepare("SELECT id,name FROM partners WHERE phone=? AND email=? AND status='ACTIVE'").bind(phone,email).first();if(!p)return json({error:'Approved Partner account नहीं मिला।'},401);
  const t=token();await env.DB.prepare("INSERT INTO partner_sessions(id,partner_id,token_hash,expires_at,created_at) VALUES(?,?,?,datetime('now','+8 hours'),datetime('now'))").bind(crypto.randomUUID(),p.id,await digest(t)).run();
  return json({ok:true,name:p.name},200,{'set-cookie':session(t,28800,'lgm_partner_session')});
 }
 if(path==='/api/admin/login'){\n  if(!await allowAttempt(req,env,'admin_login_limits',8))return json({error:'बहुत अधिक प्रयास हुए हैं। 15 मिनट बाद कोशिश करें।'},429);
  const phone=String(b.phone||'').replace(/\D/g,''),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||'');
  if(phone!=='7703907019'||email!=='interiorlgm@gmail.com'||password.length<8)return json({error:'Mobile Number, Email ID या Password गलत है।'},401);
  let a=await env.DB.prepare("SELECT * FROM auth_accounts WHERE role='admin' AND phone=? AND email=?").bind(phone,email).first();
  if(!a){if(!env.ADMIN_PASSWORD||password!==env.ADMIN_PASSWORD)return json({error:'पहली बार Admin login के लिए मौजूदा ADMIN_PASSWORD secret डालें।'},401);const pw=await makePassword(password);await env.DB.prepare("INSERT INTO auth_accounts(id,role,phone,email,password_salt,password_hash,status) VALUES(?,'admin',?,?,?,?, 'ACTIVE')").bind(crypto.randomUUID(),phone,email,pw.salt,pw.hash).run();a=await env.DB.prepare("SELECT * FROM auth_accounts WHERE role='admin' AND phone=? AND email=?").bind(phone,email).first()}
  if(!await checkPassword(password,a))return json({error:'Mobile Number, Email ID या Password गलत है।'},401);
  const t=token();await env.DB.prepare("INSERT INTO admin_sessions(id,token_hash,expires_at,created_at) VALUES(?,?,datetime('now','+8 hours'),datetime('now'))").bind(crypto.randomUUID(),await digest(t)).run();
  return json({ok:true},200,{'set-cookie':session(t,28800,'lgm_admin_session')});
 }
 if(path==='/api/auth/forgot-password'){
  const role=String(b.role||''),phone=String(b.phone||'').replace(/\D/g,''),email=String(b.email||'').trim().toLowerCase();
  if(!['customer','partner','admin'].includes(role)||!validPhone(phone)||!validEmail(email))return json({error:'Role, Mobile Number और सही Email ID जरूरी हैं।'},400);
  const a=await env.DB.prepare("SELECT id FROM auth_accounts WHERE role=? AND phone=? AND email=? AND status='ACTIVE'").bind(role,phone,email).first();
  if(a){const t=token();await env.DB.prepare("DELETE FROM password_reset_tokens WHERE account_id=? OR expires_at<datetime('now')").bind(a.id).run();await env.DB.prepare("INSERT INTO password_reset_tokens(id,account_id,token_hash,expires_at) VALUES(?,?,?,datetime('now','+30 minutes'))").bind(crypto.randomUUID(),a.id,await digest(t)).run();if(!await sendReset(env,email,role,t))return json({error:'Reset email नहीं भेजा जा सका। Resend API Key और From address जाँचें।'},503)}
  return json({ok:true,message:'अगर details सही हैं, तो password reset link email पर भेज दिया गया है।'});
 }
 if(path==='/api/auth/reset-password'){
  const t=String(b.token||''),password=String(b.password||'');if(t.length<30||password.length<8||password.length>128)return json({error:'Valid reset link और कम से कम 8 अक्षर का नया Password डालें।'},400);
  const row=await env.DB.prepare("SELECT id,account_id FROM password_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>datetime('now')").bind(await digest(t)).first();if(!row)return json({error:'Reset link गलत है या expire हो चुका है। नया link मँगाएँ।'},400);
  const pw=await makePassword(password);await env.DB.batch([env.DB.prepare("UPDATE auth_accounts SET password_salt=?,password_hash=?,updated_at=datetime('now') WHERE id=?").bind(pw.salt,pw.hash,row.account_id),env.DB.prepare("UPDATE password_reset_tokens SET used_at=datetime('now') WHERE account_id=? AND used_at IS NULL").bind(row.account_id)]);
  return json({ok:true,message:'Password बदल गया। अब नए Password से login करें।'});
 }
 return null;
}
