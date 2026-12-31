const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store','access-control-allow-origin':'same-origin',...headers}});
const id=()=>`LGM-${Date.now().toString(36).toUpperCase()}-${crypto.randomUUID().slice(0,6).toUpperCase()}`;
async function body(req){try{return await req.json()}catch{return null}}
const b64u=(bytes)=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const unb64u=(s)=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
async function sign(value,secret){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64u(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(value)))}
async function makeSession(payload,secret){const p=b64u(new TextEncoder().encode(JSON.stringify(payload)));return p+'.'+await sign(p,secret)}
async function hashPartnerPassword(password,salt){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:unb64u(salt),iterations:210000,hash:'SHA-256'},key,256);return b64u(bits)}
async function newPartnerPassword(password){const salt=b64u(crypto.getRandomValues(new Uint8Array(16)));return {salt,hash:await hashPartnerPassword(password,salt)}}

async function readSession(req,secret){try{const cookie=req.headers.get('cookie')||'';const token=(cookie.match(/(?:^|; )lgm_session=([^;]+)/)||[])[1];if(!token)return null;const [p,s]=token.split('.');if(!p||!s||!safeEqual(await sign(p,secret),s))return null;const data=JSON.parse(new TextDecoder().decode(unb64u(p)));if(!data.exp||data.exp<Date.now())return null;return data}catch{return null}}
function cookie(value,maxAge){return `lgm_session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`}
function sameOrigin(req){const origin=req.headers.get('origin');return !origin||origin===new URL(req.url).origin}
function safeEqual(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let n=0;for(let i=0;i<a.length;i++)n|=a.charCodeAt(i)^b.charCodeAt(i);return n===0}
export default {async fetch(request,env){const url=new URL(request.url);if(url.pathname.startsWith('/api/'))return api(request,env,url);return env.ASSETS.fetch(request)}};

const otpCode=()=>String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,'0');
async function otpDigest(code,secret,role,subject){return sign(role+':'+subject+':'+code,secret)}
async function sendWhatsAppOtp(env,phone,code){
 if(!env.WHATSAPP_ACCESS_TOKEN||!env.WHATSAPP_PHONE_NUMBER_ID||!env.WHATSAPP_OTP_TEMPLATE)return {ok:false,reason:'WhatsApp OTP is not configured'};
 const version=env.META_GRAPH_VERSION||'v27.0';
 const response=await fetch('https://graph.facebook.com/'+version+'/'+env.WHATSAPP_PHONE_NUMBER_ID+'/messages',{method:'POST',headers:{authorization:'Bearer '+env.WHATSAPP_ACCESS_TOKEN,'content-type':'application/json'},body:JSON.stringify({messaging_product:'whatsapp',to:'91'+phone,type:'template',template:{name:env.WHATSAPP_OTP_TEMPLATE,language:{code:env.WHATSAPP_TEMPLATE_LANG||'en_US'},components:[{type:'body',parameters:[{type:'text',text:code}]},{type:'button',sub_type:'url',index:'0',parameters:[{type:'text',text:code}]}]}})});
 if(!response.ok){const detail=await response.text();return {ok:false,reason:'WhatsApp provider rejected the OTP request',detail:detail.slice(0,500)}}
 return {ok:true};
}
async function sendEmailOtp(env,code){
 if(!env.RESEND_API_KEY||!env.RESEND_FROM)return {ok:false,reason:'Email OTP is not configured'};
 const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{authorization:'Bearer '+env.RESEND_API_KEY,'content-type':'application/json'},body:JSON.stringify({from:env.RESEND_FROM,to:['interiorlgm@gmail.com'],subject:'Your LGM Interior admin login code',text:'Your LGM Interior admin login code is '+code+'. It expires in 5 minutes. If you did not request this code, ignore this email.'})});
 if(!response.ok){const detail=await response.text();return {ok:false,reason:'Email provider rejected the OTP request',detail:detail.slice(0,500)}}
 return {ok:true};
}
async function issueOtp(req,env,role,subject,bookingId){
 const now=Math.floor(Date.now()/1000),ip=(req.headers.get('cf-connecting-ip')||'unknown').slice(0,80);
 await env.DB.prepare('DELETE FROM login_otps WHERE expires_at<? OR used_at IS NOT NULL OR created_at<?').bind(now,now-86400).run();
 const key='otp:'+role+':'+subject+':'+ip;
 const recent=await env.DB.prepare('SELECT COUNT(*) n FROM login_otps WHERE role=? AND subject=? AND request_ip=? AND created_at>?').bind(role,subject,ip,now-900).first();
 if((recent?.n||0)>=3)return {error:'बहुत अधिक OTP माँगे गए हैं। 15 मिनट बाद कोशिश करें।',status:429};
 const code=otpCode(),secret=env.SESSION_SECRET;
 if(!secret)return {error:'OTP service is not configured',status:503};
 const digest=await otpDigest(code,secret,role,subject),otpId=crypto.randomUUID();
 await env.DB.prepare('INSERT INTO login_otps(id,role,subject,booking_id,code_hash,expires_at,created_at,request_ip) VALUES(?,?,?,?,?,?,?,?)').bind(otpId,role,subject,bookingId||null,digest,now+300,now,ip).run();
 const sent=role==='admin'?await sendEmailOtp(env,code):await sendWhatsAppOtp(env,subject,code);
 if(!sent.ok){await env.DB.prepare('DELETE FROM login_otps WHERE id=?').bind(otpId).run();return {error:sent.reason+(sent.detail?' — '+sent.detail:''),status:503}}
 return {ok:true,message:'OTP भेज दिया गया है। यह 5 मिनट तक मान्य है।'};
}
async function verifyOtp(req,env,role,subject,code,bookingId){
 const now=Math.floor(Date.now()/1000),ip=(req.headers.get('cf-connecting-ip')||'unknown').slice(0,80);
 const row=await env.DB.prepare('SELECT * FROM login_otps WHERE role=? AND subject=? AND used_at IS NULL AND expires_at>? ORDER BY created_at DESC LIMIT 1').bind(role,subject,now).first();
 if(!row)return {error:'OTP समाप्त हो गया है। नया OTP मँगाएँ।',status:401};
 if(row.attempts>=5)return {error:'बहुत अधिक गलत प्रयास। नया OTP मँगाएँ।',status:429};
 if(role==='customer'&&row.booking_id!==bookingId)return {error:'Booking ID और OTP request match नहीं करते।',status:401};
 const digest=await otpDigest(String(code||''),env.SESSION_SECRET,role,subject);
 if(!safeEqual(digest,row.code_hash)){
  await env.DB.prepare('UPDATE login_otps SET attempts=attempts+1 WHERE id=?').bind(row.id).run();
  return {error:'OTP गलत है। दोबारा जाँचें।',status:401};
 }
 const consumed=await env.DB.prepare('UPDATE login_otps SET used_at=? WHERE id=? AND used_at IS NULL AND attempts<5').bind(now,row.id).run();
 if(!consumed.meta||consumed.meta.changes!==1)return {error:'OTP पहले ही इस्तेमाल हो चुका है। नया OTP मँगाएँ।',status:401};
 return {ok:true,row};
}

async function api(req,env,url){
 if(req.method==='OPTIONS')return new Response(null,{headers:{'access-control-allow-origin':'same-origin','access-control-allow-methods':'GET,POST,OPTIONS','access-control-allow-headers':'content-type'}});
 if(!env.DB)return json({error:'Database binding DB is not configured'},503);

 if(req.method==='POST'&&url.pathname==='/api/customer/logout'){if(!sameOrigin(req))return json({error:'Invalid request origin'},403);return json({ok:true},200,{'set-cookie':cookie('',0)});}
 if(req.method==='POST'&&url.pathname==='/api/customer/otp/request'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const b=await body(req),phone=String(b?.phone||''),bookingId=String(b?.bookingId||'');
  if(!/^\d{10}$/.test(phone)||!bookingId)return json({error:'Registered mobile number and Booking ID required'},400);
  const booking=await env.DB.prepare('SELECT id FROM bookings WHERE id=? AND phone=?').bind(bookingId,phone).first();
  if(!booking)return json({error:'Mobile number ya Booking ID sahi nahi hai'},404);
  const r=await issueOtp(req,env,'customer',phone,bookingId);return json(r,r.status||200);
 }
 if(req.method==='POST'&&url.pathname==='/api/customer/otp/verify'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const b=await body(req),phone=String(b?.phone||''),bookingId=String(b?.bookingId||'');
  if(!/^\d{10}$/.test(phone)||!bookingId||!/^\d{6}$/.test(String(b?.otp||'')))return json({error:'Mobile, Booking ID and 6-digit OTP required'},400);
  const v=await verifyOtp(req,env,'customer',phone,b.otp,bookingId);if(!v.ok)return json({error:v.error},v.status);
  const row=await env.DB.prepare('SELECT id,service,area,status,created_at,appointment_date,appointment_slot,request_type FROM bookings WHERE id=? AND phone=?').bind(bookingId,phone).first();
  if(!row)return json({error:'Booking not found'},404);
  const token=await makeSession({sub:row.id,phone,role:'customer',iat:Date.now(),exp:Date.now()+12*60*60*1000},env.SESSION_SECRET);
  return json({ok:true,booking:row},200,{'set-cookie':cookie(token,43200)});
 }
 if(req.method==='POST'&&url.pathname==='/api/partner/otp/request'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const b=await body(req),phone=String(b?.phone||'');
  if(!/^\d{10}$/.test(phone))return json({error:'10 digit registered mobile number required'},400);
  const partner=await env.DB.prepare("SELECT id FROM partners WHERE phone=? AND status='ACTIVE'").bind(phone).first();
  if(!partner)return json({error:'Active partner account nahi mila'},404);
  const r=await issueOtp(req,env,'partner',phone,null);return json(r,r.status||200);
 }
 if(req.method==='POST'&&url.pathname==='/api/partner/otp/verify'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const b=await body(req),phone=String(b?.phone||'');
  if(!/^\d{10}$/.test(phone)||!/^\d{6}$/.test(String(b?.otp||'')))return json({error:'Registered mobile and 6-digit OTP required'},400);
  const v=await verifyOtp(req,env,'partner',phone,b.otp,null);if(!v.ok)return json({error:v.error},v.status);
  const p=await env.DB.prepare("SELECT id,name FROM partners WHERE phone=? AND status='ACTIVE'").bind(phone).first();
  if(!p)return json({error:'Active partner account nahi mila'},404);
  const token=await makeSession({sub:p.id,role:'partner',iat:Date.now(),exp:Date.now()+12*60*60*1000},env.SESSION_SECRET);
  return json({ok:true,partner:{id:p.id,name:p.name},expiresIn:43200},200,{'set-cookie':cookie(token,43200)});
 }
 if(req.method==='POST'&&url.pathname==='/api/admin/otp/request'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const r=await issueOtp(req,env,'admin','interiorlgm@gmail.com',null);return json(r,r.status||200);
 }
 if(req.method==='POST'&&url.pathname==='/api/admin/otp/verify'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const b=await body(req);if(!/^\d{6}$/.test(String(b?.otp||'')))return json({error:'6-digit OTP required'},400);
  const v=await verifyOtp(req,env,'admin','interiorlgm@gmail.com',b.otp,null);if(!v.ok)return json({error:v.error},v.status);
  const token=await makeSession({sub:'admin',role:'admin',iat:Date.now(),exp:Date.now()+8*60*60*1000},env.SESSION_SECRET);
  return json({ok:true,role:'admin',expiresIn:28800},200,{'set-cookie':cookie(token,28800)});
 }

 if(req.method==='POST'&&url.pathname==='/api/admin/login'){return json({error:'Password login disabled. Use email OTP.'},410)}
 if(false&&req.method==='POST'&&url.pathname==='/api/admin/login'){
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

 if(req.method==='POST'&&url.pathname==='/api/partner/login'){return json({error:'Password login disabled. Use WhatsApp OTP.'},410)}
 if(false&&req.method==='POST'&&url.pathname==='/api/partner/login'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  if(!env.SESSION_SECRET)return json({error:'Login service is not configured'},503);
  const b=await body(req);const phone=String(b?.phone||'');const password=String(b?.password||'');
  if(!/^\d{10}$/.test(phone)||password.length<12)return json({error:'Phone or password is incorrect'},401);
  const now=Math.floor(Date.now()/1000),ip=(req.headers.get('cf-connecting-ip')||'unknown').slice(0,80),identifier='partner:'+ip;
  await env.DB.prepare('DELETE FROM auth_attempts WHERE attempted_at < ?').bind(now-3600).run();
  const attempts=await env.DB.prepare('SELECT COUNT(*) n FROM auth_attempts WHERE identifier=? AND attempted_at>?').bind(identifier,now-900).first();
  if((attempts?.n||0)>=8)return json({error:'Too many attempts. Try again after 15 minutes.'},429);
  const p=await env.DB.prepare("SELECT id,name,phone,password_hash,password_salt,status FROM partners WHERE phone=?").bind(phone).first();
  const valid=p?.status==='ACTIVE'&&p.password_hash&&p.password_salt&&safeEqual(await hashPartnerPassword(password,p.password_salt),p.password_hash);
  if(!valid){await env.DB.prepare('INSERT INTO auth_attempts(identifier,attempted_at) VALUES(?,?)').bind(identifier,now).run();return json({error:'Phone or password is incorrect'},401)}
  await env.DB.prepare('DELETE FROM auth_attempts WHERE identifier=?').bind(identifier).run();
  const token=await makeSession({sub:p.id,role:'partner',iat:Date.now(),exp:Date.now()+12*60*60*1000},env.SESSION_SECRET);
  return json({ok:true,partner:{id:p.id,name:p.name},expiresIn:43200},200,{'set-cookie':cookie(token,43200)});
 }
 if(req.method==='POST'&&url.pathname==='/api/partner/logout'){
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  return json({ok:true},200,{'set-cookie':cookie('',0)});
 }
 const session=env.SESSION_SECRET?await readSession(req,env.SESSION_SECRET):null;

 if(req.method==='POST'&&url.pathname==='/api/admin/partners/credentials'){
  if(session?.role!=='admin')return json({error:'Unauthorized'},401);
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const b=await body(req),partnerId=String(b?.partnerId||''),password=String(b?.password||'');
  if(!partnerId||password.length<12||password.length>128)return json({error:'Partner ID and a password of at least 12 characters are required'},400);
  const partner=await env.DB.prepare("SELECT id FROM partners WHERE id=? AND status='ACTIVE'").bind(partnerId).first();
  if(!partner)return json({error:'Active partner not found'},404);
  const creds=await newPartnerPassword(password);
  await env.DB.prepare('UPDATE partners SET password_hash=?,password_salt=? WHERE id=?').bind(creds.hash,creds.salt,partnerId).run();
  await env.DB.prepare("INSERT INTO audit_log(actor,action,entity_type,entity_id,details,created_at) VALUES('admin','PARTNER_CREDENTIALS_SET','partner',?,'Password hash updated',datetime('now'))").bind(partnerId).run();
  return json({ok:true,message:'Partner login credentials saved. Share password securely with partner.'});
 }
 if(url.pathname==='/api/admin/summary'){
  if(session?.role!=='admin')return json({error:'Unauthorized'},401);
  const q=await env.DB.batch([env.DB.prepare('SELECT COUNT(*) n FROM bookings'),env.DB.prepare("SELECT COUNT(*) n FROM bookings WHERE status NOT IN ('COMPLETED','CANCELLED')"),env.DB.prepare('SELECT COUNT(*) n FROM partner_applications'),env.DB.prepare("SELECT COUNT(*) n FROM partner_applications WHERE status='APPROVED'")]);
  return json({'Total bookings':q[0].results[0].n,'Active bookings':q[1].results[0].n,'Partner applications':q[2].results[0].n,'Approved partners':q[3].results[0].n});
 }
 if(req.method==='POST'&&url.pathname==='/api/bookings'){
  const b=await body(req);if(!b||!b.customerName||!/^\d{10}$/.test(b.phone||'')||!b.service||!b.area||!b.address)return json({error:'Required fields missing'},400);
  const appointmentDate=String(b.appointmentDate||''),appointmentSlot=String(b.appointmentSlot||''),requestType=b.requestType==='QUOTE'?'QUOTE':'SITE_VISIT';
  const allowedSlots=['10:00 AM - 12:00 PM','12:00 PM - 02:00 PM','02:00 PM - 04:00 PM','04:00 PM - 06:00 PM'];
  const todayIndia=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata'}).format(new Date());
  if(!/^\d{4}-\d{2}-\d{2}$/.test(appointmentDate)||appointmentDate<todayIndia||!allowedSlots.includes(appointmentSlot))return json({error:'Please choose a valid future date and an available time slot'},400);
  const bookingId=id();
  try{await env.DB.prepare(`INSERT INTO bookings(id,customer_name,phone,service,area,address,details,status,created_at,appointment_date,appointment_slot,request_type) VALUES(?,?,?,?,?,?,?,'NEW_BOOKING',datetime('now'),?,?,?)`).bind(bookingId,b.customerName,b.phone,b.service,b.area,b.address,b.details||'',appointmentDate,appointmentSlot,requestType).run();}
  catch(e){if(String(e).toLowerCase().includes('unique'))return json({error:'This time slot has just been booked. Please select another slot.'},409);throw e;}
  return json({id:bookingId,status:'NEW_BOOKING',appointmentDate,appointmentSlot,requestType},201);
 }
 if(req.method==='POST'&&url.pathname==='/api/customer/login'){return json({error:'Booking ID login requires WhatsApp OTP.'},410)}
 if(false&&req.method==='POST'&&url.pathname==='/api/customer/login'){
  const b=await body(req);if(!b||!b.id||!/^\d{10}$/.test(b.phone||''))return json({error:'Registered mobile and Booking ID required'},400);const row=await env.DB.prepare('SELECT id,service,area,status,created_at,appointment_date,appointment_slot,request_type FROM bookings WHERE id=? AND phone=?').bind(b.id,b.phone).first();return row?json(row):json({error:'Booking not found'},404);
 }
 if(req.method==='GET'&&url.pathname.startsWith('/api/bookings/'))return json({error:'Please use mobile number and Booking ID to sign in'},405);

 if(req.method==='POST'&&url.pathname.startsWith('/api/partner/bookings/')&&url.pathname.endsWith('/photos')){
  if(session?.role!=='partner')return json({error:'Partner login required'},401);
  if(!sameOrigin(req))return json({error:'Invalid request origin'},403);
  const parts=url.pathname.split('/'),bookingId=decodeURIComponent(parts[4]);
  const booking=await env.DB.prepare("SELECT id,status FROM bookings WHERE id=? AND assigned_partner_id=?").bind(bookingId,session.sub).first();
  if(!booking||['COMPLETED','CANCELLED'].includes(booking.status))return json({error:'This active booking is not assigned to your account'},403);
  const b=await body(req),stage=String(b?.stage||''),mime=String(b?.mimeType||''),data=String(b?.imageBase64||'').replace(/^data:image\\/(?:jpeg|png|webp);base64,/,'');
  if(!['BEFORE','PROGRESS','AFTER'].includes(stage)||!['image/jpeg','image/png','image/webp'].includes(mime)||!/^[A-Za-z0-9+/]+=*$/.test(data))return json({error:'Valid photo stage and JPEG, PNG or WebP image are required'},400);
  let bytes;try{const raw=atob(data);if(raw.length>1500000)return json({error:'Photo must be 1.5 MB or smaller'},413);bytes=Uint8Array.from(raw,ch=>ch.charCodeAt(0))}catch{return json({error:'Invalid image data'},400)}
  if(!bytes.length)return json({error:'Empty photo'},400);
  const photoId=id();
  await env.DB.prepare("INSERT INTO work_photos(id,booking_id,partner_id,photo_stage,object_key,mime_type,uploaded_at,photo_data,photo_size_bytes) VALUES(?,?,?,?,?,?,datetime('now'),?,?)").bind(photoId,bookingId,session.sub,stage,photoId+'.'+mime.split('/')[1],mime,bytes,bytes.length).run();
  await env.DB.prepare("INSERT INTO audit_log(actor,action,entity_type,entity_id,details,created_at) VALUES(?,'WORK_PHOTO_UPLOADED','booking',?,?,datetime('now'))").bind('partner:'+session.sub,bookingId,stage).run();
  return json({ok:true,photoId,stage,sizeBytes:bytes.length},201);
 }
 if(req.method==='POST'&&url.pathname==='/api/partners/apply'){
  const b=await body(req);if(!b||!b.name||!/^\d{10}$/.test(b.phone||'')||!b.skill||!b.area)return json({error:'Required fields missing'},400);const pid=id();await env.DB.prepare(`INSERT INTO partner_applications(id,name,phone,experience,skill,area,status,created_at) VALUES(?,?,?,?,?,?,'APPLIED',datetime('now'))`).bind(pid,b.name,b.phone,Number(b.experience||0),b.skill,b.area).run();return json({id:pid,status:'APPLIED'},201);
 }
 return json({error:'API route not found'},404);
}
