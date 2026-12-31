const json=(data,status=200,extra={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...extra}});
const id=()=>`LGM-${Date.now().toString(36).toUpperCase()}-${crypto.randomUUID().replace(/-/g,'').slice(0,12).toUpperCase()}`;
async function body(req){try{return await req.json()}catch{return null}}
const COOKIE='lgm_customer_session';
const ADMIN_COOKIE='lgm_admin_session';
const b64url=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function digest(value){return b64url(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value)))}
function cookie(req){const raw=req.headers.get('cookie')||'';for(const part of raw.split(';')){const [k,...v]=part.trim().split('=');if(k===COOKIE)return v.join('=')}return ''}
function sessionCookie(token,maxAge=43200,name=COOKIE){return `${name}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`} 
function namedCookie(req,name){const raw=req.headers.get('cookie')||'';for(const part of raw.split(';')){const [k,...v]=part.trim().split('=');if(k===name)return v.join('=')}return ''}
async function isAdmin(req,env){const t=namedCookie(req,ADMIN_COOKIE);if(!t)return false;const s=await env.DB.prepare('SELECT id FROM admin_sessions WHERE token_hash=? AND revoked_at IS NULL AND expires_at>datetime(\'now\')').bind(await digest(t)).first();return !!s}
function safeEqual(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0}
function validPaise(value){return Number.isSafeInteger(value)&&value>=0&&value<=100000000000}
function sameOrigin(req,url){const origin=req.headers.get('origin');return !origin||origin===url.origin}
const PARTNER_QUIZ=[{"id":"q1","question":"काम शुरू करने से पहले सबसे जरूरी कदम क्या है?","options":["ग्राहक की जरूरत और scope समझकर site inspection करना","बिना माप के काम शुरू करना","पहले पूरा payment लेना","सामान खरीदकर बाद में पूछना"],"correct":0},{"id":"q2","question":"काम की लागत बताने से पहले क्या करना चाहिए?","options":["अनुमान से कोई भी कीमत बताना","माप, material और labour का सही हिसाब बनाना","दूसरे partner की कीमत कॉपी करना","बिना बताए extra charge जोड़ना"],"correct":1},{"id":"q3","question":"ग्राहक की property में काम करते समय आपका व्यवहार कैसा होना चाहिए?","options":["बिना अनुमति सामान इस्तेमाल करना","ग्राहक से बहस करना","सम्मानजनक रहना और जगह साफ रखना","काम के बाद कचरा छोड़ देना"],"correct":2},{"id":"q4","question":"Electrical work में सुरक्षा का सही तरीका क्या है?","options":["Live wire पर सीधे काम करना","Power supply isolate करके tester से verify करना","गीले हाथ से काम करना","Safety gear न पहनना"],"correct":1},{"id":"q5","question":"अगर काम के दौरान original scope से बाहर extra work मिले तो क्या करें?","options":["चुपचाप extra काम का bill जोड़ दें","ग्राहक को बताए बिना काम कर दें","पहले Admin/ग्राहक से approval और revised estimate लें","बिना बताए material बदल दें"],"correct":2},{"id":"q6","question":"Waterproofing शुरू करने से पहले क्या देखना चाहिए?","options":["Surface condition, cracks और moisture source","केवल paint का colour","सिर्फ room की lighting","कुछ भी check करने की जरूरत नहीं"],"correct":0},{"id":"q7","question":"Material की quality या brand बदलना हो तो?","options":["बिना बताए बदल दें","ग्राहक/Admin की मंजूरी लेकर ही बदलें","सस्ता material लगाकर वही bill दें","पुराना material छिपा दें"],"correct":1},{"id":"q8","question":"काम की progress और site photo कब share करनी चाहिए?","options":["गलत जानकारी के साथ रोज","सिर्फ payment मांगते समय","सही stage पर, ग्राहक की privacy का ध्यान रखते हुए","किसी भी public group में"],"correct":2},{"id":"q9","question":"अगर site पर कोई safety risk दिखे तो?","options":["काम जारी रखें","Risk को ignore करें","काम रोककर area safe करें और Admin को inform करें","ग्राहक से छिपाएँ"],"correct":2},{"id":"q10","question":"काम पूरा होने पर सही प्रक्रिया क्या है?","options":["बिना check किए site छोड़ दें","Final inspection, cleanup और customer/Admin handover करें","बचा material छिपा दें","बिना update किए payment मांगें"],"correct":1}];
function scorePartnerQuiz(answers){if(!Array.isArray(answers)||answers.length!==PARTNER_QUIZ.length)return null;let correct=0;const normalized=[];for(let i=0;i<PARTNER_QUIZ.length;i++){const answer=Number(answers[i]);if(!Number.isInteger(answer)||answer<0||answer>=PARTNER_QUIZ[i].options.length)return null;normalized.push(answer);if(answer===PARTNER_QUIZ[i].correct)correct++;}return {answers:normalized,correct,total:PARTNER_QUIZ.length,score:Math.round(correct/PARTNER_QUIZ.length*100)};}


const otpRandom=()=>{const a=new Uint32Array(1);let x;do{crypto.getRandomValues(a);x=a[0]}while(x>=4294000000);return String(x%1000000).padStart(6,'0')};
async function otpHash(code,env,role,subject){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(env.SESSION_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign']);const sig=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(role+':'+subject+':'+code));return b64url(sig)}
async function sendLoginOtp(env,role,subject,code){
 if(role==='admin'){
  if(!env.RESEND_API_KEY||!env.RESEND_FROM)return {ok:false,reason:'Admin email OTP sender configured नहीं है।'};
  const r=await fetch('https://api.resend.com/emails',{method:'POST',headers:{authorization:'Bearer '+env.RESEND_API_KEY,'content-type':'application/json'},body:JSON.stringify({from:env.RESEND_FROM,to:['interiorlgm@gmail.com'],subject:'LGM Interior Admin Login OTP',text:'Your LGM Interior admin login OTP is '+code+'. It expires in 5 minutes. If you did not request it, ignore this email.'})});
  if(!r.ok)return {ok:false,reason:'Resend ने email reject किया: '+(await r.text()).slice(0,250)};return {ok:true};
 }
 if(!env.WHATSAPP_ACCESS_TOKEN||!env.WHATSAPP_PHONE_NUMBER_ID||!env.WHATSAPP_OTP_TEMPLATE)return {ok:false,reason:'WhatsApp OTP template configuration अधूरी है।'};
 const v=env.META_GRAPH_VERSION||'v27.0';
 const r=await fetch('https://graph.facebook.com/'+v+'/'+env.WHATSAPP_PHONE_NUMBER_ID+'/messages',{method:'POST',headers:{authorization:'Bearer '+env.WHATSAPP_ACCESS_TOKEN,'content-type':'application/json'},body:JSON.stringify({messaging_product:'whatsapp',to:'91'+subject,type:'template',template:{name:env.WHATSAPP_OTP_TEMPLATE,language:{code:env.WHATSAPP_TEMPLATE_LANG||'en_US'},components:[{type:'body',parameters:[{type:'text',text:code}]},{type:'button',sub_type:'url',index:'0',parameters:[{type:'text',text:code}]}]}})});
 if(!r.ok)return {ok:false,reason:'WhatsApp ने OTP reject किया: '+(await r.text()).slice(0,250)};return {ok:true};
}
async function issueLoginOtp(req,env,role,subject,bookingId=null){
 if(!env.SESSION_SECRET||env.SESSION_SECRET.length<32)return {error:'SESSION_SECRET कम से कम 32 characters होना चाहिए।',status:503};
 const now=Math.floor(Date.now()/1000),ip=(req.headers.get('cf-connecting-ip')||'unknown').slice(0,80);
 const count=await env.DB.prepare('SELECT COUNT(*) n FROM login_otps WHERE role=? AND subject=? AND request_ip=? AND created_at>?').bind(role,subject,ip,now-900).first();
 if(Number(count?.n||0)>=3)return {error:'बहुत अधिक OTP माँगे गए हैं। 15 मिनट बाद कोशिश करें।',status:429};
 await env.DB.prepare('DELETE FROM login_otps WHERE expires_at<? OR used_at IS NOT NULL OR created_at<?').bind(now,now-86400).run();
 const code=otpRandom(),id=crypto.randomUUID(),hash=await otpHash(code,env,role,subject);
 await env.DB.prepare('INSERT INTO login_otps(id,role,subject,booking_id,code_hash,expires_at,created_at,request_ip) VALUES(?,?,?,?,?,?,?,?)').bind(id,role,subject,bookingId,hash,now+300,now,ip).run();
 const sent=await sendLoginOtp(env,role,subject,code);
 if(!sent.ok){await env.DB.prepare('DELETE FROM login_otps WHERE id=?').bind(id).run();return {error:sent.reason,status:503};}
 return {ok:true,message:role==='admin'?'Admin OTP interiorlgm@gmail.com पर भेज दिया गया है।':'WhatsApp OTP भेज दिया गया है। यह 5 मिनट तक मान्य है।'};
}
async function verifyLoginOtp(env,role,subject,code,bookingId=null){
 const now=Math.floor(Date.now()/1000);
 const row=await env.DB.prepare('SELECT * FROM login_otps WHERE role=? AND subject=? AND used_at IS NULL AND expires_at>? ORDER BY created_at DESC LIMIT 1').bind(role,subject,now).first();
 if(!row)return {error:'OTP expire हो गया है। नया OTP मँगाएँ।',status:401};
 if(Number(row.attempts)>=5)return {error:'बहुत गलत प्रयास हुए। नया OTP मँगाएँ।',status:429};
 if(role==='customer'&&row.booking_id!==bookingId)return {error:'Booking ID OTP request से match नहीं करता।',status:401};
 const hash=await otpHash(String(code||''),env,role,subject);
 if(!safeEqual(hash,row.code_hash)){const failed=await env.DB.prepare('UPDATE login_otps SET attempts=attempts+1 WHERE id=? AND used_at IS NULL AND attempts<5').bind(row.id).run();if(Number(failed.meta?.changes)!==1)return {error:'बहुत गलत प्रयास हुए। नया OTP मँगाएँ।',status:429};return {error:'OTP गलत है।',status:401};}
 const used=await env.DB.prepare('UPDATE login_otps SET used_at=? WHERE id=? AND used_at IS NULL AND attempts<5').bind(now,row.id).run();
 if(Number(used.meta?.changes)!==1)return {error:'OTP पहले ही इस्तेमाल हो चुका है।',status:401};
 return {ok:true};
}

export default {async fetch(request,env){const url=new URL(request.url);if(url.pathname.startsWith('/api/'))return api(request,env,url);if(!env.ASSETS||typeof env.ASSETS.fetch!=='function')return json({error:'Static asset binding ASSETS is missing. Check the Worker Assets binding and redeploy this Worker.'},503);return env.ASSETS.fetch(request)}};
async function api(req,env,url){
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'cache-control':'no-store'}});
 if(req.method!=='GET'&&req.method!=='HEAD'&&!sameOrigin(req,url))return json({error:'Cross-origin request blocked'},403);
 if(!env.DB)return json({error:'Database binding DB is not configured'},503);
 if(req.method==='POST'&&url.pathname==='/api/payments/razorpay/webhook')return razorpayWebhook(req,env);
 if(req.method==='POST'&&url.pathname==='/api/bookings'){const b=await body(req);const validDate=/^\d{4}-\d{2}-\d{2}$/.test(b?.visitDate||'');const validTime=['09:00-11:00','11:00-13:00','13:00-15:00','15:00-17:00','17:00-19:00'].includes(b?.visitTime);if(!b||!b.customerName||!/^[6-9]\d{9}$/.test(b.phone||'')||!b.service||!b.area||!b.address||!validDate||!validTime)return json({error:'नाम, मोबाइल, service, पता, site visit date और time slot जरूरी हैं।'},400);const bookingId=id();const bookingDetails=[String(b.details||'').trim(),`Site Visit Date: ${b.visitDate}`,`Site Visit Time: ${b.visitTime}`].filter(Boolean).join('\n');await env.DB.prepare(`INSERT INTO bookings(id,customer_name,phone,service,area,address,details,status,created_at) VALUES(?,?,?,?,?,?,?,'NEW_BOOKING',datetime('now'))`).bind(bookingId,b.customerName,b.phone,b.service,b.area,b.address,bookingDetails).run();return json({id:bookingId,status:'NEW_BOOKING'},201)}

 if(req.method==='POST'&&url.pathname==='/api/customer/otp/request'){
  const b=await body(req),phone=String(b?.phone||'').replace(/\D/g,''),bookingId=String(b?.bookingId||'').trim().toUpperCase();
  if(!/^[6-9]\d{9}$/.test(phone)||!/^LGM-[A-Z0-9-]{8,80}$/.test(bookingId))return json({error:'सही registered mobile और Booking ID डालें।'},400);
  const found=await env.DB.prepare('SELECT id FROM bookings WHERE id=? AND phone=?').bind(bookingId,phone).first();
  if(!found)return json({error:'Mobile number या Booking ID सही नहीं है।'},401);
  const r=await issueLoginOtp(req,env,'customer',phone,bookingId);return json(r,r.status||200);
 }
 if(req.method==='POST'&&url.pathname==='/api/customer/otp/verify'){
  const b=await body(req),phone=String(b?.phone||'').replace(/\D/g,''),bookingId=String(b?.bookingId||'').trim().toUpperCase(),code=String(b?.otp||'');
  if(!/^[6-9]\d{9}$/.test(phone)||!/^LGM-[A-Z0-9-]{8,80}$/.test(bookingId)||!/^\d{6}$/.test(code))return json({error:'Mobile, Booking ID और 6 digit OTP डालें।'},400);
  const v=await verifyLoginOtp(env,'customer',phone,code,bookingId);if(!v.ok)return json({error:v.error},v.status);
  const booking=await env.DB.prepare('SELECT id FROM bookings WHERE id=? AND phone=?').bind(bookingId,phone).first();if(!booking)return json({error:'Booking नहीं मिली।'},404);
  const token=b64url(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT INTO customer_sessions(id,booking_id,phone,token_hash,expires_at,created_at) VALUES(?,?,?,?,datetime('now','+12 hours'),datetime('now'))").bind(crypto.randomUUID(),bookingId,phone,await digest(token)).run();
  return json({ok:true},200,{'set-cookie':sessionCookie(token)});
 }

 if(req.method==='POST'&&url.pathname==='/api/customer/login'){return json({error:'Booking ID login requires WhatsApp OTP.'},410);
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
  const [booking,quotations,invoices,payments,updates,location,review]=await Promise.all([
   env.DB.prepare('SELECT id,customer_name,service,area,status,created_at,quotation_amount_paise,labour_amount_paise,material_amount_paise,advance_paid_paise,milestone_paid_paise,final_paid_paise FROM bookings WHERE id=?').bind(bid).first(),
   env.DB.prepare("SELECT id,version,labour_amount_paise,material_amount_paise,tax_amount_paise,discount_paise,total_amount_paise,terms,status,created_at FROM quotations WHERE booking_id=? AND status!='DRAFT' ORDER BY version DESC").bind(bid).all(),
   env.DB.prepare('SELECT id,invoice_number,subtotal_paise,tax_paise,total_paise,status,issued_at FROM invoices WHERE booking_id=? ORDER BY issued_at DESC').bind(bid).all(),
   env.DB.prepare("SELECT id,purpose,amount_paise,status,paid_at,created_at FROM payments WHERE booking_id=? AND status IN ('PAID','SUCCESS','CAPTURED') ORDER BY created_at DESC").bind(bid).all(),
   env.DB.prepare('SELECT id,status,note,created_at FROM project_updates WHERE booking_id=? AND visible_to_customer=1 ORDER BY created_at DESC').bind(bid).all(),
   env.DB.prepare('SELECT l.latitude,l.longitude,l.accuracy_m,l.recorded_at,p.name AS partner_name FROM partner_location_updates l JOIN partners p ON p.id=l.partner_id WHERE l.booking_id=? AND l.partner_id=(SELECT assigned_partner_id FROM bookings WHERE id=?) ORDER BY l.recorded_at DESC LIMIT 1').bind(bid,bid).first(),
   env.DB.prepare('SELECT stars,comment,created_at FROM reviews WHERE booking_id=?').bind(bid).first()
  ]);
  return json({booking,quotations:quotations.results||[],invoices:invoices.results||[],payments:payments.results||[],updates:updates.results||[],location,review:review||null});
 }
 if(req.method==='POST'&&url.pathname==='/api/customer/review'){
  const t=cookie(req),b=await body(req);if(!t)return json({error:'Customer login required'},401);
  const s=await env.DB.prepare("SELECT booking_id FROM customer_sessions WHERE token_hash=? AND revoked_at IS NULL AND expires_at>datetime('now')").bind(await digest(t)).first();
  if(!s)return json({error:'Customer session expired'},401);
  const stars=Number(b?.stars),comment=String(b?.comment||'').trim().slice(0,1000);
  if(!Number.isInteger(stars)||stars<1||stars>5)return json({error:'1 से 5 स्टार चुनें।'},400);
  const booking=await env.DB.prepare("SELECT id,status,assigned_partner_id FROM bookings WHERE id=?").bind(s.booking_id).first();
  if(!booking||!['COMPLETED','WORK_COMPLETED'].includes(booking.status)||!booking.assigned_partner_id)return json({error:'रेटिंग केवल काम पूरा होने के बाद दी जा सकती है।'},409);
  const exists=await env.DB.prepare('SELECT id FROM reviews WHERE booking_id=?').bind(s.booking_id).first();
  if(exists)return json({error:'इस booking की rating पहले ही submit हो चुकी है।'},409);
  const rid=id();await env.DB.prepare("INSERT INTO reviews(id,booking_id,partner_id,stars,comment,created_at) VALUES(?,?,?,?,?,datetime('now'))").bind(rid,s.booking_id,booking.assigned_partner_id,stars,comment).run();
  return json({ok:true,id:rid},201);
 }
 if(req.method==='POST'&&url.pathname==='/api/customer/quotation-approve'){
  const t=cookie(req),b=await body(req);if(!t)return json({error:'Customer login required'},401);
  const s=await env.DB.prepare("SELECT booking_id FROM customer_sessions WHERE token_hash=? AND revoked_at IS NULL AND expires_at>datetime('now')").bind(await digest(t)).first();
  if(!s)return json({error:'Customer session expired'},401);
  const quotationId=String(b?.quotationId||'');if(!quotationId)return json({error:'Quotation ID जरूरी है।'},400);
  const q=await env.DB.prepare("SELECT id,status FROM quotations WHERE id=? AND booking_id=?").bind(quotationId,s.booking_id).first();
  if(!q)return json({error:'इस Booking की quotation नहीं मिली।'},404);
  if(q.status!=='SENT')return json({error:'यह quotation approval के लिए उपलब्ध नहीं है।'},409);
  const changed=await env.DB.prepare("UPDATE quotations SET status='APPROVED',approved_at=datetime('now') WHERE id=? AND booking_id=? AND status='SENT'").bind(quotationId,s.booking_id).run();
  if(!changed.meta?.changes)return json({error:'Quotation status changed. Refresh and try again.'},409);
  return json({ok:true,status:'APPROVED'});
 }
 if(req.method==='GET'&&url.pathname==='/api/partners/test'){return json({questions:PARTNER_QUIZ.map(({id,question,options})=>({id,question,options}))})}
 if(req.method==='GET'&&url.pathname==='/api/partners/test'){return json({questions:PARTNER_QUIZ.map(({id,question,options})=>({id,question,options}))})}
 if(req.method==='POST'&&url.pathname==='/api/partners/apply'){
  if(!env.PARTNER_FILES)return json({error:'Partner document storage is not configured yet.'},503);
  const b=await body(req);if(!b||!String(b.name||'').trim()||!/^[6-9]\d{9}$/.test(b.phone||'')||!b.skill||!String(b.area||'').trim())return json({error:'Required fields missing'},400);
  const result=scorePartnerQuiz(b.answers);if(!result)return json({error:'सभी 10 सवालों के जवाब देना जरूरी है।'},400);
  const duplicate=await env.DB.prepare("SELECT id FROM partner_applications WHERE phone=? AND status IN ('APPLIED','APPROVED')").bind(b.phone).first();if(duplicate)return json({error:'इस mobile number से application पहले ही submit हो चुकी है।'},409);
  const decodeUpload=(file,kind,maxBytes,allowed)=>{if(!file||typeof file.data!=='string'||!allowed.includes(file.type))throw new Error(kind+' का सही file upload करना जरूरी है।');const raw=file.data.replace(/^data:[^,]+;base64,/,'');if(!raw||raw.length>Math.ceil(maxBytes*4/3)+8)throw new Error(kind+' file size limit से बड़ी है।');let binary;try{binary=atob(raw)}catch{throw new Error(kind+' file invalid है।')}if(binary.length<8||binary.length>maxBytes)throw new Error(kind+' file size limit से बड़ी या invalid है।');const bytes=Uint8Array.from(binary,c=>c.charCodeAt(0));const jpeg=bytes[0]===255&&bytes[1]===216&&bytes[2]===255,png=bytes[0]===137&&bytes[1]===80&&bytes[2]===78&&bytes[3]===71,webp=String.fromCharCode(...bytes.slice(0,4))==='RIFF'&&String.fromCharCode(...bytes.slice(8,12))==='WEBP',pdf=String.fromCharCode(...bytes.slice(0,5))==='%PDF-';if((file.type==='image/jpeg'&&!jpeg)||(file.type==='image/png'&&!png)||(file.type==='image/webp'&&!webp)||(file.type==='application/pdf'&&!pdf))throw new Error(kind+' file content और format match नहीं करते।');return {bytes,type:file.type}};
  let photo,certificate;try{photo=decodeUpload(b.photo,'Partner photo',5*1024*1024,['image/jpeg','image/png','image/webp']);certificate=decodeUpload(b.certificate,'Skill/Experience Certificate',10*1024*1024,['application/pdf','image/jpeg','image/png'])}catch(e){return json({error:e.message},400)}
  const pid=id(),photoKey='partner-applications/'+pid+'/photo',certificateKey='partner-applications/'+pid+'/certificate';
  try{await env.PARTNER_FILES.put(photoKey,photo.bytes,{httpMetadata:{contentType:photo.type,cacheControl:'private, no-store'}});await env.PARTNER_FILES.put(certificateKey,certificate.bytes,{httpMetadata:{contentType:certificate.type,cacheControl:'private, no-store'}});await env.DB.prepare("INSERT INTO partner_applications(id,name,phone,experience,skill,area,status,quiz_score,quiz_correct,quiz_total,quiz_answers_json,quiz_submitted_at,photo_key,photo_content_type,certificate_key,certificate_content_type,created_at) VALUES(?,?,?,?,?,?,'APPLIED',?,?,?,?,datetime('now'),?,?,?, ?,datetime('now'))").bind(pid,String(b.name).trim(),b.phone,Math.max(0,Math.min(60,Number(b.experience)||0)),b.skill,String(b.area).trim(),result.score,result.correct,result.total,JSON.stringify(result.answers),photoKey,photo.type,certificateKey,certificate.type).run()}catch(e){await Promise.allSettled([env.PARTNER_FILES.delete(photoKey),env.PARTNER_FILES.delete(certificateKey)]);return json({error:'Application save नहीं हो सका। कृपया दोबारा कोशिश करें।'},500)}
  return json({id:pid,status:'APPLIED',result:{score:result.score,correct:result.correct,total:result.total,wrong:result.total-result.correct,passed:result.score>=70},documentsReceived:true},201)
 }


 if(req.method==='POST'&&url.pathname==='/api/partner/otp/request'){
  const b=await body(req),phone=String(b?.phone||'').replace(/\D/g,'');if(!/^[6-9]\d{9}$/.test(phone))return json({error:'10 digit registered mobile डालें।'},400);
  const p=await env.DB.prepare("SELECT id FROM partners WHERE phone=? AND status='ACTIVE'").bind(phone).first();if(!p)return json({error:'Active partner account नहीं मिला।'},404);
  const r=await issueLoginOtp(req,env,'partner',phone);return json(r,r.status||200);
 }
 if(req.method==='POST'&&url.pathname==='/api/partner/otp/verify'){
  const b=await body(req),phone=String(b?.phone||'').replace(/\D/g,''),code=String(b?.otp||'');if(!/^[6-9]\d{9}$/.test(phone)||!/^\d{6}$/.test(code))return json({error:'Registered mobile और 6 digit OTP डालें।'},400);
  const v=await verifyLoginOtp(env,'partner',phone,code);if(!v.ok)return json({error:v.error},v.status);
  const p=await env.DB.prepare("SELECT id,name FROM partners WHERE phone=? AND status='ACTIVE'").bind(phone).first();if(!p)return json({error:'Active partner account नहीं मिला।'},404);
  const token=b64url(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT INTO partner_sessions(id,partner_id,token_hash,expires_at,created_at) VALUES(?,?,?,datetime('now','+8 hours'),datetime('now'))").bind(crypto.randomUUID(),p.id,await digest(token)).run();
  return json({ok:true,name:p.name},200,{'set-cookie':sessionCookie(token,28800,'lgm_partner_session')});
 }

 if(req.method==='POST'&&url.pathname==='/api/partner/login'){return json({error:'Partner PIN login disabled. Use WhatsApp OTP.'},410);
  const b=await body(req),phone=String(b?.phone||'').replace(/\D/g,''),pin=String(b?.pin||'');
  if(!env.PARTNER_PIN_SECRET||env.PARTNER_PIN_SECRET.length<32)return json({error:'Partner PIN secret must be at least 32 characters.'},503);
  if(!/^[6-9]\d{9}$/.test(phone)||!/^\d{6}$/.test(pin))return json({error:'Mobile Number या 6-digit PIN सही नहीं है।'},400);
  const ip=req.headers.get('cf-connecting-ip')||'unknown',ipHash=await digest(ip);
  await env.DB.prepare("INSERT INTO partner_login_limits(ip_hash,window_started_at,attempts) VALUES(?,datetime('now'),1) ON CONFLICT(ip_hash) DO UPDATE SET attempts=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN 1 ELSE attempts+1 END,window_started_at=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN datetime('now') ELSE window_started_at END").bind(ipHash).run();
  const lim=await env.DB.prepare('SELECT attempts FROM partner_login_limits WHERE ip_hash=?').bind(ipHash).first();
  if(Number(lim?.attempts||0)>8)return json({error:'बहुत अधिक प्रयास हुए हैं। 15 मिनट बाद कोशिश करें।'},429);
  const partner=await env.DB.prepare("SELECT id,name,status,pin_hash FROM partners WHERE phone=? AND status='ACTIVE'").bind(phone).first();
  if(!partner||!partner.pin_hash||!safeEqual(partner.pin_hash,await digest(env.PARTNER_PIN_SECRET+':'+pin)))return json({error:'Mobile Number या PIN सही नहीं है।'},401);
  const token=b64url(crypto.getRandomValues(new Uint8Array(32))),sid=crypto.randomUUID();
  await env.DB.prepare("INSERT INTO partner_sessions(id,partner_id,token_hash,expires_at,created_at) VALUES(?,?,?,datetime('now','+8 hours'),datetime('now'))").bind(sid,partner.id,await digest(token)).run();
  return json({ok:true,name:partner.name},200,{'set-cookie':sessionCookie(token,28800,'lgm_partner_session')});
 }
 if(req.method==='POST'&&url.pathname==='/api/partner/logout'){
  const t=namedCookie(req,'lgm_partner_session');if(t)await env.DB.prepare("UPDATE partner_sessions SET revoked_at=datetime('now') WHERE token_hash=?").bind(await digest(t)).run();
  return json({ok:true},200,{'set-cookie':sessionCookie('',0,'lgm_partner_session')});
 }
 if(url.pathname.startsWith('/api/partner/')){
  const t=namedCookie(req,'lgm_partner_session');if(!t)return json({error:'Partner login required'},401);
  const ps=await env.DB.prepare("SELECT p.id,p.name FROM partner_sessions s JOIN partners p ON p.id=s.partner_id WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>datetime('now') AND p.status='ACTIVE'").bind(await digest(t)).first();
  if(!ps)return json({error:'Partner session expired or inactive'},401);
  if(req.method==='GET'&&url.pathname==='/api/partner/portal'){
   const q=await env.DB.prepare("SELECT id,customer_name,phone,service,area,address,details,status,created_at,updated_at FROM bookings WHERE assigned_partner_id=? ORDER BY created_at DESC").bind(ps.id).all();
   return json({partner:{id:ps.id,name:ps.name},bookings:q.results||[]});
  }
  if(req.method==='POST'&&url.pathname==='/api/partner/booking-response'){
   const b=await body(req),bookingId=String(b?.bookingId||''),decision=String(b?.decision||'');
   if(!bookingId||!['ACCEPT','REJECT'].includes(decision))return json({error:'Booking ID और valid response जरूरी है।'},400);
   const booking=await env.DB.prepare('SELECT id,status FROM bookings WHERE id=? AND assigned_partner_id=?').bind(bookingId,ps.id).first();
   if(!booking)return json({error:'यह booking आपके account को assign नहीं है।'},403);
   if(booking.status!=='ASSIGNED')return json({error:'इस booking का जवाब पहले ही दिया जा चुका है।'},409);
   const next=decision==='ACCEPT'?'WORK_ACCEPTED':'PARTNER_REJECTED';
   const changed=await env.DB.prepare("UPDATE bookings SET status=?,updated_at=datetime('now') WHERE id=? AND assigned_partner_id=? AND status='ASSIGNED'").bind(next,bookingId,ps.id).run();
   if(!changed.meta?.changes)return json({error:'Booking status बदल चुका है। Refresh करें।'},409);
   await env.DB.prepare("INSERT INTO project_updates(id,booking_id,status,note,visible_to_customer,created_at) VALUES(?,?,?,?,1,datetime('now'))").bind(id(),bookingId,next,decision==='ACCEPT'?'Partner ने booking स्वीकार की।':'Partner ने booking अस्वीकार की।').run();
   return json({ok:true,status:next});
  }
  if(req.method==='POST'&&url.pathname==='/api/partner/project-update'){
   const b=await body(req),bookingId=String(b?.bookingId||''),status=String(b?.status||''),note=String(b?.note||'').slice(0,1000);
   const allowed=['WORK_ACCEPTED','EN_ROUTE','ARRIVED','WORK_STARTED','WORK_50_PERCENT','WORK_PAUSED','WORK_RESUMED','WORK_COMPLETED'];
   if(!bookingId||!allowed.includes(status))return json({error:'Booking ID और valid project status जरूरी हैं।'},400);
   const booking=await env.DB.prepare('SELECT id,status FROM bookings WHERE id=? AND assigned_partner_id=?').bind(bookingId,ps.id).first();
   if(!booking)return json({error:'यह project आपके account को assign नहीं है।'},403);
   if(['COMPLETED','CANCELLED'].includes(booking.status))return json({error:'यह project बंद हो चुका है।'},409);
   const uid=id();
   await env.DB.batch([
    env.DB.prepare("UPDATE bookings SET status=?,updated_at=datetime('now') WHERE id=? AND assigned_partner_id=?").bind(status,bookingId,ps.id),
    env.DB.prepare("INSERT INTO project_updates(id,booking_id,status,note,visible_to_customer,created_at) VALUES(?,?,?,?,1,datetime('now'))").bind(uid,bookingId,status,note)
   ]);
   return json({ok:true,id:uid,status},201);
  }
  if(req.method==='POST'&&url.pathname==='/api/partner/location'){
   const b=await body(req),bookingId=String(b?.bookingId||''),latitude=Number(b?.latitude),longitude=Number(b?.longitude),accuracy=Number(b?.accuracyM??0);
   if(!bookingId||!Number.isFinite(latitude)||latitude < -90||latitude > 90||!Number.isFinite(longitude)||longitude < -180||longitude > 180||!Number.isFinite(accuracy)||accuracy<0||accuracy>100000)return json({error:'Valid booking and GPS coordinates are required.'},400);
   const booking=await env.DB.prepare("SELECT id,status FROM bookings WHERE id=? AND assigned_partner_id=?").bind(bookingId,ps.id).first();
   if(!booking||['COMPLETED','CANCELLED'].includes(booking.status))return json({error:'यह active project आपके account को assign नहीं है।'},403);
   const locationId=id();
   await env.DB.prepare("INSERT INTO partner_location_updates(id,booking_id,partner_id,latitude,longitude,accuracy_m,recorded_at) VALUES(?,?,?,?,?,?,datetime('now'))").bind(locationId,bookingId,ps.id,latitude,longitude,accuracy).run();
   return json({ok:true,locationId,recordedAt:new Date().toISOString()},201);
  }
  if(req.method==='POST'&&url.pathname==='/api/partner/quotation'){
   const b=await body(req),labour=Number(b?.labourPaise),material=Number(b?.materialPaise),tax=Number(b?.taxPaise??0),discountPercent=Number(b?.discountPercent??0);
    if(!b?.bookingId||![labour,material,tax].every(validPaise)||![0,5,10,15].includes(discountPercent))return json({error:'Booking ID, valid amounts और 0/5/10/15% discount जरूरी है।'},400);
    const [found,auth]=await Promise.all([env.DB.prepare('SELECT id FROM bookings WHERE id=? AND assigned_partner_id=?').bind(b.bookingId,ps.id).first(),env.DB.prepare("SELECT discount_authorized FROM partners WHERE id=? AND status='ACTIVE'").bind(ps.id).first()]);
    if(!found)return json({error:'यह project आपके account को assign नहीं है।'},403);
    if(discountPercent>0&&!Number(auth?.discount_authorized))return json({error:'Discount देने की अनुमति Admin से नहीं मिली है।'},403);
    const gross=labour+material+tax;if(!Number.isSafeInteger(gross))return json({error:'Amount सीमा से बाहर है।'},400);
    const discount=Math.round(gross*discountPercent/100);
    const v=await env.DB.prepare('SELECT COALESCE(MAX(version),0)+1 v FROM quotations WHERE booking_id=?').bind(b.bookingId).first(),qid=id(),total=gross-discount;
   await env.DB.prepare("INSERT INTO quotations(id,booking_id,version,labour_amount_paise,material_amount_paise,tax_amount_paise,discount_paise,total_amount_paise,terms,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,'SENT',datetime('now'))").bind(qid,b.bookingId,v.v,labour,material,tax,discount,total,String(b.terms||'')).run();
   return json({id:qid,version:v.v,totalPaise:total},201);
  }
  return json({error:'Partner API route not found'},404);
 }

 if(req.method==='POST'&&url.pathname==='/api/admin/otp/request'){const r=await issueLoginOtp(req,env,'admin','interiorlgm@gmail.com');return json(r,r.status||200);}
 if(req.method==='POST'&&url.pathname==='/api/admin/otp/verify'){
  const b=await body(req),code=String(b?.otp||'');if(!/^\d{6}$/.test(code))return json({error:'6 digit OTP डालें।'},400);
  const v=await verifyLoginOtp(env,'admin','interiorlgm@gmail.com',code);if(!v.ok)return json({error:v.error},v.status);
  const token=b64url(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT INTO admin_sessions(id,token_hash,expires_at,created_at) VALUES(?,?,datetime('now','+8 hours'),datetime('now'))").bind(crypto.randomUUID(),await digest(token)).run();
  return json({ok:true},200,{'set-cookie':sessionCookie(token,28800,ADMIN_COOKIE)});
 }

 if(req.method==='POST'&&url.pathname==='/api/admin/login'){return json({error:'Admin password login disabled. Use email OTP.'},410);
  const b=await body(req);
  if(!env.ADMIN_PASSWORD||env.ADMIN_PASSWORD.length<12)return json({error:'Admin password secret must be at least 12 characters.'},503);
  const ipHash=await digest(req.headers.get('cf-connecting-ip')||'unknown');
  await env.DB.prepare("INSERT INTO admin_login_limits(ip_hash,window_started_at,attempts) VALUES(?,datetime('now'),1) ON CONFLICT(ip_hash) DO UPDATE SET attempts=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN 1 ELSE attempts+1 END,window_started_at=CASE WHEN window_started_at<datetime('now','-15 minutes') THEN datetime('now') ELSE window_started_at END").bind(ipHash).run();
  const attempt=await env.DB.prepare('SELECT attempts FROM admin_login_limits WHERE ip_hash=?').bind(ipHash).first();
  if(Number(attempt?.attempts||0)>8)return json({error:'बहुत अधिक प्रयास हुए हैं। 15 मिनट बाद कोशिश करें।'},429);
  if(String(b?.email||'').trim().toLowerCase()!=='interiorlgm@gmail.com'||!safeEqual(String(b?.password||''),env.ADMIN_PASSWORD))return json({error:'Email या password गलत है।'},401);
  await env.DB.prepare('DELETE FROM admin_login_limits WHERE ip_hash=?').bind(ipHash).run();
  const token=b64url(crypto.getRandomValues(new Uint8Array(32))),sid=crypto.randomUUID();
  await env.DB.prepare("INSERT INTO admin_sessions(id,token_hash,expires_at,created_at) VALUES(?,?,datetime('now','+8 hours'),datetime('now'))").bind(sid,await digest(token)).run();
  return json({ok:true},200,{'set-cookie':sessionCookie(token,28800,ADMIN_COOKIE)});
 }
 if(req.method==='POST'&&url.pathname==='/api/admin/logout'){
  const t=namedCookie(req,ADMIN_COOKIE);
  if(t)await env.DB.prepare("UPDATE admin_sessions SET revoked_at=datetime('now') WHERE token_hash=?").bind(await digest(t)).run();
  return json({ok:true},200,{'set-cookie':sessionCookie('',0,ADMIN_COOKIE)});
 }
 if(url.pathname.startsWith('/api/admin/')){
  if(!await isAdmin(req,env))return json({error:'Admin login required'},401);
  if(req.method==='POST'&&url.pathname==='/api/admin/payment-link')return createRazorpayPaymentLink(req,env);
  if(req.method==='GET'&&url.pathname==='/api/admin/summary'){
   const q=await env.DB.batch([env.DB.prepare('SELECT COUNT(*) n FROM bookings'),env.DB.prepare("SELECT COUNT(*) n FROM bookings WHERE status NOT IN ('COMPLETED','CANCELLED')"),env.DB.prepare('SELECT COUNT(*) n FROM partner_applications'),env.DB.prepare("SELECT COUNT(*) n FROM partner_applications WHERE status='APPROVED'")]);
   return json({'Total bookings':q[0].results[0].n,'Active bookings':q[1].results[0].n,'Partner applications':q[2].results[0].n,'Approved partners':q[3].results[0].n});
  }
  if(req.method==='GET'&&url.pathname==='/api/admin/application-file'){
     if(!env.PARTNER_FILES)return json({error:'Private document storage is not configured'},503);
     const applicationId=url.searchParams.get('applicationId'),kind=url.searchParams.get('kind');if(!applicationId||!['photo','certificate'].includes(kind))return json({error:'Invalid document request'},400);
     const a=await env.DB.prepare('SELECT photo_key,photo_content_type,certificate_key,certificate_content_type FROM partner_applications WHERE id=?').bind(applicationId).first();
     const key=kind==='photo'?a?.photo_key:a?.certificate_key,type=kind==='photo'?a?.photo_content_type:a?.certificate_content_type;if(!key)return json({error:'Document not found'},404);
     const object=await env.PARTNER_FILES.get(key);if(!object)return json({error:'Document file missing from private storage'},404);
     return new Response(object.body,{headers:{'content-type':type||'application/octet-stream','content-disposition':'inline; filename="'+(kind==='photo'?'partner-photo':'skill-certificate')+'"','cache-control':'private, no-store','x-content-type-options':'nosniff'}});
    }
  if(req.method==='GET'&&url.pathname==='/api/admin/applications'){
   const q=await env.DB.prepare("SELECT id,name,phone,experience,skill,area,status,quiz_score,quiz_correct,quiz_total,quiz_answers_json,quiz_submitted_at,photo_key,photo_content_type,certificate_key,certificate_content_type,created_at FROM partner_applications WHERE status='APPLIED' ORDER BY created_at ASC").all();
   return json({applications:q.results||[]});
  }
  if(req.method==='POST'&&url.pathname==='/api/admin/partner-approve'){
   const b=await body(req),applicationId=String(b?.applicationId||'');
   if(!applicationId)return json({error:'Application ID जरूरी है।'},400);
   const a=await env.DB.prepare("SELECT id,name,phone,photo_key,certificate_key FROM partner_applications WHERE id=? AND status='APPLIED'").bind(applicationId).first();
   if(!a)return json({error:'Pending application नहीं मिली।'},404);
   if(!env.PARTNER_FILES||!a.photo_key||!a.certificate_key)return json({error:'Partner की Photo और Skill/Experience Certificate verify किए बिना approval नहीं हो सकता।'},409);
   const docs=await Promise.all([env.PARTNER_FILES.head(a.photo_key),env.PARTNER_FILES.head(a.certificate_key)]);if(docs.some(x=>!x))return json({error:'Partner Photo या Certificate private storage में नहीं मिला। Approval रोक दिया गया है।'},409);
   const existing=await env.DB.prepare("SELECT id FROM partners WHERE phone=?").bind(a.phone).first();
   if(existing)return json({error:'इस mobile number का Partner पहले से मौजूद है।'},409);
   const partnerId=id();
   await env.DB.batch([
    env.DB.prepare("INSERT INTO partners(id,application_id,name,phone,status,created_at) VALUES(?,?,?,?, 'ACTIVE',datetime('now'))").bind(partnerId,a.id,a.name,a.phone),
    env.DB.prepare("UPDATE partner_applications SET status='APPROVED',reviewed_at=datetime('now') WHERE id=? AND status='APPLIED'").bind(applicationId)
   ]);
   return json({ok:true,partnerId,name:a.name,phone:a.phone},201);
  }
  if(req.method==='POST'&&url.pathname==='/api/admin/assign-partner'){
   const b=await body(req),bookingId=String(b?.bookingId||''),partnerId=String(b?.partnerId||'');
   if(!bookingId||!partnerId)return json({error:'Booking ID और Partner जरूरी हैं।'},400);
   const [booking,partner]=await Promise.all([
    env.DB.prepare("SELECT id FROM bookings WHERE id=?").bind(bookingId).first(),
    env.DB.prepare("SELECT id FROM partners WHERE id=? AND status='ACTIVE'").bind(partnerId).first()
   ]);
   if(!booking)return json({error:'Booking नहीं मिली।'},404);
   if(!partner)return json({error:'Active Partner नहीं मिला।'},404);
   await env.DB.prepare("UPDATE bookings SET assigned_partner_id=?,status='ASSIGNED',updated_at=datetime('now') WHERE id=?").bind(partnerId,bookingId).run();
   return json({ok:true,bookingId,partnerId,status:'ASSIGNED'});
  }
  if(req.method==='POST'&&url.pathname==='/api/admin/partner-discount-access'){
    const b=await body(req),partnerId=String(b?.partnerId||''),allowed=b?.authorized===true;if(!partnerId)return json({error:'Partner ID जरूरी है।'},400);
    const changed=await env.DB.prepare("UPDATE partners SET discount_authorized=? WHERE id=? AND status='ACTIVE'").bind(allowed?1:0,partnerId).run();
    if(!changed.meta?.changes)return json({error:'Active partner नहीं मिला।'},404);return json({ok:true,authorized:allowed});
   }
   if(req.method==='GET'&&url.pathname==='/api/admin/partners'){
   const q=await env.DB.prepare("SELECT id,name,phone,status,discount_authorized FROM partners ORDER BY created_at DESC").all();
   return json({partners:q.results||[]});
  }
  if(req.method==='POST'&&url.pathname==='/api/admin/partner-pin'){
   const b=await body(req),pin=String(b?.pin||''),partnerId=String(b?.partnerId||'');
   if(!partnerId||!/^\d{6}$/.test(pin)||!env.PARTNER_PIN_SECRET)return json({error:'Partner ID, 6-digit PIN और PARTNER_PIN_SECRET जरूरी हैं।'},400);
   const p=await env.DB.prepare("SELECT id FROM partners WHERE id=? AND status='ACTIVE'").bind(partnerId).first();
   if(!p)return json({error:'Active Partner नहीं मिला। पहले Partner application approve करके partner record बनाएं।'},404);
   await env.DB.prepare("UPDATE partners SET pin_hash=? WHERE id=?").bind(await digest(env.PARTNER_PIN_SECRET+':'+pin),partnerId).run();
   return json({ok:true});
  }
  if(req.method==='GET'&&url.pathname==='/api/admin/booking-location'){
   const bookingId=String(url.searchParams.get('bookingId')||'').trim();
   if(!bookingId)return json({error:'Booking ID जरूरी है।'},400);
   const location=await env.DB.prepare("SELECT l.latitude,l.longitude,l.accuracy_m,l.recorded_at,p.name AS partner_name FROM partner_location_updates l JOIN partners p ON p.id=l.partner_id WHERE l.booking_id=? AND l.partner_id=(SELECT assigned_partner_id FROM bookings WHERE id=?) ORDER BY l.recorded_at DESC LIMIT 1").bind(bookingId,bookingId).first();
   return location?json({bookingId,...location}):json({error:'अभी इस Booking की location share नहीं हुई है।'},404);
  }
  if(req.method==='GET'&&url.pathname==='/api/admin/reviews'){
    const q=await env.DB.prepare("SELECT r.id,r.booking_id,r.stars,r.comment,r.created_at,b.customer_name,b.service,p.name AS partner_name FROM reviews r JOIN bookings b ON b.id=r.booking_id JOIN partners p ON p.id=r.partner_id ORDER BY r.created_at DESC LIMIT 300").all();
    const avg=await env.DB.prepare('SELECT ROUND(AVG(stars),1) average,COUNT(*) total FROM reviews').first();
    return json({reviews:q.results||[],average:avg?.average||0,total:avg?.total||0});
   }
   if(req.method==='GET'&&url.pathname==='/api/admin/bookings'){
   const q=await env.DB.prepare("SELECT b.id,b.customer_name,b.phone,b.service,b.area,b.address,b.details,b.status,b.assigned_partner_id,b.visit_fee_status,b.created_at,p.name AS partner_name,p.phone AS partner_phone FROM bookings b LEFT JOIN partners p ON p.id=b.assigned_partner_id ORDER BY b.created_at DESC LIMIT 200").all();
   const partners=await env.DB.prepare("SELECT id,name,phone FROM partners WHERE status='ACTIVE' ORDER BY name").all();
   return json({bookings:q.results||[],partners:partners.results||[]});
  }
  if(req.method==='POST'&&url.pathname==='/api/admin/project-update'){
   const b=await body(req);if(!b?.bookingId||!b.status)return json({error:'Booking ID और status जरूरी हैं।'},400);
   const found=await env.DB.prepare('SELECT id FROM bookings WHERE id=?').bind(b.bookingId).first();if(!found)return json({error:'Booking नहीं मिली।'},404);
   const uid=id();await env.DB.prepare("INSERT INTO project_updates(id,booking_id,status,note,visible_to_customer,created_at) VALUES(?,?,?,?,?,datetime('now'))").bind(uid,b.bookingId,String(b.status).slice(0,80),String(b.note||'').slice(0,1000),b.visible===false?0:1).run();
   return json({id:uid},201);
  }
  if(req.method==='POST'&&url.pathname==='/api/admin/quotation'){
   const b=await body(req),labour=Number(b?.labourPaise),material=Number(b?.materialPaise),tax=Number(b?.taxPaise??0),discountPercent=Number(b?.discountPercent??0);
    if(!b?.bookingId||![labour,material,tax].every(validPaise)||![0,5,10,15].includes(discountPercent))return json({error:'Booking ID, valid amounts और 0/5/10/15% discount जरूरी है।'},400);
    const found=await env.DB.prepare('SELECT id FROM bookings WHERE id=?').bind(b.bookingId).first();if(!found)return json({error:'Booking नहीं मिली।'},404);
    const v=await env.DB.prepare('SELECT COALESCE(MAX(version),0)+1 v FROM quotations WHERE booking_id=?').bind(b.bookingId).first(),gross=labour+material+tax;if(!Number.isSafeInteger(gross))return json({error:'Amount सीमा से बाहर है۔'},400);const discount=Math.round(gross*discountPercent/100),total=gross-discount,qid=id();
   await env.DB.prepare("INSERT INTO quotations(id,booking_id,version,labour_amount_paise,material_amount_paise,tax_amount_paise,discount_paise,total_amount_paise,terms,status,created_at) VALUES(?,?,?,?,?,?,?,?,?, 'SENT',datetime('now'))").bind(qid,b.bookingId,v.v,labour,material,tax,discount,total,String(b.terms||'')).run();
   return json({id:qid,version:v.v,totalPaise:total},201);
  }
  if(req.method==='POST'&&url.pathname==='/api/admin/invoice'){
   const b=await body(req),sub=Number(b?.subtotalPaise),tax=Number(b?.taxPaise??0);
   if(!b?.bookingId||!validPaise(sub)||!validPaise(tax)||!Number.isSafeInteger(sub+tax))return json({error:'Booking ID और valid non-negative whole-paise amounts जरूरी हैं।'},400);
   const found=await env.DB.prepare('SELECT id FROM bookings WHERE id=?').bind(b.bookingId).first();if(!found)return json({error:'Booking नहीं मिली।'},404);
   const iid=id(),num='LGM-INV-'+Date.now();
   await env.DB.prepare("INSERT INTO invoices(id,booking_id,invoice_number,subtotal_paise,tax_paise,total_paise,status,issued_at) VALUES(?,?,?,?,?,?,'ISSUED',datetime('now'))").bind(iid,b.bookingId,num,sub,tax,sub+tax).run();
   return json({id:iid,invoiceNumber:num,totalPaise:sub+tax},201);
  }
  return json({error:'Admin API route not found'},404);
 }

 return json({error:'API route not found'},404)
}

async function razorpaySignature(secret,message){
 const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 return [...new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(message)))].map(x=>x.toString(16).padStart(2,'0')).join('');
}
async function createRazorpayPaymentLink(req,env){
 if(!env.RAZORPAY_KEY_ID||!env.RAZORPAY_KEY_SECRET)return json({error:'Razorpay secrets configured नहीं हैं। Cloudflare Worker Secrets में RAZORPAY_KEY_ID और RAZORPAY_KEY_SECRET जोड़ें।'},503);
 const b=await body(req),bookingId=String(b?.bookingId||'').trim(),purpose=String(b?.purpose||'');
 if(!bookingId||!['VISIT_FEE','PROJECT_ADVANCE','PROJECT_MILESTONE','PROJECT_FINAL'].includes(purpose))return json({error:'Booking ID और valid payment stage जरूरी हैं।'},400);
 const booking=await env.DB.prepare('SELECT id,customer_name,phone,status,visit_fee_status,advance_paid_paise,milestone_paid_paise,final_paid_paise FROM bookings WHERE id=?').bind(bookingId).first();
 if(!booking)return json({error:'Booking नहीं मिली।'},404);
 let amount=0,description='';
 if(purpose==='VISIT_FEE'){
  if(booking.visit_fee_status==='PAID')return json({error:'₹99 site visit fee पहले ही paid है।'},409);
  amount=9900;description='LGM Interior site visit fee';
 }else{
  const quote=await env.DB.prepare("SELECT total_amount_paise FROM quotations WHERE booking_id=? AND status='APPROVED' ORDER BY version DESC LIMIT 1").bind(bookingId).first();
  if(!quote||!validPaise(Number(quote.total_amount_paise))||Number(quote.total_amount_paise)<=0)return json({error:'पहले Customer से quotation approve करवाएँ।'},409);
  const total=Number(quote.total_amount_paise),advance=Number(booking.advance_paid_paise||0),milestone=Number(booking.milestone_paid_paise||0),finalPaid=Number(booking.final_paid_paise||0);
  if(purpose==='PROJECT_ADVANCE'){
   if(booking.status!=='WORK_STARTED')return json({error:'35% advance केवल work started होने के बाद बनाया जा सकता है।'},409);
   amount=Math.round(total*0.35)-advance;description='LGM Interior project advance (35%)';
  }else if(purpose==='PROJECT_MILESTONE'){
   if(!['WORK_50_PERCENT','WORK_PAUSED','WORK_RESUMED','WORK_COMPLETED'].includes(booking.status))return json({error:'45% milestone payment के लिए पहले 50% work completion update जरूरी है।'},409);
   if(advance<Math.round(total*0.35))return json({error:'पहले 35% advance payment complete होना चाहिए।'},409);
   amount=Math.round(total*0.45)-milestone;description='LGM Interior project milestone (45%)';
  }else{
   if(booking.status!=='WORK_COMPLETED')return json({error:'Final payment link केवल work completed update के बाद बनाया जा सकता है।'},409);
   if(advance<Math.round(total*0.35)||milestone<Math.round(total*0.45))return json({error:'Final payment से पहले 35% advance और 45% milestone complete होना चाहिए।'},409);
   amount=total-advance-milestone-finalPaid;description='LGM Interior project final balance';
  }
 }
 if(!validPaise(amount)||amount<100)return json({error:'इस stage के लिए कोई payment due नहीं है या amount invalid है।'},409);
 const pending=await env.DB.prepare("SELECT id FROM payments WHERE booking_id=? AND purpose=? AND status='CREATED' LIMIT 1").bind(bookingId,purpose).first();
 if(pending)return json({error:'इस payment stage का pending payment link पहले से मौजूद है।'},409);
 const paymentId=id();
 const response=await fetch('https://api.razorpay.com/v1/payment_links',{method:'POST',headers:{authorization:'Basic '+btoa(env.RAZORPAY_KEY_ID+':'+env.RAZORPAY_KEY_SECRET),'content-type':'application/json'},body:JSON.stringify({amount,currency:'INR',accept_partial:false,reference_id:paymentId.slice(0,40),description,customer:{name:booking.customer_name,contact:booking.phone},notify:{sms:false,email:false},reminder_enable:false,notes:{booking_id:bookingId,purpose}})});
 const link=await response.json().catch(()=>({}));
 if(!response.ok||!link.id||!link.short_url)return json({error:'Razorpay payment link create नहीं हुआ।',providerCode:link.error?.code||'PROVIDER_ERROR'},502);
 await env.DB.prepare("INSERT INTO payments(id,booking_id,purpose,amount_paise,provider,provider_order_id,status,created_at) VALUES(?,?,?,?,?,?,'CREATED',datetime('now'))").bind(paymentId,bookingId,purpose,amount,'RAZORPAY',link.id).run();
 return json({ok:true,paymentId,paymentLinkId:link.id,shortUrl:link.short_url,amountPaise:amount,currency:'INR'},201);
}
async function razorpayWebhook(req,env){
 if(!env.RAZORPAY_WEBHOOK_SECRET)return json({error:'Razorpay webhook secret configured नहीं है।'},503);
 const raw=await req.text(),signature=req.headers.get('x-razorpay-signature')||'';
 const expected=await razorpaySignature(env.RAZORPAY_WEBHOOK_SECRET,raw);
 if(!safeEqual(signature,expected))return json({error:'Invalid Razorpay webhook signature'},401);
 let event;try{event=JSON.parse(raw)}catch{return json({error:'Invalid webhook JSON'},400)}
 const eventId=String(req.headers.get('x-razorpay-event-id')||event?.id||''),eventType=String(event?.event||'');
 if(!eventId)return json({error:'Webhook event ID missing'},400);
 const inserted=await env.DB.prepare("INSERT OR IGNORE INTO payment_webhook_events(provider_event_id,provider,event_type,created_at) VALUES(?,'RAZORPAY',?,datetime('now'))").bind(eventId,eventType).run();
 if(!inserted.meta?.changes){
  const previous=await env.DB.prepare('SELECT processing_status FROM payment_webhook_events WHERE provider_event_id=?').bind(eventId).first();
  if(previous?.processing_status==='PROCESSED')return json({received:true,duplicate:true});
  if(previous?.processing_status==='FAILED')return json({error:'This webhook event was already rejected after validation.'},409);
  // RECEIVED means a prior attempt may have stopped mid-processing; retry safely.
 }
 if(eventType!=='payment_link.paid'){
  await env.DB.prepare("UPDATE payment_webhook_events SET processing_status='PROCESSED',processed_at=datetime('now') WHERE provider_event_id=?").bind(eventId).run();
  return json({received:true,ignored:true});
 }
 const entity=event.payload?.payment_link?.entity,payment=event.payload?.payment?.entity,linkId=String(entity?.id||'');
 const pay=linkId?await env.DB.prepare("SELECT id,booking_id,purpose,amount_paise FROM payments WHERE provider='RAZORPAY' AND provider_order_id=? AND status='CREATED'").bind(linkId).first():null;
 if(!pay||String(entity?.status||'').toLowerCase()!=='paid'||Number(entity?.amount_paid)!==Number(pay.amount_paise)||String(entity?.currency||'')!=='INR'){
  await env.DB.prepare("UPDATE payment_webhook_events SET processing_status='FAILED',processed_at=datetime('now') WHERE provider_event_id=?").bind(eventId).run();
  return json({error:'Payment link amount, currency or status does not match the stored payment'},409);
 }
 const statements=[env.DB.prepare("UPDATE payments SET status='PAID',provider_payment_id=?,paid_at=datetime('now') WHERE id=? AND status='CREATED'").bind(String(payment?.id||''),pay.id)];
 const applyOnce=" AND EXISTS (SELECT 1 FROM payments WHERE id=? AND status='PAID' AND settlement_applied_at IS NULL)";
 if(pay.purpose==='VISIT_FEE')statements.push(env.DB.prepare("UPDATE bookings SET visit_fee_status='PAID',updated_at=datetime('now') WHERE id=?"+applyOnce).bind(pay.booking_id,pay.id));
 if(pay.purpose==='PROJECT_ADVANCE')statements.push(env.DB.prepare("UPDATE bookings SET advance_paid_paise=advance_paid_paise+?,updated_at=datetime('now') WHERE id=?"+applyOnce).bind(pay.amount_paise,pay.booking_id,pay.id));
 if(pay.purpose==='PROJECT_MILESTONE')statements.push(env.DB.prepare("UPDATE bookings SET milestone_paid_paise=milestone_paid_paise+?,updated_at=datetime('now') WHERE id=?"+applyOnce).bind(pay.amount_paise,pay.booking_id,pay.id));
 if(pay.purpose==='PROJECT_FINAL')statements.push(env.DB.prepare("UPDATE bookings SET final_paid_paise=final_paid_paise+?,updated_at=datetime('now') WHERE id=?"+applyOnce).bind(pay.amount_paise,pay.booking_id,pay.id));
 statements.push(env.DB.prepare("UPDATE payments SET settlement_applied_at=datetime('now') WHERE id=? AND settlement_applied_at IS NULL").bind(pay.id));
 statements.push(env.DB.prepare("UPDATE payment_webhook_events SET processing_status='PROCESSED',processed_at=datetime('now') WHERE provider_event_id=?").bind(eventId));
 await env.DB.batch(statements);
 return json({received:true});
}
