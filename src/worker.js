const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const id = (prefix="LGM") => `${prefix}-${Date.now().toString(36).toUpperCase()}-${crypto.randomUUID().slice(0,8).toUpperCase()}`;
const json = (data,status=200) => new Response(JSON.stringify(data),{status,headers:JSON_HEADERS});
const text = (message,status=400) => json({error:message},status);
const validPhone = value => /^[6-9]\d{9}$/.test(String(value||""));
const clean = (value,max=500) => String(value??"").trim().slice(0,max);
async function readJson(req){try{return await req.json()}catch{return null}}
let accessKeysCache;
async function accessClaims(request,env){
  const domain=String(env.CF_ACCESS_TEAM_DOMAIN||"").replace(/^https?:\/\//,"").replace(/\/$/,"");
  const audience=String(env.CF_ACCESS_AUD||"");
  const token=request.headers.get("cf-access-jwt-assertion");
  if(!domain||!audience||!token) return null;
  try{
    const [head,payload,signature]=token.split(".");
    if(!head||!payload||!signature)return null;
    const decode=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"=")),c=>c.charCodeAt(0));
    const header=JSON.parse(new TextDecoder().decode(decode(head)));
    const claims=JSON.parse(new TextDecoder().decode(decode(payload)));
    if(claims.iss!==`https://${domain}`||!Array.isArray(claims.aud)||!claims.aud.includes(audience)||claims.exp*1000<Date.now()||(claims.nbf&&claims.nbf*1000>Date.now()+60000))return null;
    if(!accessKeysCache||accessKeysCache.exp<Date.now()){
      const response=await fetch(`https://${domain}/cdn-cgi/access/certs`);
      if(!response.ok)return null;
      const body=await response.json();
      accessKeysCache={keys:body.keys||[],exp:Date.now()+300000};
    }
    const jwk=accessKeysCache.keys.find(k=>k.kid===header.kid);
    if(!jwk||header.alg!=="RS256")return null;
    const key=await crypto.subtle.importKey("jwk",jwk,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
    const valid=await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,decode(signature),new TextEncoder().encode(head+"."+payload));
    return valid?claims:null;
  }catch{return null}
}
async function requireAdmin(req,env){
  const claims=await accessClaims(req,env);
  if(!claims)return {response:text("Admin access denied. Configure Cloudflare Access and its audience/domain secrets.",401)};
  const email=clean(claims.email,254).toLowerCase();
  const allow=(env.ADMIN_EMAILS||"").split(",").map(x=>x.trim().toLowerCase()).filter(Boolean);
  if(!email||!allow.includes(email))return {response:text("This account is not an authorized LGM administrator.",403)};
  return {email};
}
async function audit(db,actor,action,type,entity,details=""){
  await db.prepare("INSERT INTO audit_log(actor,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,datetime('now'))").bind(actor,action,type,entity,clean(details,2000)).run();
}
export default {
 async fetch(request,env){
  const url=new URL(request.url);
  if(!url.pathname.startsWith("/api/"))return env.ASSETS.fetch(request);
  if(request.method==="OPTIONS")return new Response(null,{status:204,headers:{"access-control-allow-origin":url.origin,"access-control-allow-methods":"GET,POST,PATCH,OPTIONS","access-control-allow-headers":"content-type,cf-access-jwt-assertion,x-razorpay-signature","vary":"Origin"}});
  if(!env.DB)return text("Database binding DB is not configured. Add the real D1 database ID and apply migrations.",503);
  try{return await api(request,env,url)}catch(error){return json({error:"Request could not be completed",detail:env.ENVIRONMENT==="development"?String(error):undefined},500)}
 }
};
async function api(req,env,url){
 const {pathname}=url, method=req.method, db=env.DB;
 if(method==="POST"&&pathname==="/api/bookings"){
  const b=await readJson(req);
  if(!b||clean(b.customerName,100).length<2||!validPhone(b.phone)||!clean(b.service,120)||!clean(b.area,120)||!clean(b.address,500))return text("Name, valid mobile, service, area and address are required.");
  const bookingId=id("LGM");
  await db.prepare("INSERT INTO bookings(id,customer_name,phone,service,area,address,details,status,created_at) VALUES(?,?,?,?,?,?,?,'NEW_BOOKING',datetime('now'))").bind(bookingId,clean(b.customerName,100),String(b.phone),clean(b.service,120),clean(b.area,120),clean(b.address,500),clean(b.details,1500)).run();
  await db.prepare("INSERT INTO booking_status_history(id,booking_id,new_status,changed_by_role,note,created_at) VALUES(?,?,?,'SYSTEM','Booking submitted',datetime('now'))").bind(id("HIS"),bookingId,"NEW_BOOKING").run();
  return json({id:bookingId,status:"NEW_BOOKING",message:"Booking request received. LGM team will contact you."},201);
 }
 if(method==="POST"&&pathname==="/api/partners/apply"){
  const b=await readJson(req);
  const email=clean(b?.email,254).toLowerCase();
  if(!b||clean(b.name,100).length<2||!validPhone(b.phone)||!/^\S+@\S+\.\S+$/.test(email)||!clean(b.skill,100)||!clean(b.area,120))return text("Name, valid mobile, valid email, skill and work area are required.");
  const applicationId=id("LGM-P");
  await db.prepare("INSERT INTO partner_applications(id,name,phone,experience,skill,area,email,status,created_at) VALUES(?,?,?,?,?,?,?,'APPLIED',datetime('now'))").bind(applicationId,clean(b.name,100),String(b.phone),Math.max(0,Math.min(60,Number(b.experience)||0)),clean(b.skill,100),clean(b.area,120),email).run();
  return json({id:applicationId,status:"APPLIED",message:"Application received. Interview is next; joining fee is due only after interview pass and admin approval."},201);
 }
 if(method==="POST"&&pathname==="/api/payments/razorpay/webhook")return razorpayWebhook(req,env);
 if(pathname.startsWith("/api/partner/")){
  const claims=await accessClaims(req,env);
  if(!claims?.email)return text("Partner login required. Sign in through the configured Cloudflare Access policy.",401);
  const email=clean(claims.email,254).toLowerCase();
  const partner=await db.prepare("SELECT id,name,status FROM partners WHERE lower(email)=?").bind(email).first();
  if(!partner)return text("No LGM partner account is linked to this verified email.",403);
  if(partner.status!=="ACTIVE")return text("Partner account is not active. Confirm interview approval and joining fee payment.",403);
  if(method==="GET"&&pathname==="/api/partner/bookings"){
   const rows=await db.prepare("SELECT id,service,area,status,created_at FROM bookings WHERE assigned_partner_id=? ORDER BY created_at DESC LIMIT 100").bind(partner.id).all();
   return json({bookings:rows.results});
  }
  if(method==="PATCH"&&pathname.startsWith("/api/partner/bookings/")){
   const bookingId=decodeURIComponent(pathname.split("/").pop()),b=await readJson(req);
   const allowed=["WORK_ACCEPTED","EN_ROUTE","ARRIVED","WORK_STARTED","WORK_PAUSED","WORK_RESUMED","WORK_COMPLETED"];
   if(!b||!allowed.includes(b.status))return text("Invalid partner job status.");
   const booking=await db.prepare("SELECT status FROM bookings WHERE id=? AND assigned_partner_id=?").bind(bookingId,partner.id).first();
   if(!booking)return text("This booking is not assigned to your partner account.",403);
   await db.prepare("UPDATE bookings SET status=?,updated_at=datetime('now') WHERE id=?").bind(b.status,bookingId).run();
   await db.prepare("INSERT INTO booking_status_history(id,booking_id,old_status,new_status,changed_by_role,changed_by_id,note,created_at) VALUES(?,?,?,?,'PARTNER',?,?,datetime('now'))").bind(id("HIS"),bookingId,booking.status,b.status,partner.id,clean(b.note,500)).run();
   return json({bookingId,status:b.status});
  }
  if(method==="POST"&&pathname.startsWith("/api/partner/bookings/")&&pathname.endsWith("/location")){
   const bookingId=decodeURIComponent(pathname.split("/")[4]),b=await readJson(req);
   const booking=await db.prepare("SELECT id FROM bookings WHERE id=? AND assigned_partner_id=?").bind(bookingId,partner.id).first();
   if(!booking)return text("This booking is not assigned to your partner account.",403);
   const lat=Number(b?.latitude),lng=Number(b?.longitude),accuracy=b?.accuracyM==null?null:Number(b.accuracyM);
   if(!Number.isFinite(lat)||lat< -90||lat>90||!Number.isFinite(lng)||lng< -180||lng>180||(accuracy!==null&&(!Number.isFinite(accuracy)||accuracy<0||accuracy>10000)))return text("Valid GPS coordinates and accuracy are required.");
   await db.prepare("INSERT INTO partner_location_updates(booking_id,partner_id,latitude,longitude,accuracy_m,recorded_at) VALUES(?,?,?,?,?,datetime('now'))").bind(bookingId,partner.id,lat,lng,accuracy).run();
   return json({recorded:true,bookingId});
  }
  return text("Partner API route not found.",404);
 }
 if(pathname.startsWith("/api/admin/")){
  const auth=await requireAdmin(req,env);if(auth.response)return auth.response;
  const actor=auth.email;
  if(method==="GET"&&pathname==="/api/admin/summary"){
   const q=await db.batch([
    db.prepare("SELECT COUNT(*) n FROM bookings"),
    db.prepare("SELECT COUNT(*) n FROM bookings WHERE status NOT IN ('COMPLETED','CANCELLED')"),
    db.prepare("SELECT COUNT(*) n FROM partner_applications"),
    db.prepare("SELECT COUNT(*) n FROM partner_applications WHERE status='APPROVED'"),
    db.prepare("SELECT COUNT(*) n FROM quotations"),
    db.prepare("SELECT COUNT(*) n FROM payments WHERE status='CAPTURED'")
   ]);
   return json({totalBookings:q[0].results[0].n,activeBookings:q[1].results[0].n,partnerApplications:q[2].results[0].n,approvedPartners:q[3].results[0].n,quotations:q[4].results[0].n,capturedPayments:q[5].results[0].n});
  }
  if(method==="GET"&&pathname==="/api/admin/bookings"){
   const rows=await db.prepare("SELECT id,customer_name,phone,service,area,status,visit_fee_status,created_at FROM bookings ORDER BY created_at DESC LIMIT 200").all();
   return json({bookings:rows.results});
  }
  if(method==="PATCH"&&pathname.startsWith("/api/admin/bookings/")){
   const bookingId=decodeURIComponent(pathname.split("/").pop()),b=await readJson(req);
   const allowed=["NEW_BOOKING","VISIT_FEE_PENDING","VISIT_SCHEDULED","VISIT_COMPLETED","QUOTATION_SENT","IN_PROGRESS","MILESTONE_DUE","COMPLETED","CANCELLED"];
   if(!b||!allowed.includes(b.status))return text("Invalid booking status.");
   const old=await db.prepare("SELECT status FROM bookings WHERE id=?").bind(bookingId).first();if(!old)return text("Booking not found.",404);
   await db.prepare("UPDATE bookings SET status=?,updated_at=datetime('now') WHERE id=?").bind(b.status,bookingId).run();
   await db.prepare("INSERT INTO booking_status_history(id,booking_id,old_status,new_status,changed_by_role,changed_by_id,note,created_at) VALUES(?,?,?,?,'ADMIN',?,?,datetime('now'))").bind(id("HIS"),bookingId,old.status,b.status,actor,clean(b.note,500)).run();
   await audit(db,actor,"BOOKING_STATUS_CHANGED","booking",bookingId,b.status);
   return json({id:bookingId,status:b.status});
  }
  if(method==="POST"&&pathname.startsWith("/api/admin/bookings/")&&pathname.endsWith("/assign-partner")){
   const bookingId=decodeURIComponent(pathname.split("/")[4]),b=await readJson(req),partnerId=clean(b?.partnerId,100);
   const booking=await db.prepare("SELECT id,status FROM bookings WHERE id=?").bind(bookingId).first();
   const partner=await db.prepare("SELECT id,status FROM partners WHERE id=?").bind(partnerId).first();
   if(!booking)return text("Booking not found.",404);
   if(!partner||partner.status!=="ACTIVE")return text("Only an active, fee-paid partner can be assigned.",409);
   await db.prepare("UPDATE bookings SET assigned_partner_id=?,updated_at=datetime('now') WHERE id=?").bind(partnerId,bookingId).run();
   await db.prepare("INSERT INTO booking_status_history(id,booking_id,old_status,new_status,changed_by_role,changed_by_id,note,created_at) VALUES(?,?,? ,?,'ADMIN',?,'Partner assigned',datetime('now'))").bind(id("HIS"),bookingId,booking.status,booking.status,actor).run();
   await audit(db,actor,"PARTNER_ASSIGNED","booking",bookingId,partnerId);
   return json({bookingId,partnerId,assigned:true});
  }
  if(method==="GET"&&pathname.startsWith("/api/admin/bookings/")&&pathname.endsWith("/location")){
   const bookingId=decodeURIComponent(pathname.split("/")[4]);
   const loc=await db.prepare("SELECT l.latitude,l.longitude,l.accuracy_m,l.recorded_at,p.name AS partner_name FROM partner_location_updates l JOIN partners p ON p.id=l.partner_id WHERE l.booking_id=? ORDER BY l.recorded_at DESC LIMIT 1").bind(bookingId).first();
   return loc?json(loc):text("No partner location has been shared for this booking yet.",404);
  }
  if(method==="GET"&&pathname==="/api/admin/partners"){
   const rows=await db.prepare("SELECT id,name,phone,experience,skill,area,status,joining_fee_status,created_at FROM partner_applications ORDER BY created_at DESC LIMIT 200").all();
   return json({applications:rows.results});
  }
  if(method==="POST"&&pathname.startsWith("/api/admin/partners/")&&pathname.endsWith("/interview")){
   const appId=decodeURIComponent(pathname.split("/")[4]),b=await readJson(req);
   const allowed=["PENDING","SCHEDULED","PASSED","FAILED","RESCHEDULED"];
   if(!b||!allowed.includes(b.status))return text("Invalid interview status.");
   const exists=await db.prepare("SELECT id FROM partner_applications WHERE id=?").bind(appId).first();if(!exists)return text("Partner application not found.",404);
   const interviewId=id("INT");
   await db.prepare("INSERT INTO partner_interviews(id,application_id,scheduled_at,interview_status,notes,reviewed_by,created_at,updated_at) VALUES(?,?,?,?,?,?,datetime('now'),datetime('now'))").bind(interviewId,appId,b.scheduledAt||null,b.status,clean(b.notes,1500),actor).run();
   await db.prepare("UPDATE partner_applications SET status=?,interview_notes=?,reviewed_at=datetime('now') WHERE id=?").bind(b.status==="PASSED"?"INTERVIEW_PASSED":b.status==="FAILED"?"INTERVIEW_FAILED":"INTERVIEW_PENDING",clean(b.notes,1500),appId).run();
   await audit(db,actor,"PARTNER_INTERVIEW_RECORDED","partner_application",appId,b.status);
   return json({id:interviewId,status:b.status},201);
  }
  if(method==="PATCH"&&pathname.startsWith("/api/admin/partners/")&&pathname.endsWith("/approve")){
   const appId=decodeURIComponent(pathname.split("/")[4]);
   const app=await db.prepare("SELECT * FROM partner_applications WHERE id=?").bind(appId).first();if(!app)return text("Partner application not found.",404);
   const interview=await db.prepare("SELECT interview_status FROM partner_interviews WHERE application_id=? ORDER BY created_at DESC LIMIT 1").bind(appId).first();
   if(!interview||interview.interview_status!=="PASSED")return text("Partner can be approved only after a PASSED interview.",409);
   const partnerId=id("LGM-PT");
   await db.batch([
    db.prepare("UPDATE partner_applications SET status='APPROVED',joining_fee_status='DUE',reviewed_at=datetime('now') WHERE id=?").bind(appId),
    db.prepare("INSERT INTO partners(id,application_id,name,phone,status,email,created_at) VALUES(?,?,?,?,'PENDING_FEE',?,datetime('now'))").bind(partnerId,appId,app.name,app.phone,app.email)
   ]);
   await audit(db,actor,"PARTNER_APPROVED_JOINING_FEE_DUE","partner_application",appId,partnerId);
   return json({applicationId:appId,partnerId,status:"APPROVED",joiningFeePaise:199900});
  }
  if(method==="POST"&&pathname==="/api/admin/quotations"){
   const b=await readJson(req);
   if(!b||!b.bookingId||!Array.isArray(b.items)||!b.items.length||b.items.length>100)return text("Booking ID and 1–100 quotation items are required.");
   const booking=await db.prepare("SELECT id FROM bookings WHERE id=?").bind(clean(b.bookingId,100)).first();if(!booking)return text("Booking not found.",404);
   let labour=0,materials=0,tax=0;const items=[];
   for(const item of b.items){
    const desc=clean(item.description,200),qty=Number(item.quantity),rate=Math.round(Number(item.unitRateRupees)*100),kind=item.kind==="MATERIAL"?"MATERIAL":"LABOUR";
    if(!desc||!Number.isFinite(qty)||qty<=0||qty>100000||!Number.isSafeInteger(rate)||rate<0)return text("Invalid quotation item.");
    const amount=Math.round(qty*rate);if(!Number.isSafeInteger(amount))return text("Quotation amount is too large.");
    if(kind==="MATERIAL")materials+=amount;else labour+=amount;
    items.push({id:id("QIT"),description:desc,quantity:qty,unit:clean(item.unit||"item",20),rate,amount,kind});
   }
   tax=Math.max(0,Math.round(Number(b.taxRupees||0)*100));const total=labour+materials+tax;
   if(!Number.isSafeInteger(total)||total<=0)return text("Quotation total must be greater than zero.");
   const quoteId=id("LGM-Q");
   await db.prepare("INSERT INTO quotations(id,booking_id,version,labour_amount_paise,material_amount_paise,tax_amount_paise,total_amount_paise,terms,status,created_at) VALUES(?,?,COALESCE((SELECT MAX(version)+1 FROM quotations WHERE booking_id=?),1),?,?,?,?,?,'DRAFT',datetime('now'))").bind(quoteId,b.bookingId,b.bookingId,labour,materials,tax,total,clean(b.terms,3000)).run();
   for(let i=0;i<items.length;i++){const x=items[i];await db.prepare("INSERT INTO quotation_items(id,quotation_id,description,quantity,unit,unit_rate_paise,amount_paise,sort_order) VALUES(?,?,?,?,?,?,?,?)").bind(x.id,quoteId,x.description,x.quantity,x.unit,x.rate,x.amount,i).run()}
   await audit(db,actor,"QUOTATION_CREATED","quotation",quoteId);
   return json({id:quoteId,bookingId:b.bookingId,labourRupees:labour/100,materialRupees:materials/100,taxRupees:tax/100,totalRupees:total/100,status:"DRAFT",items:items.map(x=>({description:x.description,quantity:x.quantity,unit:x.unit,unitRateRupees:x.rate/100,amountRupees:x.amount/100,kind:x.kind}))},201);
  }
  if(method==="POST"&&pathname.startsWith("/api/admin/quotations/")&&pathname.endsWith("/send")){
   const quoteId=decodeURIComponent(pathname.split("/")[4]);
   const q=await db.prepare("SELECT id,booking_id,status FROM quotations WHERE id=?").bind(quoteId).first();if(!q)return text("Quotation not found.",404);
   if(q.status!=="DRAFT")return text("Only draft quotations can be sent.",409);
   await db.prepare("UPDATE quotations SET status='SENT' WHERE id=?").bind(quoteId).run();
   await db.prepare("UPDATE bookings SET status='QUOTATION_SENT',updated_at=datetime('now') WHERE id=?").bind(q.booking_id).run();
   await audit(db,actor,"QUOTATION_SENT","quotation",quoteId);
   return json({id:quoteId,status:"SENT",customerApproval:"PENDING"});
  }
  if(method==="POST"&&pathname==="/api/admin/payments/create-order")return createRazorpayOrder(req,env,actor);
  return text("Admin API route not found.",404);
 }
 if(method==="GET"&&pathname.startsWith("/api/bookings/")){
  const bookingId=decodeURIComponent(pathname.split("/").pop());
  const row=await db.prepare("SELECT id,service,area,status,created_at FROM bookings WHERE id=?").bind(bookingId).first();
  return row?json(row):text("Booking not found.",404);
 }
 return text("API route not found.",404);
}
async function createRazorpayOrder(req,env,actor){
 if(!env.RAZORPAY_KEY_ID||!env.RAZORPAY_KEY_SECRET)return text("Razorpay is not configured. Add RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET as Worker secrets.",503);
 const b=await readJson(req),purpose=clean(b?.purpose,40),rawId=clean(b?.bookingId||b?.applicationId,100);
 let bookingId=rawId;
 if(purpose==="PARTNER_JOINING"){const app=await env.DB.prepare("SELECT id,status,joining_fee_status FROM partner_applications WHERE id=?").bind(rawId).first();if(!app||app.status!=="APPROVED"||app.joining_fee_status!=="DUE")return text("Partner joining fee is available only after interview pass and admin approval.",409);bookingId=null;}
 else if(!bookingId)return text("Booking ID is required for project/site-visit payments.");
 if(purpose!=="PARTNER_JOINING"){
  const booking=await env.DB.prepare("SELECT id,visit_fee_status FROM bookings WHERE id=?").bind(bookingId).first();
  if(!booking)return text("Booking not found.",404);
  if(purpose==="VISIT_FEE"&&booking.visit_fee_status==="PAID")return text("The ₹99 site visit fee is already paid.",409);
 }
 const fixed={VISIT_FEE:9900,PARTNER_JOINING:199900};
 let amount=fixed[purpose];
 if(!amount&&["PROJECT_ADVANCE","PROJECT_MILESTONE","PROJECT_FINAL"].includes(purpose))amount=Math.round(Number(b?.amountRupees)*100);
 if(!amount||!Number.isSafeInteger(amount)||amount<100||amount>500000000)return text("Invalid payment purpose or amount.");
 const receipt=id("PAY").slice(0,40);
 const response=await fetch("https://api.razorpay.com/v1/orders",{method:"POST",headers:{authorization:"Basic "+btoa(env.RAZORPAY_KEY_ID+":"+env.RAZORPAY_KEY_SECRET),"content-type":"application/json"},body:JSON.stringify({amount,currency:"INR",receipt,notes:{purpose,booking_id:bookingId}})});
 const order=await response.json();if(!response.ok)return json({error:"Razorpay order creation failed",providerCode:order.error?.code||"PROVIDER_ERROR"},502);
 const paymentId=id("LGM-PAY");
 await env.DB.prepare("INSERT INTO payments(id,booking_id,partner_application_id,purpose,amount_paise,provider,provider_order_id,status,created_at) VALUES(?,?,?,?,?,?,?,'CREATED',datetime('now'))").bind(paymentId,bookingId,purpose==="PARTNER_JOINING"?rawId:null,purpose,amount,"RAZORPAY",order.id).run();
 await audit(env.DB,actor,"PAYMENT_ORDER_CREATED","payment",paymentId,purpose);
 return json({paymentId,orderId:order.id,amount:order.amount,currency:order.currency,keyId:env.RAZORPAY_KEY_ID},201);
}
async function razorpayWebhook(req,env){
 if(!env.RAZORPAY_WEBHOOK_SECRET)return text("Razorpay webhook secret is not configured.",503);
 const raw=await req.text(),signature=req.headers.get("x-razorpay-signature")||"";
 const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(env.RAZORPAY_WEBHOOK_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 const digest=await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(raw));
 const expected=[...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,"0")).join("");
 if(signature.length!==expected.length||![...signature].reduce((ok,c,i)=>ok&&(c===expected[i]),true))return text("Invalid webhook signature.",401);
 const event=JSON.parse(raw),eventId=clean(event.id,200),eventType=clean(event.event,100);
 if(!eventId)return text("Webhook event ID missing.");
 const inserted=await env.DB.prepare("INSERT OR IGNORE INTO payment_webhook_events(provider_event_id,provider,event_type,created_at) VALUES(?,'RAZORPAY',?,datetime('now'))").bind(eventId,eventType).run();
 if(!inserted.meta?.changes)return json({received:true,duplicate:true});
 if(eventType==="payment.captured"){
  const payment=event.payload?.payment?.entity,order=event.payload?.order?.entity;
  const orderId=payment?.order_id||order?.id,paymentRef=payment?.id||null;
  if(orderId){
   const pay=await env.DB.prepare("SELECT id,booking_id,partner_application_id,purpose,amount_paise FROM payments WHERE provider='RAZORPAY' AND provider_order_id=?").bind(orderId).first();
   if(!pay||Number(payment?.amount)!==Number(pay.amount_paise)||payment?.currency!=="INR"||payment?.status!=="captured"){await env.DB.prepare("UPDATE payment_webhook_events SET processing_status='FAILED',processed_at=datetime('now') WHERE provider_event_id=?").bind(eventId).run();return text("Payment amount, currency or capture status does not match the stored order.",409);}
   await env.DB.prepare("UPDATE payments SET status='CAPTURED',provider_payment_id=?,paid_at=datetime('now') WHERE provider='RAZORPAY' AND provider_order_id=?").bind(paymentRef,orderId).run();
   if(pay.purpose==="VISIT_FEE"&&pay.booking_id){await env.DB.prepare("UPDATE bookings SET visit_fee_status='PAID',updated_at=datetime('now') WHERE id=?").bind(pay.booking_id).run();}
   if(pay.booking_id&&pay.purpose==="PROJECT_ADVANCE"){await env.DB.prepare("UPDATE bookings SET advance_paid_paise=advance_paid_paise+?,updated_at=datetime('now') WHERE id=?").bind(pay.amount_paise,pay.booking_id).run();}
   if(pay.booking_id&&pay.purpose==="PROJECT_MILESTONE"){await env.DB.prepare("UPDATE bookings SET milestone_paid_paise=milestone_paid_paise+?,updated_at=datetime('now') WHERE id=?").bind(pay.amount_paise,pay.booking_id).run();}
   if(pay.booking_id&&pay.purpose==="PROJECT_FINAL"){await env.DB.prepare("UPDATE bookings SET final_paid_paise=final_paid_paise+?,updated_at=datetime('now') WHERE id=?").bind(pay.amount_paise,pay.booking_id).run();}
   if(pay.purpose==="PARTNER_JOINING"&&pay.partner_application_id){const appId=pay.partner_application_id;await env.DB.batch([env.DB.prepare("UPDATE partner_applications SET joining_fee_status='PAID' WHERE id=?").bind(appId),env.DB.prepare("UPDATE partners SET status='ACTIVE' WHERE application_id=?").bind(appId)]);}
   await env.DB.prepare("UPDATE payment_webhook_events SET processing_status='PROCESSED',processed_at=datetime('now') WHERE provider_event_id=?").bind(eventId).run();
  }
 }else{
  await env.DB.prepare("UPDATE payment_webhook_events SET processing_status='PROCESSED',processed_at=datetime('now') WHERE provider_event_id=?").bind(eventId).run();
 }
 return json({received:true});
}
