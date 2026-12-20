LGM INTERIOR PLATFORM — DEPLOYMENT PACKAGE

इस ZIP में क्या है
- public/index.html: mobile-friendly customer/partner/admin portal UI
- src/worker.js: Cloudflare Worker API (booking create/status, partner application, admin summary)
- migrations/0001_initial.sql: Cloudflare D1 database schema
- wrangler.toml: Worker + static assets + D1 binding configuration

महत्वपूर्ण स्थिति
यह deployable foundation है, production-ready पूर्ण marketplace नहीं। अभी OTP/SMS, Razorpay order+webhook verification, secure admin MFA/login, quotation/PDF generation, invoice ledger, assignment/settlement management endpoints, live tracking, chat/audio call signalling और notifications integrate नहीं किए गए हैं। UI में इनका workflow/specification रखा गया है। इन्हें credentials, provider accounts और server-side implementation के बाद ही live किया जा सकता है।

Cloudflare पर लगाने के लिए (पहले test project पर)
1. Cloudflare Dashboard > Workers & Pages > D1 > Create database. नाम: lgm-interior-db
2. D1 database ID कॉपी करें और wrangler.toml में REPLACE_WITH... की जगह डालें.
3. D1 > Console में migrations/0001_initial.sql का पूरा SQL चलाएँ.
4. इस project को GitHub repository में upload करें.
5. Cloudflare Workers & Pages > Create > Worker > Connect to Git. Repository चुनें; build command खाली रखें; deploy.
6. Worker Settings > Variables and Secrets में ADMIN_API_KEY को secret के रूप में जोड़ें (लंबा random value).
7. Worker Settings > Bindings में D1 database binding नाम DB जोड़ें और lgm-interior-db चुनें. Assets binding ASSETS wrangler.toml से है.
8. Test URL पर booking request और partner application test करें. Existing lgminterior.com domain को अभी connect न करें.

Production सुरक्षा
- Admin API key वाला summary endpoint केवल setup/testing के लिए है; इसे public production admin login न मानें.
- Customer/partner OTP provider, rate limiting, encrypted PII, CSRF/session protection, admin MFA और role-based access के बिना public launch न करें.
- Razorpay: server-side order creation + signature verification + webhook idempotency जरूरी है. Secret keys केवल Cloudflare secrets में रखें.
- Location tracking केवल active job और explicit partner consent के दौरान; retention limits रखें.
- Audio calls के लिए WebRTC + authenticated signalling और TURN service की जरूरत होगी.
- Partner payout details encrypted और admin-verified होनी चाहिए.

Business rules included in schema/spec:
- Visit fee ₹99 अलग; project bill में adjust नहीं.
- Project collection: 35% advance, 45% at 50% progress, 20% after completion OTP.
- LGM commission: 20% labour/service amount पर, material amount पर नहीं.
- Partner joining fee ₹1,999 केवल interview pass + admin approval के बाद.
