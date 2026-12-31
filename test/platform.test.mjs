import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const worker = fs.readFileSync(new URL('../src/worker.js', import.meta.url), 'utf8');
const publicHtml = fs.readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const rootHtml = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const customerHtml = fs.readFileSync(new URL('../public/customer.html', import.meta.url), 'utf8');
const partnerHtml = fs.readFileSync(new URL('../public/partner.html', import.meta.url), 'utf8');

test('Pages root and Worker asset entrypoints stay identical', () => {
  assert.equal(rootHtml, publicHtml);
});

test('all inline browser scripts parse', () => {
  const scripts = [...publicHtml.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)];
  assert.ok(scripts.length > 0, 'expected an inline browser script');
  scripts.forEach((match, index) => new vm.Script(match[1], { filename: 'public/index.html:inline-' + (index + 1) }));
});

test('every frontend API call has a Worker route', () => {
  const frontendCalls = [...publicHtml.matchAll(/api\(['"]([^'"]+)['"]/g)]
    .map(match => '/api' + match[1].split('?')[0]);
  const workerRoutes = new Set([...worker.matchAll(/url\.pathname\s*===\s*['"]([^'"]+)['"]/g)].map(match => match[1]));
  const missing = [...new Set(frontendCalls)].filter(path => !workerRoutes.has(path));
  assert.deepEqual(missing, [], 'Missing Worker routes: ' + missing.join(', '));
});

test('public homepage contains customer services and booking only', () => {
  assert.match(publicHtml, /id="bookingForm"/);
  assert.match(publicHtml, /Book a Site Visit/);
  assert.doesNotMatch(publicHtml, /Admin Dashboard|Partner Dashboard|Partner Registration|Admin Password|Partner PIN|id="admin"|id="partner"|id="partnerForm"/i);
  assert.doesNotMatch(publicHtml, /LGM commission|35%.*advance|45%.*milestone/i);
  assert.match(worker, /discountPercent/);
});

test('booking detail is not exposed by an unauthenticated ID-only route', () => {
  assert.doesNotMatch(worker, /url\.pathname\.startsWith\(['"]\/api\/bookings\/['"]\)/);
  assert.ok(worker.includes("url.pathname==='/api/customer/portal'"));
});

test('Admin login throttling and same-origin write protection exist', () => {
  assert.match(worker, /admin_login_limits/);
  assert.match(worker, /function sameOrigin/);
  assert.match(worker, /Cross-origin request blocked/);
});

test('payment links are server-priced and webhook signatures are verified', () => {
  assert.match(worker, /createRazorpayPaymentLink/);
  assert.match(worker, /razorpaySignature/);
  assert.match(worker, /payment_link\.paid/);
  assert.match(worker, /PROJECT_ADVANCE/);
  assert.match(worker, /PROJECT_MILESTONE/);
  assert.match(worker, /PROJECT_FINAL/);
  assert.match(worker, /settlement_applied_at/);
  assert.match(worker, /x-razorpay-event-id/);
  assert.match(worker, /reference_id:paymentId/);
  assert.match(worker, /previous\?\.processing_status==='PROCESSED'/);
  assert.match(worker, /processing_status==='FAILED'/);
  assert.doesNotMatch(worker, /\/api\/admin\/payment-verify/);
  assert.doesNotMatch(publicHtml, /createPaymentLink/);
});

test('partner project updates and GPS locations are authenticated routes', () => {
  assert.ok(worker.includes("url.pathname==='/api/partner/project-update'"));
  assert.ok(worker.includes("url.pathname==='/api/partner/location'"));
  assert.ok(worker.includes("url.pathname==='/api/admin/booking-location'"));
  assert.doesNotMatch(publicHtml, /sharePartnerLocation|loadBookingLocation|View partner location in Google Maps/);
  assert.match(worker, /partner_location_updates/);
});

test('database migrations are numbered consecutively from 0001 through 0014', () => {
  const dir = new URL('../migrations/', import.meta.url);
  const files = fs.readdirSync(dir).filter(name => /^\d{4}_.*\.sql$/.test(name)).sort();
  assert.equal(files.length, 14);
  files.forEach((name, index) => assert.equal(name.slice(0, 4), String(index + 1).padStart(4, '0')));
});

test('Customer and Partner sign in with registered mobile WhatsApp OTP; customer does not need Booking ID', () => {
  assert.ok(worker.includes("url.pathname==='/api/customer/otp/request'"));
  assert.ok(worker.includes("url.pathname==='/api/customer/otp/verify'"));
  assert.ok(worker.includes("url.pathname==='/api/partner/otp/request'"));
  assert.ok(worker.includes("url.pathname==='/api/partner/otp/verify'"));
  assert.match(customerHtml, /placeholder="Mobile Number"/);
  assert.doesNotMatch(customerHtml, /id="bookingId"|bookingId:\$\(/);
  assert.match(partnerHtml, /WhatsApp OTP भेजें/);
  assert.match(partnerHtml, /Verify OTP & Login/);
  assert.match(worker, /SELECT id FROM bookings WHERE phone=\? ORDER BY created_at DESC LIMIT 1/);
});

test('partner joining test is server-scored and admin can review submitted results', () => {
  assert.match(worker, /PARTNER_QUIZ/);
  assert.match(worker, /scorePartnerQuiz/);
  assert.match(worker, /quiz_answers_json/);
  assert.ok(worker.includes("url.pathname==='/api/partners/test'"));
  assert.doesNotMatch(publicHtml, /Partner Skill & Safety Test|View test answers|70% qualifying score/);
});

test('partner application stores private photo and certificate documents in D1', () => {
  assert.match(worker, /photo_data/);
  assert.match(worker, /certificate_data/);
  assert.ok(worker.includes("url.pathname==='/api/admin/application-file'"));
  assert.match(worker, /200\*1024/);
  assert.match(worker, /500\*1024/);
  assert.doesNotMatch(worker, /PARTNER_FILES/);
  assert.doesNotMatch(publicHtml, /name="photo" type="file"|name="certificate" type="file"|View Skill Certificate/);
});
