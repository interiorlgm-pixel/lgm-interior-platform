import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const worker = fs.readFileSync(new URL('../src/worker.js', import.meta.url), 'utf8');
const publicHtml = fs.readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const rootHtml = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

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

test('customer cannot edit discount; Admin and Partner can quote with discount', () => {
  const customerStart = publicHtml.indexOf('<div id="customer"');
  const partnerStart = publicHtml.indexOf('<div id="partner"');
  assert.ok(customerStart >= 0 && partnerStart > customerStart);
  const customerPanel = publicHtml.slice(customerStart, partnerStart);
  assert.doesNotMatch(customerPanel, /discount/i);
  assert.match(publicHtml, /id="qDiscount"/);
  assert.match(publicHtml, /id="pqDiscount"/);
  assert.match(worker, /discountPaise/);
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
  assert.match(publicHtml, /createPaymentLink/);
});

test('partner project updates and GPS locations are authenticated routes', () => {
  assert.ok(worker.includes("url.pathname==='/api/partner/project-update'"));
  assert.ok(worker.includes("url.pathname==='/api/partner/location'"));
  assert.ok(worker.includes("url.pathname==='/api/admin/booking-location'"));
  assert.match(publicHtml, /sharePartnerLocation/);
  assert.match(publicHtml, /loadBookingLocation/);
  assert.match(publicHtml, /View partner location in Google Maps/);
  assert.match(worker, /partner_location_updates/);
});

test('database migrations are numbered consecutively from 0001 through 0009', () => {
  const dir = new URL('../migrations/', import.meta.url);
  const files = fs.readdirSync(dir).filter(name => /^\d{4}_.*\.sql$/.test(name)).sort();
  assert.equal(files.length, 10);
  files.forEach((name, index) => assert.equal(name.slice(0, 4), String(index + 1).padStart(4, '0')));
});


test('partner joining test is server-scored and admin can review submitted results', () => {
  assert.match(worker, /PARTNER_QUIZ/);
  assert.match(worker, /scorePartnerQuiz/);
  assert.match(worker, /quiz_answers_json/);
  assert.ok(worker.includes("url.pathname==='/api/partners/test'"));
  assert.match(publicHtml, /Partner Skill & Safety Test/);
  assert.match(publicHtml, /आपका Result/);
  assert.match(publicHtml, /View test answers/);
  assert.match(publicHtml, /70% qualifying score/);
});


test('partner application requires photo and certificate in private R2 storage', () => {
  assert.match(worker, /PARTNER_FILES\.put/);
  assert.match(worker, /PARTNER_FILES\.get/);
  assert.ok(worker.includes("url.pathname==='/api/admin/application-file'"));
  assert.match(worker, /photo_key/);
  assert.match(worker, /certificate_key/);
  assert.match(publicHtml, /name="photo" type="file"/);
  assert.match(publicHtml, /name="certificate" type="file"/);
  assert.match(publicHtml, /View Skill Certificate/);
});
