# LGM Interior Service Platform

A separate LGM Interior customer, partner and admin service platform built on Cloudflare Workers, static assets and D1. The legacy `lgminterior.com` website and its paint-rate calculator are outside this repository and must remain unchanged.

## Included in this preview branch

- Customer booking requests and customer access using registered mobile number + Booking ID (no OTP/password).
- Customer portal for booking status, customer-visible project updates, approved quotations, invoices and verified payment history.
- Customer quotation approval restricted to the customer's own booking.
- Partner application with a 10-question server-scored skill and safety test, instant applicant result, Admin review of submitted answers and score, mandatory partner photo and prior-company skill/experience certificate stored privately in Cloudflare R2, Admin-only document viewing and verification before approval, Admin-issued 6-digit Partner PIN and assigned-project-only Partner portal.
- Admin and approved Partner quotation creation with discount; Customer has no discount editing control or API.
- Admin booking and partner management, partner assignment, quotation, invoice record and project updates.
- Partner job-stage updates and opt-in GPS sharing; the assigned Customer and Admin can view the latest shared location in Google Maps.
- Razorpay payment-link creation for ₹99 site visit fee and approved-project 35% / 45% / final balance stages.
- Razorpay webhook HMAC verification, event idempotency, amount/currency checks and exactly-once booking payment ledger updates.
- Admin password throttling, customer/partner login throttling, secure HttpOnly session cookies and same-origin write protection.

## Preview deployment configuration

The current branch is intentionally configured for the separate test Worker:

- Worker name: `lgm-interior-platform-test`
- D1 database: `lgm-interior-preview-db`
- Private R2 bucket binding: `PARTNER_FILES` → `lgm-interior-partner-files`
- D1 database ID in `wrangler.toml`: preview-only ID

Do not replace the preview D1 ID with a production database ID. Do not deploy this branch to the legacy website.

## Private Partner document storage

Create the private R2 bucket `lgm-interior-partner-files` and attach it to the test Worker using the `PARTNER_FILES` binding. Do not enable public access or publish an r2.dev URL. Partner photo (JPG/PNG/WebP, up to 5 MB) and prior-company skill/experience certificate (PDF/JPG/PNG, up to 10 MB) are mandatory. Files are stored under random application-specific keys; only authenticated Admin routes can retrieve them.

## Cloudflare Worker secrets required for the preview

Set these in the **test Worker only**; never commit secret values:

- `ADMIN_PASSWORD`: a long unique Admin password.
- `PARTNER_PIN_SECRET`: a randomly generated high-entropy secret used to hash partner PINs.
- `RAZORPAY_KEY_ID`: Razorpay test key ID initially.
- `RAZORPAY_KEY_SECRET`: matching Razorpay test key secret.
- `RAZORPAY_WEBHOOK_SECRET`: a strong webhook secret matching the Razorpay webhook configuration.

Configure the Razorpay webhook URL:

`https://<test-worker-domain>/api/payments/razorpay/webhook`

Subscribe to `payment_link.paid`. Test payments in Razorpay test mode first. The Admin creates a payment link and shares it with the customer; only a verified webhook changes the payment ledger. Manual paid marking is intentionally unavailable.

## D1 migrations

Apply migrations in order, once each, to the **preview D1 database only**:

1. `0001_initial.sql`
2. `0002_customer_portal.sql`
3. `0003_admin_dashboard.sql`
4. `0004_partner_access.sql`
5. `0005_admin_login_limits.sql`
6. `0006_partner_location_tracking.sql`
7. `0007_payment_webhook_events.sql`
8. `0008_payment_settlement_guard.sql`
9. `0009_partner_joining_test.sql`
10. `0010_partner_private_documents.sql`

Do not run these migrations against the legacy site's database. Confirm the migration history before retrying any failed migration.

## Verification

GitHub Actions runs:

- Worker JavaScript syntax validation.
- Browser inline-script syntax validation.
- Root/asset HTML parity.
- Frontend-to-Worker API route parity.
- Customer discount isolation.
- Login hardening, payment webhook and tracking regression checks.
- SQLite execution of all D1 migrations in sequence.

Live end-to-end verification still requires the preview Worker secrets, Razorpay test credentials and a real test booking. Do not call payment collection production-ready until a test payment and verified webhook have both succeeded.

## Deployment safety

This branch is for the separate test Worker. Keep the legacy website and its calculator untouched. Merge/deploy to the production Worker only after preview database migrations, secrets, Razorpay test payments, login, booking, quotation approval, partner assignment and GPS tracking have all been verified.


## Admin email OTP preview verification

For the isolated Admin email OTP preview, configure `RESEND_API_KEY`, `RESEND_FROM` (`LGM Interior <auth@lgminterior.com>`), and `SESSION_SECRET` (at least 32 random characters) in Cloudflare Worker Previews Base. Apply `migrations/0013_admin_email_otp.sql` to the Preview D1 database before testing. With Cloudflare Builds for Preview branches enabled, pushing this branch creates or updates its Preview using `npx wrangler preview`; this does not deploy to the production `main` branch. Verify email delivery to `interiorlgm@gmail.com` and successful Admin login before considering the change ready for production.
