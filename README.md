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
- Admin-only email OTP login on the dedicated Admin dashboard; customer and partner login routes remain unchanged.

## Cloudflare Worker Previews

- Preview branch: `feature/admin-email-otp-only`
- Worker name in `wrangler.toml`: `lgm-interior-platform`
- Preview D1 database: `lgm-interior-preview-db` (preview-only database ID in `wrangler.toml`)
- Preview command in Cloudflare Workers Builds: `npx wrangler preview`
- Preview builds must be enabled for non-production branches. Each branch Preview has its own variables, secrets and bindings; Production settings are not inherited.
- Cloudflare's Preview command requires Wrangler 4.135.0 or later. Check the Cloudflare build log for the Preview URL and any Wrangler error if no Preview deployment appears.
- Do not merge or deploy this branch to Production until Preview login and email delivery have been tested.

## Admin email OTP Preview configuration

Configure these in Cloudflare Worker **Previews Base** only:
- `RESEND_API_KEY` as a Secret.
- `RESEND_FROM` as a Variable, for example `LGM Interior <auth@lgminterior.com>`.
- `SESSION_SECRET` as a Secret containing at least 32 random characters.

Apply `migrations/0013_admin_email_otp.sql` to the Preview D1 database before testing. Never commit or share secret values. Verify email delivery to `interiorlgm@gmail.com` and successful Admin dashboard login before considering the change ready for Production.

## Safety

This branch is for Preview testing. Do not change Production secrets, the production database, or the legacy website while testing. Customer and Partner login must remain unchanged.
