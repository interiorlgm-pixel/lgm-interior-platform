# LGM Interior Service Platform

## Current development scope

This repository is being prepared as a Cloudflare Pages/Workers + D1 service platform.

Implemented in the development branch:
- Customer booking and partner application input validation.
- Admin API protected by Cloudflare Access JWT signature, issuer, audience, expiry and admin-email allowlist checks.
- Admin booking status updates, partner interview records, interview-pass approval gate and active-partner assignment.
- Partner job list/status/location APIs. Partner identity is matched to a verified Cloudflare Access email and location is shared only after browser GPS permission.
- Itemized quotation draft creation (labour/material split).
- Razorpay order creation and webhook signature + captured amount/currency verification. Booking fee ledgers and partner activation update only after a verified capture event.
- D1 migrations for booking timeline, quotations, partner interviews, messages, live location, webhook idempotency, notifications and partner email mapping.

## Required deployment configuration

Do not deploy until the following are complete:

1. Create the D1 database and replace `REPLACE_WITH_CLOUDFLARE_D1_DATABASE_ID` in `wrangler.toml`.
2. Apply migrations in order: `0001_initial.sql` through `0004_partner_access_and_assignment.sql`.
3. Configure Worker variables/secrets:
   - `CF_ACCESS_TEAM_DOMAIN` (e.g. your Cloudflare Zero Trust team domain, without https://)
   - `CF_ACCESS_AUD` (the Access application audience tag)
   - `ADMIN_EMAILS` (comma-separated allowlisted administrator email addresses)
   - `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET` (Worker secrets)
4. Configure Cloudflare Access applications/policies for the admin and partner areas. The partner's verified Access email must exactly match the email submitted in their partner application.
5. Configure the Razorpay webhook URL as `/api/payments/razorpay/webhook` and subscribe to `payment.captured`.
6. Run migration checks and end-to-end tests in a staging environment with Razorpay test mode before production.

## Not production-ready yet

- Customer phone OTP login and customer-owned booking/quotation access are not yet implemented. The existing booking lookup by ID is not a substitute for customer authentication.
- Customer quotation approval, booking assignment notification, chat delivery, SMS/email/WhatsApp notification workers, map auto-refresh UI, completion OTP, dispute handling and partner settlement payout workflows remain incomplete.
- Project payment milestones need customer-approved quotation enforcement and completion OTP before release of final payment.
- No secrets, database IDs, or payment credentials belong in source control.
- The frontend is a development interface, not a completed Urban Company-style production marketplace.

## Deployment policy

This work is on `feature/full-platform-foundation` and tracked by a draft pull request. Do not merge or deploy until the blockers above are resolved and explicitly approved by the repository owner.
