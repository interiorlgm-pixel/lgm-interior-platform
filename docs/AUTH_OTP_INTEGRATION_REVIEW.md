# LGM Interior authentication and deployment integration — review checklist

## Current production baseline inspected
- The main branch contains the full booking, customer portal, partner portal, admin portal, quotation, discount authorization and payment routes.
- The existing customer login is mobile + Booking ID (no OTP).
- The existing partner login is mobile + 6-digit PIN.
- The existing admin login is password-based.
- The Worker serves non-API requests through `env.ASSETS.fetch(request)`. The repository Wrangler config declares an `ASSETS` binding, but the reported deployed Worker runtime has thrown because `env.ASSETS` was undefined.

## Safe change in this branch
The Worker now returns an explicit HTTP 503 configuration message if the static asset binding is absent, rather than throwing an unhandled TypeError. This is a diagnostic guard, not a substitute for configuring the Cloudflare Assets binding.

## OTP integration must be ported into the full main-branch application
Do not merge the earlier preview-only OTP PR as-is. Its Worker implementation is based on a different, reduced preview Worker and does not retain all of the main branch portal/payment/partner features.

Required final authentication:
- Customer: registered mobile + WhatsApp OTP. Booking ID remains a booking identifier, not the login credential. After login, the customer portal must safely list only bookings belonging to that verified phone.
- Partner: active registered mobile + WhatsApp OTP.
- Admin: fixed recipient `interiorlgm@gmail.com`, email OTP via Resend.
- Keep separate customer, partner and admin sessions, existing authorization checks, rate limits and same-origin protections.
- OTP must be single-use, expire after five minutes, be stored only as a keyed digest, and have request/verification throttling.

## Quotation and authorization requirements
- Preserve the existing quotation creation and approval APIs.
- Ensure customer and partner portal screens load the same booking-linked quotation records.
- Keep partner discount authorization enforced server-side; only Admin-authorized active partners may use 5%, 10% or 15%.
- LGM commission and settlement data must remain Admin-only.

## Cloudflare preview verification required before production
1. Confirm the deployed preview Worker has the static assets binding named `ASSETS` and D1 binding `DB`.
2. Confirm the preview D1 database is the intended database and apply the OTP migration there only after reviewing the final schema changes.
3. Configure and verify the production WhatsApp Authentication template name/language and correct Phone Number ID; confirm Resend sender verification and `RESEND_FROM`.
4. Test customer OTP with more than one booking on the same mobile, partner OTP, admin email OTP, logout/session expiry, quotation visibility, discount authorization and admin-only commission visibility.
5. Confirm Worker logs show no unhandled runtime errors.
6. Only after these checks should a separate production merge/deploy be considered.

## Important
This branch is a safe first diagnostic patch. It does not claim that OTP authentication or quotation dashboard changes are complete, and it must not be deployed to the production custom domain as a completed platform release.
