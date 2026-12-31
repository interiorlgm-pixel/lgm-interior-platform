# Mainline OTP login integration

This branch adds role-specific OTP login to the existing main platform without replacing the booking, quotation, payment, partner, or admin APIs.

## Login behavior
- Customer: registered mobile number, then WhatsApp OTP (no Booking ID required).
- Partner: active partner's registered mobile, then WhatsApp OTP.
- Admin: fixed recipient interiorlgm@gmail.com, then email OTP via Resend.
- Existing customer Booking-ID-only, partner PIN, and admin password login endpoints are disabled (HTTP 410).

## Required Worker configuration
Keep the already configured values for WHATSAPP_ACCESS_TOKEN, WHATSAPP_PHONE_NUMBER_ID, RESEND_API_KEY and RESEND_FROM.

The OTP flow additionally requires:
- SESSION_SECRET: a random secret of at least 32 characters. Keep it private.
- WHATSAPP_OTP_TEMPLATE: exact approved Meta WhatsApp Authentication template name.
- WHATSAPP_TEMPLATE_LANG: exact language code for that approved template (for example en_US only if that is the approved language).

The WhatsApp sender sends a body parameter and a URL-button parameter. The approved template must have a matching OTP body and URL button configuration. Do not assume the example template name or language is approved. Confirm the actual approved template in WhatsApp Manager before setting these two values.

## Database
Apply migrations/0013_login_otps.sql to the preview D1 database before testing. Do not apply it to production until preview checks pass.

## Safety
OTP challenges are HMAC-SHA256 digests, expire after 5 minutes, allow at most 5 verification attempts, and are limited to 3 requests per role/subject/IP in 15 minutes. Customer, partner and admin sessions continue using their existing role-specific session tables and cookies.

This branch is not a production deployment. Validate GitHub Actions, D1 migration, provider configuration, and end-to-end login on the preview Worker first.
