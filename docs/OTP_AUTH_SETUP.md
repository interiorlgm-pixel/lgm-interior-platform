# LGM Interior OTP authentication setup

This branch changes the customer, partner and admin login flows to OTP. It is not deployed by this commit.

## Before deploying

1. Create and approve an Authentication-category WhatsApp template in the WhatsApp Business Account connected to the production app/number. Suggested template name: `lgm_login_otp`; use the exact language code shown by Meta (for example `en_US`). The code sends the OTP in the template body and button parameter, so the approved template must have a compatible OTP button configuration.
2. Verify `lgminterior.com` in Resend. Use a sender on that verified domain, for example `LGM Interior <auth@lgminterior.com>`. A Gmail recipient can receive the message; the sender domain must be verified in Resend.
3. Apply migration `0008_login_otp.sql` to the D1 database used by this Worker.
4. Add the following as Cloudflare Worker Secrets (never commit or share their values):
   - `WHATSAPP_ACCESS_TOKEN`
   - `WHATSAPP_PHONE_NUMBER_ID` (production number's Phone Number ID, not Meta's test number ID)
   - `WHATSAPP_OTP_TEMPLATE` (exact approved template name)
   - `WHATSAPP_TEMPLATE_LANG` (exact approved template language code)
   - `RESEND_API_KEY` (prefer a Sending access key)
   - `RESEND_FROM` (sender on the verified Resend domain)
   - `SESSION_SECRET` (retain the existing strong secret; do not replace it casually)
5. Keep the admin recipient fixed at `interiorlgm@gmail.com`. Admin OTP is not sent to a user-supplied address.

## Login behavior

- Customer: registered 10-digit mobile + Booking ID, then WhatsApp OTP.
- Partner: active partner's registered 10-digit mobile, then WhatsApp OTP.
- Admin: email OTP to `interiorlgm@gmail.com`.
- OTPs expire after 5 minutes, are stored as HMAC digests, are single-use, and have a limited number of attempts and requests.

## Important

Do not switch the production custom domain until the production WhatsApp number, approved template, Resend sender, D1 migration, and Cloudflare secrets have all been configured and tested on the preview Worker. The old password/booking-ID-only login endpoints return HTTP 410 on this branch.
