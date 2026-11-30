# First platform administrator bootstrap

ANISH ENTERPRISES uses a one-time, owner-only bootstrap. The first platform administrator is not selected by registration order, a browser-supplied role, or editable user metadata.

## Preferred automated flow

1. Open the production Scanner sign-in page: `https://scanner-rose-rho.vercel.app/login.html`.
2. Sign in with the verified owner account for `anishkushwahag28@gmail.com`. If the account has not been created, request access and complete email verification first.
3. If no verified TOTP factor exists, Scanner starts authenticator enrollment. Scan the QR code with an authenticator app and enter the current six-digit code.
4. After successful TOTP verification, the login page calls the `enterprise-admin` Edge Function with the authenticated Supabase access token.
5. The Edge Function validates the user with Supabase Auth, requires the JWT assurance level to be `aal2`, checks the designated owner email, and invokes the service-role-only database RPC.
6. The database RPC independently checks the verified owner email, refuses to proceed if a platform administrator already exists, creates the platform-admin record, approves the owner's profile, and writes a critical audit event.
7. Scanner redirects the owner to `/admin.html`.

The flow is repeat-safe after activation: an existing platform administrator receives the `already_admin` result rather than another bootstrap record. Do not share passwords, TOTP codes, recovery codes, publishable keys, or service-role/secret keys.

## Recovery and verification

If the automated flow does not complete:

- Confirm the owner account is email-verified in Supabase Authentication → Users.
- Confirm that a TOTP factor has status `verified` in the owner's authentication factors.
- Confirm the `enterprise-admin` Edge Function is active and its required server-side Supabase credentials are configured.
- Inspect the Edge Function logs for the returned error code. Do not work around an MFA or owner-email rejection.

Only as an out-of-band recovery procedure, a project owner may run `supabase/bootstrap/first_platform_admin.sql` in the Supabase SQL Editor after independently verifying the owner's identity and TOTP enrollment. Replace the all-zero placeholder with the verified owner's Auth user UUID. The script calls the same database bootstrap RPC; it does not expose a browser-accessible admin path.

## Operational requirements

- The first administrator is the verified owner email configured in the database bootstrap migration.
- MFA is enforced by the Edge Function before the automated bootstrap action.
- The private platform-admin registry is not writable from browser clients.
- The service-role/secret key must remain server-side and must never be placed in HTML, browser JavaScript, Android assets, or public environment variables.
- Keep the bootstrap migration and recovery SQL under version control, but never commit a real owner UUID, password, TOTP secret, or recovery code.
