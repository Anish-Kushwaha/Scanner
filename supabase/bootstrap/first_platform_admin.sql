-- FIRST PLATFORM ADMIN BOOTSTRAP — emergency, out-of-band recovery only.
-- Preferred path: sign in at /login.html, enroll/verify TOTP, and let the
-- enterprise-admin Edge Function invoke the service-role-only RPC.
-- For SQL Editor recovery, replace the UUID with the verified owner's auth.users.id.
-- Do not commit a real owner UUID, email, password, or authenticator secret.
do $bootstrap$
declare
  owner_id uuid := '00000000-0000-0000-0000-000000000000';
begin
  if owner_id = '00000000-0000-0000-0000-000000000000'::uuid then
    raise exception 'Replace owner_id with the verified owner auth.users UUID.';
  end if;

  -- This RPC performs the canonical owner-email check, one-time platform-admin
  -- check, profile approval and audit-event write. It is not granted to browser
  -- roles; run this recovery only from the privileged Supabase SQL Editor.
  perform public.bootstrap_first_platform_admin(owner_id);
end
$bootstrap$;
