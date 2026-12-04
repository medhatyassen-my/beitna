-- The account-management Edge Function uses service_role to remove a
-- single user's membership. Role rows are removed automatically through
-- household_member_roles_membership_fkey (ON DELETE CASCADE).
-- Do not grant this permission to authenticated or anon.
grant delete on table public.household_members to service_role;
