-- Remove unused public RPCs. The current app uses the admin Edge Function
-- for account management and only calls record_shopping_receipt/update_purchase_item
-- for purchase operations. These helpers are not used by app code or RLS policies.
revoke all on function public.get_household_role(uuid) from public, anon, authenticated;
revoke all on function public.get_household_roles(uuid) from public, anon, authenticated;
revoke all on function public.list_admin_households() from public, anon, authenticated;
revoke all on function public.list_household_members(uuid) from public, anon, authenticated;
revoke all on function public.mark_shopping_item_purchased(uuid) from public, anon, authenticated;
revoke all on function public.mark_shopping_item_purchased(uuid, numeric) from public, anon, authenticated;
