-- One server-only stats function avoids separate PostgREST count calls
-- and handles text household_id values in purchase history consistently.
create or replace function public.admin_household_stats(p_household_id uuid)
returns jsonb
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select jsonb_build_object(
    'members', (select count(*)::integer from public.household_members where household_id = p_household_id),
    'inventory_items', (select count(*)::integer from public.inventory_items where household_id = p_household_id),
    'shopping_categories', (select count(*)::integer from public.shopping_categories where household_id = p_household_id),
    'shopping_stores', (select count(*)::integer from public.shopping_stores where household_id = p_household_id),
    'shopping_lists', (select count(*)::integer from public.shopping_lists where household_id = p_household_id),
    'shopping_items', (select count(*)::integer from public.shopping_items where household_id = p_household_id),
    'recipes', (select count(*)::integer from public.recipes where household_id = p_household_id),
    'recipe_ingredients', (select count(*)::integer from public.recipe_ingredients where household_id = p_household_id),
    'meal_plans', (select count(*)::integer from public.meal_plans where household_id = p_household_id),
    'activity_logs', (select count(*)::integer from public.activity_logs where household_id = p_household_id),
    'purchase_transactions', (select count(*)::integer from public.purchase_transactions where household_id = p_household_id::text),
    'purchase_transaction_items', (select count(*)::integer from public.purchase_transaction_items where household_id = p_household_id::text),
    'purchase_item_edits', (select count(*)::integer from public.purchase_item_edits where household_id = p_household_id::text)
  );
$function$;

revoke all on function public.admin_household_stats(uuid) from public, anon, authenticated;
grant execute on function public.admin_household_stats(uuid) to service_role;
