-- Beitna security hardening
-- Preserves existing household and purchase rows. Pending memberships remain visible only to their own account.
-- All authorization checks fail closed when account access or approved role records are missing.

-- Allow users to read only their own account-access status. The admin Edge Function continues to use service_role.
grant select on table public.user_access to authenticated;
drop policy if exists user_access_read_own on public.user_access;
create policy user_access_read_own
  on public.user_access
  for select
  to authenticated
  using (user_id = (select auth.uid()));

-- A pending or disabled user may read their own membership row to see its status,
-- but may not read other members or any household data.
drop policy if exists members_read_same_household on public.household_members;
create policy members_read_same_household
  on public.household_members
  for select
  to authenticated
  using (
    user_id = (select auth.uid())
    or public.is_household_member(household_id)
  );

create or replace function public.is_account_access_active(p_user_id uuid)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and p_user_id = auth.uid()
    and exists (
      select 1
      from public.user_access ua
      where ua.user_id = p_user_id
        and ua.status = 'ACTIVE'
        and (ua.valid_from is null or ua.valid_from <= now())
        and (ua.valid_until is null or ua.valid_until > now())
    );
$function$;

create or replace function public.is_household_member(p_household_id uuid)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and exists (
      select 1
      from public.household_members m
      where m.household_id = p_household_id
        and m.user_id = auth.uid()
        and m.is_active is true
        and (m.valid_from is null or m.valid_from <= now())
        and (m.valid_until is null or m.valid_until > now())
        and public.is_account_access_active(m.user_id)
        and exists (
          select 1
          from public.household_member_roles r
          where r.household_id = m.household_id
            and r.user_id = m.user_id
            and r.role in ('ADMIN', 'SHOPPING_SHORTAGES', 'KITCHEN')
        )
    );
$function$;

create or replace function public.is_household_member(p_household_id text)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select case
    when nullif(trim(p_household_id), '') is null then false
    when trim(p_household_id) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      then public.is_household_member(trim(p_household_id)::uuid)
    else false
  end;
$function$;

create or replace function public.has_household_role(p_household_id uuid, p_role text)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and p_role in ('ADMIN', 'SHOPPING_SHORTAGES', 'KITCHEN')
    and public.is_household_member(p_household_id)
    and exists (
      select 1
      from public.household_member_roles r
      where r.household_id = p_household_id
        and r.user_id = auth.uid()
        and r.role = p_role
    );
$function$;

create or replace function public.is_active_household_admin(p_household_id uuid)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and public.is_household_member(p_household_id)
    and exists (
      select 1
      from public.household_member_roles r
      where r.household_id = p_household_id
        and r.user_id = auth.uid()
        and r.role = 'ADMIN'
    );
$function$;

-- Prevent table-level operations that bypass row-level policies.
revoke truncate, references, trigger on all tables in schema public from anon, authenticated;

-- Keep future objects private by default; grant only what each new object explicitly needs.
alter default privileges for role postgres in schema public
  revoke all on tables from anon, authenticated;
alter default privileges for role supabase_admin in schema public
  revoke all on tables from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on sequences from anon, authenticated;
alter default privileges for role supabase_admin in schema public
  revoke all on sequences from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on functions from public, anon, authenticated;
alter default privileges for role supabase_admin in schema public
  revoke all on functions from public, anon, authenticated;

-- Internal functions: trigger-only or privileged server-side operations.
revoke all on function public.create_household(text) from public, anon, authenticated;
revoke all on function public.join_household(text) from public, anon, authenticated;
revoke all on function public.assign_household_role(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.is_account_access_active(uuid) from public, anon, authenticated;
revoke all on function public.capture_household_activity() from public, anon, authenticated;
revoke all on function public.seed_household_member_role() from public, anon, authenticated;

-- Client-callable helpers remain authenticated-only and are constrained to auth.uid().
revoke all on function public.get_household_role(uuid) from public, anon;
revoke all on function public.get_household_roles(uuid) from public, anon;
revoke all on function public.has_household_role(uuid, text) from public, anon;
revoke all on function public.is_household_admin(uuid) from public, anon;
revoke all on function public.is_household_member(uuid) from public, anon;
revoke all on function public.is_household_member(text) from public, anon;
revoke all on function public.is_active_household_admin(uuid) from public, anon;
revoke all on function public.can_manage_shopping(uuid) from public, anon;
revoke all on function public.list_admin_households() from public, anon;
revoke all on function public.list_household_members(uuid) from public, anon;
revoke all on function public.mark_shopping_item_purchased(uuid) from public, anon;
revoke all on function public.mark_shopping_item_purchased(uuid, numeric) from public, anon;
revoke all on function public.record_shopping_receipt(text, jsonb) from public, anon;
revoke all on function public.update_purchase_item(uuid, numeric, numeric, text) from public, anon;

grant execute on function public.get_household_role(uuid) to authenticated;
grant execute on function public.get_household_roles(uuid) to authenticated;
grant execute on function public.has_household_role(uuid, text) to authenticated;
grant execute on function public.is_household_admin(uuid) to authenticated;
grant execute on function public.is_household_member(uuid) to authenticated;
grant execute on function public.is_household_member(text) to authenticated;
grant execute on function public.is_active_household_admin(uuid) to authenticated;
grant execute on function public.can_manage_shopping(uuid) to authenticated;
grant execute on function public.list_admin_households() to authenticated;
grant execute on function public.list_household_members(uuid) to authenticated;
grant execute on function public.mark_shopping_item_purchased(uuid) to authenticated;
grant execute on function public.mark_shopping_item_purchased(uuid, numeric) to authenticated;
grant execute on function public.record_shopping_receipt(text, jsonb) to authenticated;
grant execute on function public.update_purchase_item(uuid, numeric, numeric, text) to authenticated;

-- A receipt may include only shopping items from the same household as its transaction.
create or replace function public.record_shopping_receipt(p_household_id text, p_items jsonb)
returns uuid
language plpgsql
security definer
set search_path to 'public', 'auth'
as $function$
declare
  v_household uuid;
  v_tx uuid;
  v_item jsonb;
  v_item_id uuid;
  v_qty numeric;
  v_price numeric;
  v_total numeric(14,2) := 0;
  v_count int := 0;
begin
  if auth.uid() is null or nullif(trim(coalesce(p_household_id, '')), '') is null then
    raise exception 'يجب تسجيل الدخول وتحديد البيت';
  end if;
  v_household := p_household_id::uuid;

  if not public.can_manage_shopping(v_household) then
    raise exception 'ليس لديك صلاحية تسجيل مشتريات لهذا البيت';
  end if;
  if p_items is null or jsonb_typeof(p_items) <> 'array' then
    raise exception 'قائمة المشتريات غير صحيحة';
  end if;
  if jsonb_array_length(p_items) = 0 then
    raise exception 'لا توجد أصناف لتسجيلها';
  end if;

  insert into public.purchase_transactions(household_id, created_by)
  values (p_household_id, auth.uid()::text)
  returning id into v_tx;

  for v_item in select value from jsonb_array_elements(p_items)
  loop
    v_item_id := nullif(v_item->>'shopping_item_id', '')::uuid;
    if v_item_id is null or not exists (
      select 1
      from public.shopping_items s
      where s.id = v_item_id
        and s.household_id = v_household
    ) then
      raise exception 'أحد عناصر الشراء لا ينتمي إلى البيت المحدد';
    end if;

    v_qty := (v_item->>'received_quantity')::numeric;
    if v_qty is null or v_qty <= 0 then
      raise exception 'كمية مستلمة غير صحيحة';
    end if;
    v_price := nullif(v_item->>'unit_price', '')::numeric;
    if v_price is not null and v_price < 0 then
      raise exception 'السعر لا يمكن أن يكون سالباً';
    end if;

    perform public.mark_shopping_item_purchased(v_item_id, v_qty);

    insert into public.purchase_transaction_items(
      transaction_id, household_id, shopping_item_id, product_name,
      received_quantity, unit, unit_price, line_total, store_id, store_name, shopping_list_id
    )
    values (
      v_tx, p_household_id, v_item_id::text,
      coalesce(nullif(v_item->>'product_name', ''), 'منتج'),
      v_qty, coalesce(nullif(v_item->>'unit', ''), 'وحدة'),
      v_price,
      case when v_price is null then null else round(v_price * v_qty, 2) end,
      nullif(v_item->>'store_id', ''),
      coalesce(nullif(v_item->>'store_name', ''), 'بدون متجر'),
      nullif(v_item->>'shopping_list_id', '')
    );

    if v_price is not null then
      v_total := v_total + round(v_price * v_qty, 2);
    end if;
    v_count := v_count + 1;
  end loop;

  update public.purchase_transactions
  set total_known = v_total, items_count = v_count
  where id = v_tx;

  return v_tx;
end;
$function$;

