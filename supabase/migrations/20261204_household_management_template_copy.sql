-- Beitna: household management and setup-only cloning.
-- The caller is the primary administrator Edge Function using service_role.
-- Existing household data is never moved or overwritten.

create or replace function public.admin_setup_household(
  p_actor_user_id uuid,
  p_household_name text,
  p_target_household_id uuid default null,
  p_source_household_id uuid default null
)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth'
as $function$
declare
  v_name text;
  v_target_id uuid;
  v_source_id uuid;
  v_source_name text;
  v_actor_is_primary boolean;
  v_source_admin boolean;
  v_store record;
  v_recipe record;
  v_new_store_id uuid;
  v_new_recipe_id uuid;
  v_store_map jsonb := '{}'::jsonb;
  v_recipe_map jsonb := '{}'::jsonb;
  v_preferred_store_ids uuid[];
  v_preferred_store_id uuid;
  v_inventory_count integer := 0;
  v_store_count integer := 0;
  v_category_count integer := 0;
  v_list_count integer := 0;
  v_recipe_count integer := 0;
  v_ingredient_count integer := 0;
  v_is_empty boolean;
begin
  v_name := nullif(trim(coalesce(p_household_name, '')), '');
  if v_name is null or length(v_name) > 80 then
    raise exception 'اسم المنزل مطلوب ويجب ألا يتجاوز 80 حرفًا';
  end if;
  if p_actor_user_id is null then
    raise exception 'تعذر تحديد حساب الأدمن';
  end if;

  select exists (
    select 1
    from auth.users u
    join public.user_access ua on ua.user_id = u.id
    where u.id = p_actor_user_id
      and lower(coalesce(u.email, '')) = 'medhat.yassen@gmail.com'
      and ua.status = 'ACTIVE'
      and (ua.valid_from is null or ua.valid_from <= now())
      and (ua.valid_until is null or ua.valid_until > now())
  ) into v_actor_is_primary;

  if not v_actor_is_primary then
    raise exception 'هذه العملية متاحة للأدمن الرئيسي النشط فقط';
  end if;

  if p_source_household_id is not null then
    if p_target_household_id is not null and p_source_household_id = p_target_household_id then
      raise exception 'لا يمكن نسخ المنزل إلى نفسه';
    end if;

    select h.name into v_source_name
    from public.households h
    where h.id = p_source_household_id;

    if v_source_name is null then
      raise exception 'المنزل المصدر غير موجود';
    end if;

    select exists (
      select 1
      from public.household_members m
      join public.household_member_roles r
        on r.household_id = m.household_id and r.user_id = m.user_id
      where m.household_id = p_source_household_id
        and m.user_id = p_actor_user_id
        and m.role = 'ADMIN'
        and m.is_active is true
        and (m.valid_from is null or m.valid_from <= now())
        and (m.valid_until is null or m.valid_until > now())
        and r.role = 'ADMIN'
    ) into v_source_admin;

    if not v_source_admin then
      raise exception 'لا توجد صلاحية ADMIN على المنزل المصدر';
    end if;
  end if;

  if p_target_household_id is null then
    insert into public.households(name)
    values (v_name)
    returning id into v_target_id;
  else
    select h.id into v_target_id
    from public.households h
    where h.id = p_target_household_id
    for update;

    if v_target_id is null then
      raise exception 'المنزل الوجهة غير موجود';
    end if;

    -- An existing destination may be renamed/reused only when it has no
    -- members or operational/setup records. This prevents overwriting data.
    select not (
      exists (select 1 from public.household_members where household_id = v_target_id)
      or exists (select 1 from public.inventory_items where household_id = v_target_id)
      or exists (select 1 from public.shopping_items where household_id = v_target_id)
      or exists (select 1 from public.shopping_categories where household_id = v_target_id)
      or exists (select 1 from public.shopping_stores where household_id = v_target_id)
      or exists (select 1 from public.shopping_lists where household_id = v_target_id)
      or exists (select 1 from public.recipes where household_id = v_target_id)
      or exists (select 1 from public.recipe_ingredients where household_id = v_target_id)
      or exists (select 1 from public.meal_plans where household_id = v_target_id)
      or exists (select 1 from public.activity_logs where household_id = v_target_id)
      or exists (select 1 from public.account_activity_logs where household_id = v_target_id)
      or exists (select 1 from public.purchase_transactions where household_id = v_target_id::text)
      or exists (select 1 from public.purchase_transaction_items where household_id = v_target_id::text)
      or exists (select 1 from public.purchase_item_edits where household_id = v_target_id::text)
    ) into v_is_empty;

    if not v_is_empty then
      raise exception 'المنزل الوجهة ليس فارغًا. لا يمكن الكتابة فوق بياناته';
    end if;

    update public.households
    set name = v_name
    where id = v_target_id;
  end if;

  -- Link only the primary administrator to the destination. No other
  -- accounts, memberships, or role assignments are copied.
  insert into public.household_members(
    household_id, user_id, role, is_active, valid_from
  )
  values (
    v_target_id, p_actor_user_id, 'ADMIN', true, now()
  );

  insert into public.household_member_roles(household_id, user_id, role)
  values (v_target_id, p_actor_user_id, 'ADMIN')
  on conflict (household_id, user_id, role) do nothing;

  if p_source_household_id is not null then
    -- Copy store records first and keep an old-id -> new-id map so all
    -- preferences in the cloned inventory point at the new home's stores.
    for v_store in
      select id, name, store_type, color, icon
      from public.shopping_stores
      where household_id = p_source_household_id
      order by created_at, name
    loop
      insert into public.shopping_stores(household_id, name, store_type, color, icon)
      values (v_target_id, v_store.name, v_store.store_type, v_store.color, v_store.icon)
      returning id into v_new_store_id;

      v_store_map := v_store_map || jsonb_build_object(v_store.id::text, v_new_store_id::text);
      v_store_count := v_store_count + 1;
    end loop;

    insert into public.shopping_categories(household_id, name, icon)
    select v_target_id, name, icon
    from public.shopping_categories
    where household_id = p_source_household_id
    order by created_at, name;
    get diagnostics v_category_count = row_count;

    -- Copy list definitions only. Shopping items themselves are intentionally
    -- excluded so no outstanding shopping or prices are carried over.
    insert into public.shopping_lists(household_id, name)
    select v_target_id, name
    from public.shopping_lists
    where household_id = p_source_household_id
    order by created_at, name;
    get diagnostics v_list_count = row_count;

    -- Copy inventory as a catalog/template: quantities and prices start at
    -- zero/empty, expiry dates are cleared, and status is inactive to avoid
    -- triggering automatic shopping shortages immediately after the clone.
    for v_store in
      select *
      from public.inventory_items
      where household_id = p_source_household_id
      order by created_at nulls last, name
    loop
      select coalesce(
        array_agg((v_store_map ->> pref.store_id::text)::uuid order by pref.ordinality),
        '{}'::uuid[]
      )
      into v_preferred_store_ids
      from unnest(coalesce(v_store.preferred_store_ids, '{}'::uuid[]))
        with ordinality as pref(store_id, ordinality)
      where v_store_map ? pref.store_id::text;

      v_preferred_store_id := null;
      if v_store.preferred_store_id is not null and v_store_map ? v_store.preferred_store_id::text then
        v_preferred_store_id := (v_store_map ->> v_store.preferred_store_id::text)::uuid;
      end if;

      insert into public.inventory_items(
        household_id, name, quantity, unit, minimum_quantity, updated_at,
        preferred_store_id, category, status, expiry_date, image_url,
        price, notes, preferred_store_ids
      )
      values (
        v_target_id, v_store.name, 0, v_store.unit, v_store.minimum_quantity, now(),
        v_preferred_store_id, v_store.category, 'inactive', null, v_store.image_url,
        null, v_store.notes, coalesce(v_preferred_store_ids, '{}'::uuid[])
      );

      v_inventory_count := v_inventory_count + 1;
    end loop;

    -- Copy recipe definitions and ingredients, remapping recipe IDs.
    for v_recipe in
      select id, name, servings, notes
      from public.recipes
      where household_id = p_source_household_id
      order by created_at, name
    loop
      insert into public.recipes(household_id, name, servings, notes)
      values (v_target_id, v_recipe.name, v_recipe.servings, v_recipe.notes)
      returning id into v_new_recipe_id;

      v_recipe_map := v_recipe_map || jsonb_build_object(v_recipe.id::text, v_new_recipe_id::text);
      v_recipe_count := v_recipe_count + 1;

      insert into public.recipe_ingredients(household_id, recipe_id, name, quantity, unit)
      select v_target_id, v_new_recipe_id, name, quantity, unit
      from public.recipe_ingredients
      where household_id = p_source_household_id
        and recipe_id = v_recipe.id;

      get diagnostics v_ingredient_count = row_count;
      -- v_ingredient_count is reset per recipe, so aggregate it separately.
      v_ingredient_count := v_ingredient_count;
    end loop;

    -- Recount ingredient rows after all recipe inserts.
    select count(*)::integer into v_ingredient_count
    from public.recipe_ingredients
    where household_id = v_target_id;
  end if;

  insert into public.account_activity_logs(
    household_id, target_user_id, actor_user_id, action, details
  )
  values (
    v_target_id,
    p_actor_user_id,
    p_actor_user_id,
    case when p_source_household_id is null then 'HOUSEHOLD_CREATED' else 'HOUSEHOLD_CLONED' end,
    jsonb_build_object(
      'household_name', v_name,
      'source_household_id', p_source_household_id,
      'source_household_name', v_source_name,
      'copied', jsonb_build_object(
        'inventory_items', v_inventory_count,
        'shopping_categories', v_category_count,
        'shopping_stores', v_store_count,
        'shopping_lists', v_list_count,
        'recipes', v_recipe_count,
        'recipe_ingredients', v_ingredient_count
      )
    )
  );

  return jsonb_build_object(
    'household_id', v_target_id,
    'household_name', v_name,
    'source_household_id', p_source_household_id,
    'copied', jsonb_build_object(
      'inventory_items', v_inventory_count,
      'shopping_categories', v_category_count,
      'shopping_stores', v_store_count,
      'shopping_lists', v_list_count,
      'recipes', v_recipe_count,
      'recipe_ingredients', v_ingredient_count
    )
  );
end;
$function$;

revoke all on function public.admin_setup_household(uuid, text, uuid, uuid) from public, anon, authenticated;
grant execute on function public.admin_setup_household(uuid, text, uuid, uuid) to service_role;
