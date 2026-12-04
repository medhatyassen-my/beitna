-- Add a household-scoped administrator role.
-- HOUSEHOLD_ADMIN manages one home's operational data but never global accounts/homes.

alter table public.household_members
  drop constraint if exists household_members_role_check;
alter table public.household_members
  add constraint household_members_role_check
  check (role = any (array['ADMIN'::text,'HOUSEHOLD_ADMIN'::text,'SHOPPING_SHORTAGES'::text,'PENDING'::text]));

alter table public.household_member_roles
  drop constraint if exists household_member_roles_role_check;
alter table public.household_member_roles
  add constraint household_member_roles_role_check
  check (role = any (array['ADMIN'::text,'HOUSEHOLD_ADMIN'::text,'SHOPPING_SHORTAGES'::text,'KITCHEN'::text]));

create or replace function public.has_household_role(p_household_id uuid, p_role text)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and p_role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES','KITCHEN')
    and public.is_household_member(p_household_id)
    and exists (
      select 1
      from public.household_member_roles r
      where r.household_id = p_household_id
        and r.user_id = auth.uid()
        and r.role = p_role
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
            and r.role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES','KITCHEN')
        )
    );
$function$;

create or replace function public.is_household_admin(p_household_id uuid)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select public.has_household_role(p_household_id,'ADMIN')
      or public.has_household_role(p_household_id,'HOUSEHOLD_ADMIN');
$function$;

create or replace function public.can_manage_shopping(p_household_id uuid)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select public.is_household_admin(p_household_id)
      or public.has_household_role(p_household_id,'SHOPPING_SHORTAGES');
$function$;

create or replace function public.get_household_role(p_household_id uuid)
returns text
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select case
    when public.has_household_role(p_household_id,'ADMIN') then 'ADMIN'
    when public.has_household_role(p_household_id,'HOUSEHOLD_ADMIN') then 'HOUSEHOLD_ADMIN'
    when public.has_household_role(p_household_id,'SHOPPING_SHORTAGES') then 'SHOPPING_SHORTAGES'
    when public.has_household_role(p_household_id,'KITCHEN') then 'KITCHEN'
    else 'PENDING'
  end;
$function$;

create or replace function public.seed_household_member_role()
returns trigger
language plpgsql
security definer
set search_path to 'pg_catalog', 'public'
as $function$
begin
  if new.role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES') then
    insert into public.household_member_roles(household_id,user_id,role)
    values(new.household_id,new.user_id,new.role)
    on conflict (household_id,user_id,role) do nothing;
  end if;
  return new;
end;
$function$;

-- Keep the legacy helper coherent even though direct client execution is revoked.
create or replace function public.assign_household_role(p_household_id uuid, p_user_id uuid, p_role text)
returns void
language plpgsql
security definer
set search_path to 'public', 'auth'
as $function$
begin
  if auth.uid() is null or not public.is_household_admin(p_household_id) then
    raise exception 'يتطلب تعيين الأدوار صلاحية مدير المنزل';
  end if;
  if p_role not in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES','PENDING') then
    raise exception 'الدور غير صالح';
  end if;
  if not exists(
    select 1 from public.household_members
    where household_id=p_household_id and user_id=p_user_id
  ) then
    raise exception 'المستخدم ليس عضوًا في هذا المنزل';
  end if;
  if p_user_id=auth.uid() and p_role not in ('ADMIN','HOUSEHOLD_ADMIN') then
    raise exception 'لا يمكن إزالة صلاحية إدارة المنزل من حسابك الحالي';
  end if;
  if p_role not in ('ADMIN','HOUSEHOLD_ADMIN')
     and exists(
       select 1 from public.household_member_roles
       where household_id=p_household_id and user_id=p_user_id
         and role in ('ADMIN','HOUSEHOLD_ADMIN')
     )
     and (
       select count(*) from public.household_member_roles
       where household_id=p_household_id and role in ('ADMIN','HOUSEHOLD_ADMIN')
     ) <= 1 then
    raise exception 'يجب أن يبقى مدير منزل واحد على الأقل';
  end if;

  update public.household_members
  set role=p_role, is_active=(p_role<>'PENDING')
  where household_id=p_household_id and user_id=p_user_id;

  delete from public.household_member_roles
  where household_id=p_household_id and user_id=p_user_id;

  if p_role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES') then
    insert into public.household_member_roles(household_id,user_id,role)
    values(p_household_id,p_user_id,p_role);
  end if;

  insert into public.activity_logs(
    household_id,actor_id,actor_name,actor_email,action,entity_table,entity_id,entity_name
  )
  select p_household_id,auth.uid(),
    coalesce(nullif(u.raw_user_meta_data->>'full_name',''),
             nullif(u.raw_user_meta_data->>'name',''),
             split_part(u.email,'@',1),'ADMIN'),
    u.email,'ROLE_ASSIGNED','household_members',p_user_id::text,p_role
  from auth.users u where u.id=auth.uid();
end;
$function$;

-- Only the primary administrator's account manager may allocate this role.
-- The Edge Function is the sole path exposed to the primary administrator.
