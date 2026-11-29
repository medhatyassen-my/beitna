-- بيتنا: Supabase schema
-- Run this entire script in Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.households (
 id uuid primary key default gen_random_uuid(),
 name text not null,
 invite_code text not null unique default upper(substr(encode(gen_random_bytes(8),'hex'),1,8)),
 created_at timestamptz not null default now()
);
create table if not exists public.household_members (
 household_id uuid not null references public.households(id) on delete cascade,
 user_id uuid not null references auth.users(id) on delete cascade,
 role text not null default 'member' check (role in ('owner','member')),
 created_at timestamptz not null default now(),
 primary key(household_id,user_id)
);
create table if not exists public.recipes (
 id uuid primary key default gen_random_uuid(),
 household_id uuid not null references public.households(id) on delete cascade,
 name text not null,
 servings integer not null default 4 check(servings > 0),
 notes text,
 created_at timestamptz not null default now(),
 unique(household_id,name)
);
create table if not exists public.recipe_ingredients (
 id uuid primary key default gen_random_uuid(),
 household_id uuid not null references public.households(id) on delete cascade,
 recipe_id uuid not null references public.recipes(id) on delete cascade,
 name text not null,
 quantity numeric(12,3) not null default 0,
 unit text not null default 'وحدة'
);
create table if not exists public.inventory_items (
 id uuid primary key default gen_random_uuid(),
 household_id uuid not null references public.households(id) on delete cascade,
 name text not null,
 quantity numeric(12,3) not null default 0,
 unit text not null default 'وحدة',
 minimum_quantity numeric(12,3) not null default 0,
 updated_at timestamptz not null default now(),
 unique(household_id,name)
);
create table if not exists public.shopping_items (
 id uuid primary key default gen_random_uuid(),
 household_id uuid not null references public.households(id) on delete cascade,
 name text not null,
 quantity numeric(12,3) not null default 1,
 unit text not null default 'وحدة',
 created_at timestamptz not null default now()
);
create table if not exists public.meal_plans (
 id uuid primary key default gen_random_uuid(),
 household_id uuid not null references public.households(id) on delete cascade,
 meal_date date not null,
 recipe_id uuid references public.recipes(id) on delete set null,
 servings integer not null default 4,
 created_at timestamptz not null default now(),
 unique(household_id,meal_date)
);

create or replace function public.is_household_member(p_household_id uuid)
returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.household_members m where m.household_id=p_household_id and m.user_id=auth.uid()); $$;

create or replace function public.create_household(p_name text)
returns json language plpgsql security definer set search_path=public
as $$
declare h public.households;
begin
 if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
 if exists(select 1 from public.household_members where user_id=auth.uid()) then raise exception 'هذا الحساب مرتبط ببيت بالفعل'; end if;
 insert into public.households(name) values(coalesce(nullif(trim(p_name),''),'بيتنا')) returning * into h;
 insert into public.household_members(household_id,user_id,role) values(h.id,auth.uid(),'owner');
 return json_build_object('id',h.id,'name',h.name,'invite_code',h.invite_code);
end; $$;

create or replace function public.join_household(p_invite_code text)
returns json language plpgsql security definer set search_path=public
as $$
declare h public.households;
begin
 if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
 select * into h from public.households where invite_code=upper(trim(p_invite_code));
 if h.id is null then raise exception 'رمز الدعوة غير صحيح'; end if;
 if exists(select 1 from public.household_members where user_id=auth.uid()) then raise exception 'هذا الحساب مرتبط ببيت بالفعل'; end if;
 insert into public.household_members(household_id,user_id,role) values(h.id,auth.uid(),'member');
 return json_build_object('id',h.id,'name',h.name);
end; $$;

create or replace function public.mark_shopping_item_purchased(p_item_id uuid)
returns void language plpgsql security definer set search_path=public
as $$
declare it public.shopping_items;
begin
 select * into it from public.shopping_items where id=p_item_id;
 if it.id is null or not public.is_household_member(it.household_id) then raise exception 'العنصر غير موجود أو غير مصرح'; end if;
 insert into public.inventory_items(household_id,name,quantity,unit,minimum_quantity,updated_at)
 values(it.household_id,it.name,it.quantity,it.unit,0,now())
 on conflict(household_id,name) do update set quantity=public.inventory_items.quantity+excluded.quantity,unit=excluded.unit,updated_at=now();
 delete from public.shopping_items where id=p_item_id;
end; $$;

alter table public.households enable row level security;
alter table public.household_members enable row level security;
alter table public.recipes enable row level security;
alter table public.recipe_ingredients enable row level security;
alter table public.inventory_items enable row level security;
alter table public.shopping_items enable row level security;
alter table public.meal_plans enable row level security;

create policy "members read own household" on public.households for select using(public.is_household_member(id));
create policy "members read memberships" on public.household_members for select using(public.is_household_member(household_id));
create policy "members manage recipes" on public.recipes for all using(public.is_household_member(household_id)) with check(public.is_household_member(household_id));
create policy "members manage ingredients" on public.recipe_ingredients for all using(public.is_household_member(household_id)) with check(public.is_household_member(household_id));
create policy "members manage inventory" on public.inventory_items for all using(public.is_household_member(household_id)) with check(public.is_household_member(household_id));
create policy "members manage shopping" on public.shopping_items for all using(public.is_household_member(household_id)) with check(public.is_household_member(household_id));
create policy "members manage meal plans" on public.meal_plans for all using(public.is_household_member(household_id)) with check(public.is_household_member(household_id));

grant usage on schema public to authenticated;
grant select on public.households,public.household_members to authenticated;
grant select,insert,update,delete on public.recipes,public.recipe_ingredients,public.inventory_items,public.shopping_items,public.meal_plans to authenticated;
grant execute on function public.create_household(text) to authenticated;
grant execute on function public.join_household(text) to authenticated;
grant execute on function public.mark_shopping_item_purchased(uuid) to authenticated;

-- Realtime: enable these tables in Database > Publications > supabase_realtime if not already enabled.
