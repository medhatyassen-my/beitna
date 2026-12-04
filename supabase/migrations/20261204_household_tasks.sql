-- Beitna household tasks v1
-- TASKS is a household-scoped standalone role. Assignees can only read their own tasks.
-- Managers (ADMIN, HOUSEHOLD_ADMIN, TASKS) can manage all tasks in their household.

alter table public.household_member_roles
  drop constraint if exists household_member_roles_role_check;
alter table public.household_member_roles
  add constraint household_member_roles_role_check
  check (role = any (array[
    'ADMIN'::text,
    'HOUSEHOLD_ADMIN'::text,
    'SHOPPING_SHORTAGES'::text,
    'KITCHEN'::text,
    'TASKS'::text
  ]));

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
            and r.role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES','KITCHEN','TASKS')
        )
    );
$function$;

create or replace function public.has_household_role(p_household_id uuid, p_role text)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and p_role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES','KITCHEN','TASKS')
    and public.is_household_member(p_household_id)
    and exists (
      select 1
      from public.household_member_roles r
      where r.household_id = p_household_id
        and r.user_id = auth.uid()
        and r.role = p_role
    );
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
    when public.has_household_role(p_household_id,'TASKS') then 'TASKS'
    when public.has_household_role(p_household_id,'SHOPPING_SHORTAGES') then 'SHOPPING_SHORTAGES'
    when public.has_household_role(p_household_id,'KITCHEN') then 'KITCHEN'
    else 'PENDING'
  end;
$function$;

create or replace function public.can_manage_household_tasks(p_household_id uuid)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and (
      public.is_household_admin(p_household_id)
      or public.has_household_role(p_household_id,'TASKS')
    );
$function$;

create table if not exists public.household_tasks (
  id uuid primary key default gen_random_uuid(),
  household_id uuid not null references public.households(id) on delete cascade,
  title text not null check (length(trim(title)) between 1 and 160),
  description text,
  task_type text not null default 'assigned'
    check (task_type in ('assigned','shared')),
  priority text not null default 'normal'
    check (priority in ('low','normal','high','urgent')),
  due_at timestamptz,
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, household_id)
);

create table if not exists public.task_assignments (
  id uuid primary key default gen_random_uuid(),
  task_id uuid not null,
  household_id uuid not null,
  user_id uuid not null,
  assigned_by uuid not null references auth.users(id) on delete restrict,
  assignee_display_name text not null default 'عضو البيت',
  status text not null default 'new'
    check (status in ('new','in_progress','completed')),
  progress_note text,
  assigned_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  completed_at timestamptz,
  constraint task_assignments_task_fk
    foreign key (task_id, household_id)
    references public.household_tasks(id, household_id) on delete cascade,
  constraint task_assignments_member_fk
    foreign key (household_id, user_id)
    references public.household_members(household_id, user_id) on delete cascade,
  unique (task_id, user_id)
);

create table if not exists public.task_activity_logs (
  id uuid primary key default gen_random_uuid(),
  household_id uuid not null,
  task_id uuid not null,
  actor_id uuid references auth.users(id) on delete set null,
  action text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint task_activity_task_fk
    foreign key (task_id, household_id)
    references public.household_tasks(id, household_id) on delete cascade
);

create index if not exists idx_household_tasks_home_due
  on public.household_tasks(household_id, due_at);
create index if not exists idx_task_assignments_user_status
  on public.task_assignments(household_id, user_id, status);
create index if not exists idx_task_assignments_task
  on public.task_assignments(task_id);
create index if not exists idx_task_activity_home_created
  on public.task_activity_logs(household_id, created_at desc);

alter table public.household_tasks enable row level security;
alter table public.task_assignments enable row level security;
alter table public.task_activity_logs enable row level security;

drop policy if exists household_tasks_manager_all on public.household_tasks;
create policy household_tasks_manager_all
  on public.household_tasks
  for all
  to authenticated
  using (public.can_manage_household_tasks(household_id))
  with check (public.can_manage_household_tasks(household_id));

drop policy if exists household_tasks_read_assigned on public.household_tasks;
create policy household_tasks_read_assigned
  on public.household_tasks
  for select
  to authenticated
  using (
    public.is_household_member(household_id)
    and exists (
      select 1
      from public.task_assignments a
      where a.task_id = household_tasks.id
        and a.household_id = household_tasks.household_id
        and a.user_id = auth.uid()
    )
  );

drop policy if exists task_assignments_read_manager_or_self on public.task_assignments;
create policy task_assignments_read_manager_or_self
  on public.task_assignments
  for select
  to authenticated
  using (
    public.can_manage_household_tasks(household_id)
    or (user_id = auth.uid() and public.is_household_member(household_id))
  );

drop policy if exists task_activity_logs_read_manager_or_assignee on public.task_activity_logs;
create policy task_activity_logs_read_manager_or_assignee
  on public.task_activity_logs
  for select
  to authenticated
  using (
    public.can_manage_household_tasks(household_id)
    or exists (
      select 1
      from public.task_assignments a
      where a.task_id = task_activity_logs.task_id
        and a.household_id = task_activity_logs.household_id
        and a.user_id = auth.uid()
    )
  );

grant select on public.household_tasks, public.task_assignments, public.task_activity_logs to authenticated;
grant select, insert, update, delete on public.household_tasks to authenticated;
grant select on public.task_assignments, public.task_activity_logs to authenticated;
grant all on public.household_tasks, public.task_assignments, public.task_activity_logs to service_role;

create or replace function public.can_manage_household_tasks(p_household_id uuid)
returns boolean
language sql
stable
security definer
set search_path to 'pg_catalog', 'public'
as $function$
  select auth.uid() is not null
    and (
      public.is_household_admin(p_household_id)
      or public.has_household_role(p_household_id,'TASKS')
    );
$function$;

create or replace function public.create_household_task(
  p_household_id uuid,
  p_title text,
  p_description text,
  p_task_type text,
  p_priority text,
  p_due_at timestamptz,
  p_assignee_ids uuid[]
)
returns uuid
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth'
as $function$
declare
  v_actor uuid := auth.uid();
  v_task_id uuid;
  v_assignee uuid;
  v_assignee_name text;
  v_valid_count integer;
  v_assignee_count integer;
begin
  if v_actor is null or not public.can_manage_household_tasks(p_household_id) then
    raise exception 'إدارة المهام متاحة لمسؤول المهام أو مدير المنزل فقط';
  end if;
  if p_title is null or length(trim(p_title)) = 0 or length(trim(p_title)) > 160 then
    raise exception 'عنوان المهمة مطلوب ويجب ألا يتجاوز 160 حرفًا';
  end if;
  if p_task_type not in ('assigned','shared') then
    raise exception 'نوع المهمة غير صحيح';
  end if;
  if p_priority not in ('low','normal','high','urgent') then
    raise exception 'أولوية المهمة غير صحيحة';
  end if;
  if p_assignee_ids is null or coalesce(cardinality(p_assignee_ids),0) < 1 or cardinality(p_assignee_ids) > 20 then
    raise exception 'اختر شخصًا واحدًا على الأقل بحد أقصى 20 شخصًا';
  end if;

  select count(distinct x)::integer into v_valid_count
  from unnest(p_assignee_ids) x;
  v_assignee_count := cardinality(p_assignee_ids);
  if v_valid_count <> v_assignee_count then
    raise exception 'لا يمكن تكرار نفس الشخص في المهمة';
  end if;
  if p_task_type = 'assigned' and v_assignee_count <> 1 then
    raise exception 'المهمة المسندة تتطلب مسؤولًا واحدًا فقط';
  end if;
  if p_task_type = 'shared' and v_assignee_count < 2 then
    raise exception 'المهمة المشتركة تتطلب شخصين على الأقل';
  end if;

  select count(distinct m.user_id)::integer into v_valid_count
  from public.household_members m
  join public.user_access ua on ua.user_id = m.user_id
  where m.household_id = p_household_id
    and m.user_id = any(p_assignee_ids)
    and m.is_active is true
    and (m.valid_from is null or m.valid_from <= now())
    and (m.valid_until is null or m.valid_until > now())
    and ua.status = 'ACTIVE'
    and (ua.valid_from is null or ua.valid_from <= now())
    and (ua.valid_until is null or ua.valid_until > now())
    and exists (
      select 1 from public.household_member_roles r
      where r.household_id = m.household_id
        and r.user_id = m.user_id
        and r.role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES','KITCHEN','TASKS')
    );
  if v_valid_count <> v_assignee_count then
    raise exception 'أحد المكلفين ليس عضوًا نشطًا في هذا المنزل';
  end if;

  insert into public.household_tasks(
    household_id,title,description,task_type,priority,due_at,created_by
  )
  values(
    p_household_id,trim(p_title),nullif(trim(coalesce(p_description,'')), ''),
    p_task_type,p_priority,p_due_at,v_actor
  )
  returning id into v_task_id;

  foreach v_assignee in array p_assignee_ids loop
    select coalesce(
      nullif(u.raw_user_meta_data->>'display_name',''),
      nullif(u.raw_user_meta_data->>'full_name',''),
      nullif(u.raw_user_meta_data->>'name',''),
      split_part(coalesce(u.email,''),'@',1),
      'عضو البيت'
    )
    into v_assignee_name
    from auth.users u
    where u.id = v_assignee;

    insert into public.task_assignments(
      task_id,household_id,user_id,assigned_by,assignee_display_name
    )
    values(v_task_id,p_household_id,v_assignee,v_actor,coalesce(v_assignee_name,'عضو البيت'));
  end loop;

  insert into public.task_activity_logs(household_id,task_id,actor_id,action,details)
  values(
    p_household_id,v_task_id,v_actor,'TASK_CREATED',
    jsonb_build_object('title',trim(p_title),'task_type',p_task_type,'priority',p_priority,'assignee_ids',p_assignee_ids)
  );
  return v_task_id;
end;
$function$;

create or replace function public.update_household_task(
  p_task_id uuid,
  p_title text,
  p_description text,
  p_task_type text,
  p_priority text,
  p_due_at timestamptz,
  p_assignee_ids uuid[]
)
returns void
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth'
as $function$
declare
  v_actor uuid := auth.uid();
  v_household_id uuid;
  v_assignee_count integer;
  v_valid_count integer;
  v_assignee uuid;
  v_assignee_name text;
begin
  select household_id into v_household_id
  from public.household_tasks where id=p_task_id for update;
  if v_household_id is null then raise exception 'المهمة غير موجودة'; end if;
  if v_actor is null or not public.can_manage_household_tasks(v_household_id) then
    raise exception 'لا تملك صلاحية تعديل هذه المهمة';
  end if;
  if p_title is null or length(trim(p_title))=0 or length(trim(p_title))>160 then
    raise exception 'عنوان المهمة مطلوب ويجب ألا يتجاوز 160 حرفًا';
  end if;
  if p_task_type not in ('assigned','shared') then raise exception 'نوع المهمة غير صحيح'; end if;
  if p_priority not in ('low','normal','high','urgent') then raise exception 'أولوية المهمة غير صحيحة'; end if;
  if p_assignee_ids is null or cardinality(p_assignee_ids)<1 or cardinality(p_assignee_ids)>20 then
    raise exception 'اختر مكلفًا واحدًا على الأقل';
  end if;
  select count(distinct x)::integer into v_valid_count from unnest(p_assignee_ids) x;
  v_assignee_count:=cardinality(p_assignee_ids);
  if v_valid_count<>v_assignee_count then raise exception 'لا يمكن تكرار نفس الشخص'; end if;
  if p_task_type='assigned' and v_assignee_count<>1 then raise exception 'المهمة المسندة تتطلب مسؤولًا واحدًا'; end if;
  if p_task_type='shared' and v_assignee_count<2 then raise exception 'المهمة المشتركة تتطلب شخصين على الأقل'; end if;

  select count(distinct m.user_id)::integer into v_valid_count
  from public.household_members m
  join public.user_access ua on ua.user_id=m.user_id
  where m.household_id=v_household_id and m.user_id=any(p_assignee_ids)
    and m.is_active is true
    and (m.valid_from is null or m.valid_from<=now())
    and (m.valid_until is null or m.valid_until>now())
    and ua.status='ACTIVE'
    and (ua.valid_from is null or ua.valid_from<=now())
    and (ua.valid_until is null or ua.valid_until>now())
    and exists (
      select 1 from public.household_member_roles r
      where r.household_id=m.household_id and r.user_id=m.user_id
        and r.role in ('ADMIN','HOUSEHOLD_ADMIN','SHOPPING_SHORTAGES','KITCHEN','TASKS')
    );
  if v_valid_count<>v_assignee_count then raise exception 'أحد المكلفين ليس عضوًا نشطًا في هذا المنزل'; end if;

  update public.household_tasks set
    title=trim(p_title),description=nullif(trim(coalesce(p_description,'')), ''),
    task_type=p_task_type,priority=p_priority,due_at=p_due_at,updated_at=now()
  where id=p_task_id;

  delete from public.task_assignments
  where task_id=p_task_id and not (user_id=any(p_assignee_ids));

  foreach v_assignee in array p_assignee_ids loop
    select coalesce(
      nullif(u.raw_user_meta_data->>'display_name',''),
      nullif(u.raw_user_meta_data->>'full_name',''),
      nullif(u.raw_user_meta_data->>'name',''),
      split_part(coalesce(u.email,''),'@',1),
      'عضو البيت'
    ) into v_assignee_name
    from auth.users u where u.id=v_assignee;

    insert into public.task_assignments(task_id,household_id,user_id,assigned_by,assignee_display_name)
    values(p_task_id,v_household_id,v_assignee,v_actor,coalesce(v_assignee_name,'عضو البيت'))
    on conflict(task_id,user_id) do nothing;
  end loop;

  insert into public.task_activity_logs(household_id,task_id,actor_id,action,details)
  values(v_household_id,p_task_id,v_actor,'TASK_UPDATED',
    jsonb_build_object('title',trim(p_title),'task_type',p_task_type,'priority',p_priority,'assignee_ids',p_assignee_ids));
end;
$function$;

create or replace function public.update_household_task_assignment(
  p_assignment_id uuid,
  p_status text,
  p_progress_note text default null
)
returns void
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth'
as $function$
declare
  v_actor uuid := auth.uid();
  v_household uuid;
  v_task_id uuid;
  v_user uuid;
  v_old_status text;
begin
  if v_actor is null then raise exception 'يجب تسجيل الدخول'; end if;
  if p_status not in ('new','in_progress','completed') then raise exception 'حالة المهمة غير صحيحة'; end if;
  select household_id,task_id,user_id,status into v_household,v_task_id,v_user,v_old_status
  from public.task_assignments where id=p_assignment_id for update;
  if v_household is null then raise exception 'التكليف غير موجود'; end if;
  if v_actor<>v_user and not public.can_manage_household_tasks(v_household) then
    raise exception 'يمكنك تحديث المهام المسندة إليك فقط';
  end if;
  if not public.is_household_member(v_household) then
    raise exception 'عضويتك في هذا المنزل غير نشطة';
  end if;

  update public.task_assignments set
    status=p_status,
    progress_note=nullif(trim(coalesce(p_progress_note,'')), ''),
    updated_at=now(),
    completed_at=case when p_status='completed' then now() else null end
  where id=p_assignment_id;

  insert into public.task_activity_logs(household_id,task_id,actor_id,action,details)
  values(v_household,v_task_id,v_actor,'ASSIGNMENT_STATUS_UPDATED',
    jsonb_build_object('user_id',v_user,'from',v_old_status,'to',p_status,'note',nullif(trim(coalesce(p_progress_note,'')),'')));
end;
$function$;

create or replace function public.delete_household_task(p_task_id uuid)
returns void
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth'
as $function$
declare
  v_actor uuid := auth.uid();
  v_household uuid;
begin
  select household_id into v_household from public.household_tasks where id=p_task_id;
  if v_household is null then raise exception 'المهمة غير موجودة'; end if;
  if v_actor is null or not public.can_manage_household_tasks(v_household) then
    raise exception 'لا تملك صلاحية حذف هذه المهمة';
  end if;
  delete from public.household_tasks where id=p_task_id;
end;
$function$;

create or replace function public.list_household_task_members(p_household_id uuid)
returns table(user_id uuid,email text,display_name text,roles text[])
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'auth'
as $function$
begin
  if auth.uid() is null or not public.can_manage_household_tasks(p_household_id) then
    raise exception 'عرض أعضاء المنزل للمهام متاح لمسؤول المهام فقط';
  end if;
  return query
  select
    m.user_id,
    u.email::text,
    coalesce(
      nullif(u.raw_user_meta_data->>'display_name',''),
      nullif(u.raw_user_meta_data->>'full_name',''),
      nullif(u.raw_user_meta_data->>'name',''),
      split_part(coalesce(u.email,''),'@',1),
      'عضو البيت'
    )::text,
    coalesce(array_agg(r.role order by r.role),array[]::text[])
  from public.household_members m
  join auth.users u on u.id=m.user_id
  join public.user_access ua on ua.user_id=m.user_id
  join public.household_member_roles r on r.household_id=m.household_id and r.user_id=m.user_id
  where m.household_id=p_household_id
    and m.is_active is true
    and (m.valid_from is null or m.valid_from<=now())
    and (m.valid_until is null or m.valid_until>now())
    and ua.status='ACTIVE'
    and (ua.valid_from is null or ua.valid_from<=now())
    and (ua.valid_until is null or ua.valid_until>now())
  group by m.user_id,u.email,u.raw_user_meta_data
  order by 3;
end;
$function$;

revoke all on function public.can_manage_household_tasks(uuid) from public, anon;
revoke all on function public.create_household_task(uuid,text,text,text,text,timestamptz,uuid[]) from public, anon;
revoke all on function public.update_household_task(uuid,text,text,text,text,timestamptz,uuid[]) from public, anon;
revoke all on function public.update_household_task_assignment(uuid,text,text) from public, anon;
revoke all on function public.delete_household_task(uuid) from public, anon;
revoke all on function public.list_household_task_members(uuid) from public, anon;
grant execute on function public.can_manage_household_tasks(uuid) to authenticated;
grant execute on function public.create_household_task(uuid,text,text,text,text,timestamptz,uuid[]) to authenticated;
grant execute on function public.update_household_task(uuid,text,text,text,text,timestamptz,uuid[]) to authenticated;
grant execute on function public.update_household_task_assignment(uuid,text,text) to authenticated;
grant execute on function public.delete_household_task(uuid) to authenticated;
grant execute on function public.list_household_task_members(uuid) to authenticated;

