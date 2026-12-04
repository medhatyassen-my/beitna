-- Restore a legacy role row left missing by the previously failed
-- non-atomic membership-removal request. The household membership itself
-- remains active, and this migration only restores its matching role.
insert into public.household_member_roles(household_id,user_id,role)
select m.household_id,m.user_id,m.role
from public.household_members m
join public.user_access ua on ua.user_id=m.user_id
where m.household_id='b795a943-938a-40d9-a260-a28a4628cddb'
  and m.user_id='7699d99b-307b-475c-9dd2-ccf64dce9fd9'
  and m.role='SHOPPING_SHORTAGES'
  and m.is_active is true
  and ua.status='ACTIVE'
  and not exists (
    select 1 from public.household_member_roles r
    where r.household_id=m.household_id
      and r.user_id=m.user_id
      and r.role=m.role
  )
on conflict (household_id,user_id,role) do nothing;

insert into public.account_activity_logs(
  household_id,target_user_id,actor_user_id,action,details
)
select
  m.household_id,
  m.user_id,
  '2c9fe254-e03c-4712-8cfa-eaccb8c1f2c5'::uuid,
  'MEMBERSHIP_ROLE_RESTORED',
  jsonb_build_object(
    'role','SHOPPING_SHORTAGES',
    'reason','Restored after an earlier failed membership-removal attempt left the membership row without its role row.'
  )
from public.household_members m
where m.household_id='b795a943-938a-40d9-a260-a28a4628cddb'
  and m.user_id='7699d99b-307b-475c-9dd2-ccf64dce9fd9'
  and exists (
    select 1 from public.household_member_roles r
    where r.household_id=m.household_id and r.user_id=m.user_id and r.role='SHOPPING_SHORTAGES'
  );
