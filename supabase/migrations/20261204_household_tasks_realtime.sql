-- Enable realtime task updates for all clients, while row-level security
-- continues to restrict each household and each assignee.
alter publication supabase_realtime add table public.household_tasks;
alter publication supabase_realtime add table public.task_assignments;
alter publication supabase_realtime add table public.task_activity_logs;
