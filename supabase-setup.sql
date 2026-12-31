-- Run once in the Supabase SQL editor. All new accounts start unapproved.
create table public.jobpulse_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'pending'
    check (role in ('pending', 'member', 'admin', 'super_admin'))
);

create table public.jobpulse_jobs (
  id text primary key,
  date date not null,
  time text not null default '',
  title text not null check (length(trim(title)) > 0),
  status text not null check (status in ('pending', 'in-progress', 'completed')),
  priority text not null check (priority in ('low', 'medium', 'high')),
  assignee text not null default '',
  notes text not null default ''
);

create function public.jobpulse_register_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.jobpulse_members (user_id) values (new.id);
  return new;
end;
$$;

create trigger jobpulse_register_user
after insert on auth.users for each row execute function public.jobpulse_register_user();

insert into public.jobpulse_members (user_id)
select id from auth.users on conflict do nothing;

create function public.jobpulse_my_role()
returns text language sql stable security definer set search_path = ''
as $$
  select role from public.jobpulse_members where user_id = auth.uid()
$$;

alter table public.jobpulse_members enable row level security;
alter table public.jobpulse_jobs enable row level security;
revoke all on public.jobpulse_members from anon, authenticated;
grant select on public.jobpulse_members to authenticated;
revoke all on public.jobpulse_jobs from anon, authenticated;
grant select, insert, update, delete on public.jobpulse_jobs to authenticated;

create policy "Read own membership" on public.jobpulse_members
  for select to authenticated using (user_id = auth.uid());
create policy "Approved users can read jobs" on public.jobpulse_jobs
  for select to authenticated using (public.jobpulse_my_role() in ('member', 'admin', 'super_admin'));
create policy "Approved users can add jobs" on public.jobpulse_jobs
  for insert to authenticated with check (public.jobpulse_my_role() in ('member', 'admin', 'super_admin'));
create policy "Approved users can update jobs" on public.jobpulse_jobs
  for update to authenticated using (public.jobpulse_my_role() in ('member', 'admin', 'super_admin'))
  with check (public.jobpulse_my_role() in ('member', 'admin', 'super_admin'));
create policy "Approved users can delete jobs" on public.jobpulse_jobs
  for delete to authenticated using (public.jobpulse_my_role() in ('member', 'admin', 'super_admin'));

create function public.jobpulse_list_members()
returns table (user_id uuid, email text, role text)
language plpgsql security definer set search_path = ''
as $$
begin
  if coalesce(public.jobpulse_my_role(), '') not in ('admin', 'super_admin') then
    raise exception 'Administrator access required';
  end if;
  return query
    select m.user_id, u.email::text, m.role
    from public.jobpulse_members m join auth.users u on u.id = m.user_id
    order by u.email;
end;
$$;

create function public.jobpulse_set_role(target_user uuid, new_role text)
returns void language plpgsql security definer set search_path = ''
as $$
declare
  actor_role text := public.jobpulse_my_role();
  target_role text;
begin
  if actor_role is null or actor_role not in ('admin', 'super_admin') then
    raise exception 'Administrator access required';
  end if;
  if new_role is null or new_role not in ('pending', 'member', 'admin') then
    raise exception 'Invalid role';
  end if;
  select role into target_role from public.jobpulse_members where user_id = target_user for update;
  if target_role is null then raise exception 'User not found'; end if;
  if target_user = auth.uid() or target_role = 'super_admin' then
    raise exception 'Cannot change this account';
  end if;
  if actor_role = 'admin' and (target_role = 'admin' or new_role = 'admin') then
    raise exception 'Only the super admin can manage admins';
  end if;
  update public.jobpulse_members set role = new_role where user_id = target_user;
end;
$$;

create function public.jobpulse_import_jobs(items jsonb, replace_existing boolean)
returns void language plpgsql set search_path = ''
as $$
begin
  if coalesce(public.jobpulse_my_role(), '') not in ('member', 'admin', 'super_admin') then
    raise exception 'Approved account required';
  end if;
  if jsonb_typeof(items) <> 'array' or jsonb_array_length(items) = 0 then
    raise exception 'No jobs to import';
  end if;
  if replace_existing then
    lock table public.jobpulse_jobs in exclusive mode;
    delete from public.jobpulse_jobs;
  end if;
  insert into public.jobpulse_jobs (id, date, time, title, status, priority, assignee, notes)
  select id, date, time, title, status, priority, assignee, notes
  from jsonb_populate_recordset(null::public.jobpulse_jobs, items)
  on conflict (id) do update set
    date = excluded.date, time = excluded.time, title = excluded.title,
    status = excluded.status, priority = excluded.priority,
    assignee = excluded.assignee, notes = excluded.notes;
end;
$$;

revoke all on function public.jobpulse_register_user() from public, anon, authenticated;
revoke all on function public.jobpulse_my_role() from public, anon;
revoke all on function public.jobpulse_list_members() from public, anon;
revoke all on function public.jobpulse_set_role(uuid, text) from public, anon;
revoke all on function public.jobpulse_import_jobs(jsonb, boolean) from public, anon;
grant execute on function public.jobpulse_my_role() to authenticated;
grant execute on function public.jobpulse_list_members() to authenticated;
grant execute on function public.jobpulse_set_role(uuid, text) to authenticated;
grant execute on function public.jobpulse_import_jobs(jsonb, boolean) to authenticated;
