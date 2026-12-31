-- Run once after supabase-setup.sql. Existing members become read-only viewers.
begin;

lock table public.jobpulse_members in access exclusive mode;
lock table public.jobpulse_jobs in access exclusive mode;

alter table public.jobpulse_members drop constraint jobpulse_members_role_check;
update public.jobpulse_members set role = 'viewer' where role = 'member';
alter table public.jobpulse_members alter column role set default 'viewer';
alter table public.jobpulse_members add constraint jobpulse_members_role_check
  check (role in ('pending', 'viewer', 'admin', 'super_admin'));

drop policy "Approved users can read jobs" on public.jobpulse_jobs;
drop policy "Approved users can add jobs" on public.jobpulse_jobs;
drop policy "Approved users can update jobs" on public.jobpulse_jobs;
drop policy "Approved users can delete jobs" on public.jobpulse_jobs;

create policy "Approved users can read cases" on public.jobpulse_jobs
  for select to authenticated using (public.jobpulse_my_role() in ('viewer', 'admin', 'super_admin'));
create policy "Admins can add cases" on public.jobpulse_jobs
  for insert to authenticated with check (public.jobpulse_my_role() in ('admin', 'super_admin'));
create policy "Admins can update cases" on public.jobpulse_jobs
  for update to authenticated using (public.jobpulse_my_role() in ('admin', 'super_admin'))
  with check (public.jobpulse_my_role() in ('admin', 'super_admin'));
create policy "Admins can delete cases" on public.jobpulse_jobs
  for delete to authenticated using (public.jobpulse_my_role() in ('admin', 'super_admin'));

create table public.jobpulse_admin_approvals (
  target_user uuid not null references public.jobpulse_members(user_id) on delete cascade,
  approver uuid not null references public.jobpulse_members(user_id) on delete cascade,
  primary key (target_user, approver)
);
alter table public.jobpulse_admin_approvals enable row level security;
revoke all on public.jobpulse_admin_approvals from anon, authenticated;

drop function public.jobpulse_list_members();
create function public.jobpulse_list_members()
returns table (user_id uuid, email text, role text, super_approved boolean, admin_approved boolean)
language plpgsql security definer set search_path = ''
as $$
begin
  if coalesce(public.jobpulse_my_role(), '') not in ('admin', 'super_admin') then
    raise exception 'Administrator access required';
  end if;
  return query
    select m.user_id, u.email::text, m.role,
      exists (select 1 from public.jobpulse_admin_approvals a
              join public.jobpulse_members approver on approver.user_id = a.approver
              where a.target_user = m.user_id and approver.role = 'super_admin'),
      exists (select 1 from public.jobpulse_admin_approvals a
              join public.jobpulse_members approver on approver.user_id = a.approver
              where a.target_user = m.user_id and approver.role = 'admin')
    from public.jobpulse_members m join auth.users u on u.id = m.user_id
    order by u.email;
end;
$$;

create or replace function public.jobpulse_set_role(target_user uuid, new_role text)
returns void language plpgsql security definer set search_path = ''
as $$
declare
  actor_role text;
  target_role text;
  first_admin boolean;
begin
  lock table public.jobpulse_members in share row exclusive mode;
  actor_role := public.jobpulse_my_role();
  if coalesce(actor_role, '') not in ('admin', 'super_admin') then
    raise exception 'Administrator access required';
  end if;
  if new_role is null or new_role not in ('pending', 'viewer', 'admin') then
    raise exception 'Invalid role';
  end if;
  select role into target_role from public.jobpulse_members where user_id = target_user;
  if target_role is null then raise exception 'User not found'; end if;
  if target_user = auth.uid() or target_role = 'super_admin' then
    raise exception 'Cannot change this account';
  end if;
  if target_role = 'admin' and actor_role <> 'super_admin' then
    raise exception 'Only the super admin can change an admin account';
  end if;
  if new_role = target_role then return; end if;

  if new_role = 'admin' then
    select not exists (select 1 from public.jobpulse_members where role = 'admin')
      into first_admin;
    if first_admin and actor_role = 'super_admin' then
      update public.jobpulse_members set role = 'admin' where user_id = target_user;
      delete from public.jobpulse_admin_approvals where jobpulse_admin_approvals.target_user = jobpulse_set_role.target_user;
      return;
    end if;
    insert into public.jobpulse_admin_approvals (target_user, approver)
      values (jobpulse_set_role.target_user, auth.uid()) on conflict do nothing;
    if exists (
      select 1 from public.jobpulse_admin_approvals a
      join public.jobpulse_members m on m.user_id = a.approver
      where a.target_user = jobpulse_set_role.target_user and m.role = 'super_admin'
    ) and exists (
      select 1 from public.jobpulse_admin_approvals a
      join public.jobpulse_members m on m.user_id = a.approver
      where a.target_user = jobpulse_set_role.target_user and m.role = 'admin'
    ) then
      update public.jobpulse_members set role = 'admin' where user_id = target_user;
      delete from public.jobpulse_admin_approvals where jobpulse_admin_approvals.target_user = jobpulse_set_role.target_user;
    end if;
  else
    update public.jobpulse_members set role = new_role where user_id = target_user;
    delete from public.jobpulse_admin_approvals
      where jobpulse_admin_approvals.target_user = jobpulse_set_role.target_user
         or approver = jobpulse_set_role.target_user;
  end if;
end;
$$;

revoke all on function public.jobpulse_list_members() from public, anon;
grant execute on function public.jobpulse_list_members() to authenticated;

commit;
