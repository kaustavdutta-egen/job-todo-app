-- Temporary fixtures are rolled back; no real user or case is changed.
begin;

insert into auth.users (id, email) values
  ('08e78d76-dc03-4a2d-8fe1-ab858ae322b0', 'case-test-super@example.invalid'),
  ('46d766cb-743d-40a9-b180-a1b1b5462d8e', 'case-test-admin@example.invalid'),
  ('0fae22e3-1f48-4a92-a8dd-dc1161ae1760', 'case-test-viewer@example.invalid');
update public.jobpulse_members set role = 'super_admin'
  where user_id = '08e78d76-dc03-4a2d-8fe1-ab858ae322b0';
update public.jobpulse_members set role = 'admin'
  where user_id = '46d766cb-743d-40a9-b180-a1b1b5462d8e';
insert into public.jobpulse_jobs (id, date, title, status, priority)
  values ('case-test-access-08e78d76', current_date, 'Temporary case', 'pending', 'medium');

set local role authenticated;
select set_config('request.jwt.claim.sub', '0fae22e3-1f48-4a92-a8dd-dc1161ae1760', true);
do $$
declare changed integer;
begin
  if public.jobpulse_my_role() <> 'viewer' then raise exception 'New user is not a viewer'; end if;
  if not exists (select 1 from public.jobpulse_jobs where id = 'case-test-access-08e78d76') then
    raise exception 'Viewer cannot read cases';
  end if;
  begin
    insert into public.jobpulse_jobs (id, date, title, status, priority)
      values ('case-test-denied', current_date, 'Denied', 'pending', 'medium');
    raise exception using errcode = 'P0002', message = 'Viewer can create cases';
  exception when insufficient_privilege then null;
  end;
  update public.jobpulse_jobs set title = 'Unauthorized' where id = 'case-test-access-08e78d76';
  get diagnostics changed = row_count;
  if changed <> 0 then raise exception 'Viewer can update cases'; end if;
  delete from public.jobpulse_jobs where id = 'case-test-access-08e78d76';
  get diagnostics changed = row_count;
  if changed <> 0 then raise exception 'Viewer can delete cases'; end if;
end;
$$;

select set_config('request.jwt.claim.sub', '46d766cb-743d-40a9-b180-a1b1b5462d8e', true);
select public.jobpulse_set_role('0fae22e3-1f48-4a92-a8dd-dc1161ae1760', 'admin');
do $$
begin
  if not exists (select 1 from public.jobpulse_list_members()
                 where user_id = '0fae22e3-1f48-4a92-a8dd-dc1161ae1760'
                   and role = 'viewer' and admin_approved and not super_approved) then
    raise exception 'The first approval incorrectly granted access or was not recorded';
  end if;
end;
$$;

select set_config('request.jwt.claim.sub', '08e78d76-dc03-4a2d-8fe1-ab858ae322b0', true);
select public.jobpulse_set_role('0fae22e3-1f48-4a92-a8dd-dc1161ae1760', 'admin');
do $$
begin
  if not exists (select 1 from public.jobpulse_list_members()
                 where user_id = '0fae22e3-1f48-4a92-a8dd-dc1161ae1760'
                   and role = 'admin') then
    raise exception 'The second approval did not grant admin access';
  end if;
end;
$$;

rollback;
select 'Viewer and double-approval tests passed; all fixtures rolled back' as result;
