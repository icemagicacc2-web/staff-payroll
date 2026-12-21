-- Daily controls: staff status, absence mark, today-only editing for outlets,
-- correction requests and date-wise edit grants. Existing payroll data is unchanged.

-- ---------- staff status (active / on leave / inactive) ----------
alter table public.staff add column if not exists status text not null default 'active'
  check (status in ('active','leave','inactive'));
update public.staff set status = 'inactive' where active = false and status <> 'inactive';

-- keep the old "active" flag and the new status in step
create or replace function public.staff_status_sync() returns trigger language plpgsql set search_path='' as $$
begin
  if tg_op = 'INSERT' then
    if new.status = 'inactive' or new.active = false then new.status := 'inactive'; new.active := false; end if;
  elsif new.status is distinct from old.status then
    new.active := new.status <> 'inactive';
  elsif new.active is distinct from old.active then
    new.status := case when new.active then 'active' else 'inactive' end;
  end if;
  return new;
end $$;
create trigger staff_status_sync before insert or update on public.staff for each row execute function public.staff_status_sync();

-- ---------- outlet day rules ----------
create or replace function public.today_ist() returns date language sql stable set search_path='' as
$$ select (now() at time zone 'Asia/Kolkata')::date $$;

create table public.edit_grants(
  id uuid primary key default gen_random_uuid(),
  outlet_id text not null references public.outlets(id) on update cascade,
  day date not null, expires_at timestamptz not null, note text not null default '',
  granted_by uuid, created_at timestamptz not null default now(), revoked boolean not null default false);
create index on public.edit_grants(outlet_id, day);

create table public.correction_requests(
  id uuid primary key default gen_random_uuid(),
  outlet_id text not null references public.outlets(id) on update cascade,
  ym text not null, day date not null, code text not null default '', message text not null,
  status text not null default 'open' check (status in ('open','granted','fixed','rejected')),
  reply text not null default '', created_by uuid, created_at timestamptz not null default now(),
  resolved_by uuid, resolved_at timestamptz);
create index on public.correction_requests(outlet_id, status);

alter table public.edit_grants enable row level security;
alter table public.correction_requests enable row level security;
create policy grants_read on public.edit_grants for select to authenticated using (public.can_read(outlet_id));
create policy requests_read on public.correction_requests for select to authenticated using (public.can_read(outlet_id));
create trigger audit after insert or update or delete on public.edit_grants for each row execute function public.audit_trg();
create trigger audit after insert or update or delete on public.correction_requests for each row execute function public.audit_trg();

create or replace function public.day_granted(p_outlet text, p_day date) returns boolean language sql stable security definer set search_path='' as
$$ select exists(select 1 from public.edit_grants where outlet_id = p_outlet and day = p_day and not revoked and expires_at > now()) $$;

-- may an outlet login put this mark on this day? (Accounts are not limited by day)
create or replace function public.outlet_day_ok(p_outlet text, p_day date, p_mark text) returns boolean language sql stable security definer set search_path='' as
$$ select p_day = public.today_ist()
       or (p_day > public.today_ist() and p_mark in ('L','W',''))
       or public.day_granted(p_outlet, p_day) $$;

-- ---------- entry functions with the day rules ----------
create or replace function public.set_marks(p_outlet text, p_ym text, p_items jsonb) returns void
language plpgsql security definer set search_path='' as $$
declare it jsonb; c text; dp jsonb; acc boolean := public.is_acc(); dim int; bad text;
begin
  if not public.can_edit(p_outlet, p_ym) then raise exception 'This month is locked for changes.'; end if;
  dim := extract(day from (to_date(p_ym||'-01','YYYY-MM-DD') + interval '1 month - 1 day'));
  for it in select * from jsonb_array_elements(p_items) loop
    c := upper(trim(it->>'code')); dp := coalesce(it->'d', '{}');
    if not acc and not exists(select 1 from public.staff where outlet_id = p_outlet and code = c) then
      raise exception 'Staff % is not on this outlet''s roll.', c; end if;
    if exists(select 1 from jsonb_each_text(dp) e where e.key !~ '^(0[1-9]|[12][0-9]|3[01])$' or e.key::int > dim or e.value not in ('','P','H','L','W','A')) then
      raise exception 'Bad attendance mark.'; end if;
    if not acc then
      if exists(select 1 from jsonb_each_text(dp) e where e.value in ('P','H','W','A','')) and not public.my_perm('attendance')
        then raise exception 'You are not allowed to change attendance.'; end if;
      if exists(select 1 from jsonb_each_text(dp) e where e.value = 'L') and not public.my_perm('leave')
        then raise exception 'You are not allowed to mark leave.'; end if;
      if it ? 'note' and not public.my_perm('remarks') then raise exception 'You are not allowed to change remarks.'; end if;
      select min(e.key) into bad from jsonb_each_text(dp) e
        where not public.outlet_day_ok(p_outlet, to_date(p_ym||'-'||e.key,'YYYY-MM-DD'), e.value);
      if bad is not null then
        raise exception 'Day % is locked. Only today can be changed; send a correction request to Accounts.', bad::int; end if;
    end if;
    insert into public.sheets(outlet_id, ym, code, d, note, updated_by)
    values (p_outlet, p_ym, c,
      (select coalesce(jsonb_object_agg(key, value), '{}') from jsonb_each(dp) where value <> to_jsonb(''::text)),
      coalesce(it->>'note',''), auth.uid())
    on conflict (outlet_id, ym, code) do update set
      d = (select coalesce(jsonb_object_agg(key, value), '{}') from jsonb_each(public.sheets.d || dp) where value <> to_jsonb(''::text)),
      note = case when it ? 'note' then coalesce(it->>'note','') else public.sheets.note end,
      updated_at = now(), updated_by = auth.uid();
  end loop;
  perform public.ensure_month(p_outlet, p_ym);
end $$;

create or replace function public.save_payment(p jsonb) returns uuid language plpgsql security definer set search_path='' as $$
declare o text := p->>'outlet_id'; y text := p->>'ym'; old public.payments; nid uuid; acc boolean := public.is_acc();
begin
  if (p->>'id') is not null then
    select * into old from public.payments where id = (p->>'id')::uuid;
    if not found then raise exception 'Payment not found.'; end if;
    o := old.outlet_id; y := old.ym;
  end if;
  if not public.can_edit(o, y) then raise exception 'This month is locked for changes.'; end if;
  if to_char((p->>'date')::date, 'YYYY-MM') <> y then raise exception 'The date must be in the selected month.'; end if;
  if coalesce((p->>'amt')::numeric, 0) <= 0 then raise exception 'Type the amount.'; end if;
  if not acc then
    if not public.my_perm(case when p->>'kind' = 'adv' then 'advances' else 'payments' end) then
      raise exception 'You are not allowed to add this type of payment.'; end if;
    if not exists(select 1 from public.staff where outlet_id = o and code = upper(p->>'code')) then
      raise exception 'Staff is not on this outlet''s roll.'; end if;
    if not ((p->>'date')::date = public.today_ist() or public.day_granted(o, (p->>'date')::date)) then
      raise exception 'Payments can only be entered for today. Send a correction request to Accounts.'; end if;
    if old.id is not null and not (old.date = public.today_ist() or public.day_granted(o, old.date)) then
      raise exception 'This payment is from an earlier day and is locked. Send a correction request to Accounts.'; end if;
  end if;
  if old.id is not null then
    update public.payments set code = upper(p->>'code'), date = (p->>'date')::date, amt = (p->>'amt')::numeric,
      kind = p->>'kind', mode = coalesce(p->>'mode','Cash'), ref = coalesce(p->>'ref',''), note = coalesce(p->>'note',''),
      updated_at = now(), updated_by = auth.uid() where id = old.id;
    return old.id;
  end if;
  insert into public.payments(outlet_id, ym, code, date, amt, kind, mode, ref, note, created_by, updated_by)
  values (o, y, upper(p->>'code'), (p->>'date')::date, (p->>'amt')::numeric, coalesce(p->>'kind','pay'),
          coalesce(p->>'mode','Cash'), coalesce(p->>'ref',''), coalesce(p->>'note',''), auth.uid(), auth.uid())
  returning id into nid;
  perform public.ensure_month(o, y);
  return nid;
end $$;

create or replace function public.delete_payment(p_id uuid) returns void language plpgsql security definer set search_path='' as $$
declare r public.payments;
begin
  select * into r from public.payments where id = p_id;
  if not found then raise exception 'Payment not found.'; end if;
  if not public.can_edit(r.outlet_id, r.ym) then raise exception 'This month is locked for changes.'; end if;
  if not public.is_acc() then
    if not public.my_perm(case when r.kind = 'adv' then 'advances' else 'payments' end) then
      raise exception 'You are not allowed to delete this payment.'; end if;
    if not (r.date = public.today_ist() or public.day_granted(r.outlet_id, r.date)) then
      raise exception 'This payment is from an earlier day and is locked. Send a correction request to Accounts.'; end if;
  end if;
  update public.payments set deleted = true, updated_at = now(), updated_by = auth.uid() where id = p_id;
end $$;

-- ---------- staff status from the outlet (active <-> on leave) ----------
create or replace function public.set_staff_status(p_outlet text, p_code text, p_status text) returns void
language plpgsql security definer set search_path='' as $$
begin
  if p_status not in ('active','leave','inactive') then raise exception 'Bad status.'; end if;
  if not public.is_acc() then
    if public.my_outlet() is distinct from p_outlet then raise exception 'Not your outlet.'; end if;
    if p_status = 'inactive' then raise exception 'Only Accounts can mark staff as inactive.'; end if;
    if not public.my_perm('leave') then raise exception 'You are not allowed to change leave.'; end if;
    if exists(select 1 from public.staff where outlet_id = p_outlet and code = upper(p_code) and status = 'inactive') then
      raise exception 'Only Accounts can bring back inactive staff.'; end if;
  end if;
  update public.staff set status = p_status, updated_at = now() where outlet_id = p_outlet and code = upper(p_code);
  if not found then raise exception 'Staff not found.'; end if;
end $$;

-- roster for outlets: no salaries, with status
create or replace function public.outlet_roster() returns table(code text, name text, des text, join_date date, exit_date date, active boolean, status text)
language sql stable security definer set search_path='' as
$$ select code, name, des, join_date, exit_date, active, status from public.staff where outlet_id = public.my_outlet() order by code $$;

-- ---------- corrections ----------
create or replace function public.request_correction(p_outlet text, p_day date, p_code text, p_message text) returns uuid
language plpgsql security definer set search_path='' as $$
declare nid uuid;
begin
  if not public.can_read(p_outlet) then raise exception 'Not your outlet.'; end if;
  if coalesce(trim(p_message),'') = '' then raise exception 'Write what needs correcting.'; end if;
  insert into public.correction_requests(outlet_id, ym, day, code, message, created_by)
  values (p_outlet, to_char(p_day,'YYYY-MM'), p_day, upper(coalesce(p_code,'')), trim(p_message), auth.uid()) returning id into nid;
  return nid;
end $$;

create or replace function public.resolve_correction(p_id uuid, p_status text, p_reply text default '', p_hours int default 24) returns void
language plpgsql security definer set search_path='' as $$
declare r public.correction_requests;
begin
  if not public.is_acc() then raise exception 'Only Accounts can do this.'; end if;
  if p_status not in ('granted','fixed','rejected','open') then raise exception 'Bad status.'; end if;
  select * into r from public.correction_requests where id = p_id;
  if not found then raise exception 'Request not found.'; end if;
  if p_status = 'granted' then
    insert into public.edit_grants(outlet_id, day, expires_at, note, granted_by)
    values (r.outlet_id, r.day, now() + make_interval(hours => greatest(1, least(p_hours, 168))), 'Correction request: '||r.message, auth.uid());
  end if;
  update public.correction_requests set status = p_status, reply = coalesce(p_reply,''), resolved_by = auth.uid(), resolved_at = now() where id = p_id;
end $$;

create or replace function public.grant_edit(p_outlet text, p_day date, p_hours int, p_note text default '') returns uuid
language plpgsql security definer set search_path='' as $$
declare nid uuid;
begin
  if not public.is_acc() then raise exception 'Only Accounts can do this.'; end if;
  insert into public.edit_grants(outlet_id, day, expires_at, note, granted_by)
  values (p_outlet, p_day, now() + make_interval(hours => greatest(1, least(p_hours, 168))), coalesce(p_note,''), auth.uid()) returning id into nid;
  return nid;
end $$;

create or replace function public.revoke_edit(p_id uuid) returns void language plpgsql security definer set search_path='' as $$
begin
  if not public.is_acc() then raise exception 'Only Accounts can do this.'; end if;
  update public.edit_grants set revoked = true where id = p_id;
end $$;

revoke all on all functions in schema public from anon, public;
grant execute on all functions in schema public to authenticated;
revoke execute on function public.ensure_month(text, text) from authenticated;
revoke execute on function public.audit_trg() from authenticated;
revoke execute on function public.staff_status_sync() from authenticated;

alter publication supabase_realtime add table public.edit_grants, public.correction_requests;
