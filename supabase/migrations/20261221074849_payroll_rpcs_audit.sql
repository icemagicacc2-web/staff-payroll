-- Audit trigger, the functions outlets and Accounts write through, and realtime.
create or replace function public.audit_trg() returns trigger language plpgsql security definer set search_path='' as $$
declare o jsonb; n jsonb; r jsonb; ch jsonb;
begin
  if tg_op <> 'INSERT' then o := to_jsonb(old); end if;
  if tg_op <> 'DELETE' then n := to_jsonb(new); end if;
  r := coalesce(n, o);
  if tg_op = 'UPDATE' then
    select jsonb_object_agg(key, jsonb_build_object('from', o->key, 'to', value)) into ch
      from jsonb_each(n) where (o->key) is distinct from value and key not in ('updated_at','updated_by');
    if ch is null then return new; end if;
    if tg_table_name = 'sheets' and ch ? 'd' then
      ch := (ch - 'd') || jsonb_build_object('days', (select jsonb_object_agg(k, jsonb_build_object('from', o->'d'->k, 'to', n->'d'->k))
        from (select jsonb_object_keys(o->'d') k union select jsonb_object_keys(n->'d')) x where (o->'d'->k) is distinct from (n->'d'->k)));
    end if;
  elsif tg_op = 'INSERT' then ch := n - 'updated_at' - 'updated_by' - 'created_at';
  else ch := o; end if;
  insert into public.audit_log(user_id, username, tbl, op, outlet_id, ym, rec, changes)
  values (auth.uid(), (select username from public.profiles where id = auth.uid()), tg_table_name, tg_op,
          coalesce(r->>'outlet_id', case when tg_table_name='outlets' then r->>'id' end), r->>'ym',
          coalesce(r->>'code', r->>'username', r->>'key', r->>'name', r->>'ym'), ch);
  return coalesce(new, old);
end $$;

do $$ declare t text; begin
  foreach t in array array['outlets','profiles','staff','months','sheets','payments','adj','obal','period_locks','settings'] loop
    execute format('create trigger audit after insert or update or delete on public.%I for each row execute function public.audit_trg()', t);
  end loop;
end $$;

create or replace function public.ensure_month(p_outlet text, p_ym text) returns void language sql security definer set search_path='' as
$$ insert into public.months(outlet_id, ym) values (p_outlet, p_ym) on conflict do nothing $$;

-- items: [{code, d:{"01":"P",...}, note?}]  ('' clears a day)
create or replace function public.set_marks(p_outlet text, p_ym text, p_items jsonb) returns void
language plpgsql security definer set search_path='' as $$
declare it jsonb; c text; dp jsonb; acc boolean := public.is_acc(); dim int;
begin
  if not public.can_edit(p_outlet, p_ym) then raise exception 'This month is locked for changes.'; end if;
  dim := extract(day from (to_date(p_ym||'-01','YYYY-MM-DD') + interval '1 month - 1 day'));
  for it in select * from jsonb_array_elements(p_items) loop
    c := upper(trim(it->>'code')); dp := coalesce(it->'d', '{}');
    if not acc and not exists(select 1 from public.staff where outlet_id = p_outlet and code = c) then
      raise exception 'Staff % is not on this outlet''s roll.', c; end if;
    if exists(select 1 from jsonb_each_text(dp) e where e.key !~ '^(0[1-9]|[12][0-9]|3[01])$' or e.key::int > dim or e.value not in ('','P','H','L','W')) then
      raise exception 'Bad attendance mark.'; end if;
    if not acc then
      if exists(select 1 from jsonb_each_text(dp) e where e.value in ('P','H','W','')) and not public.my_perm('attendance')
        then raise exception 'You are not allowed to change attendance.'; end if;
      if exists(select 1 from jsonb_each_text(dp) e where e.value = 'L') and not public.my_perm('leave')
        then raise exception 'You are not allowed to mark leave.'; end if;
      if it ? 'note' and not public.my_perm('remarks') then raise exception 'You are not allowed to change remarks.'; end if;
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

-- p: {id?, outlet_id, ym, code, date, amt, kind, mode, ref, note}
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
  if not public.is_acc() and not public.my_perm(case when r.kind = 'adv' then 'advances' else 'payments' end) then
    raise exception 'You are not allowed to delete this payment.'; end if;
  update public.payments set deleted = true, updated_at = now(), updated_by = auth.uid() where id = p_id;
end $$;

create or replace function public.submit_month(p_outlet text, p_ym text) returns void language plpgsql security definer set search_path='' as $$
begin
  if not public.can_edit(p_outlet, p_ym) then raise exception 'This month is locked for changes.'; end if;
  insert into public.months(outlet_id, ym, status, submitted_at, submitted_by) values (p_outlet, p_ym, 'submitted', now(), auth.uid())
  on conflict (outlet_id, ym) do update set status = 'submitted', submitted_at = now(), submitted_by = auth.uid(), updated_at = now();
end $$;

create or replace function public.set_month_status(p_outlet text, p_ym text, p_status text, p_note text default '') returns void
language plpgsql security definer set search_path='' as $$
begin
  if not public.is_acc() then raise exception 'Only Accounts can do this.'; end if;
  if public.period_locked(p_ym) then raise exception 'Payroll for this month is locked. Unlock it first.'; end if;
  if p_status not in ('open','submitted','returned') then raise exception 'Bad status.'; end if;
  insert into public.months(outlet_id, ym, status, return_note) values (p_outlet, p_ym, p_status, coalesce(p_note,''))
  on conflict (outlet_id, ym) do update set status = p_status,
    return_note = case when p_status = 'returned' then coalesce(p_note,'') else public.months.return_note end, updated_at = now();
end $$;

-- rows: {code:{name,days,total,extra,bonus,debit,ob,paid,adv,bal}}
create or replace function public.approve_month(p_outlet text, p_ym text, p_rows jsonb, p_tot jsonb) returns void
language plpgsql security definer set search_path='' as $$
begin
  if not public.is_acc() then raise exception 'Only Accounts can approve.'; end if;
  if public.period_locked(p_ym) then raise exception 'Payroll for this month is locked. Unlock it first.'; end if;
  delete from public.closes where outlet_id = p_outlet and ym = p_ym;
  insert into public.closes(outlet_id, ym, code, name, days, total, extra, bonus, debit, ob, paid, adv, bal)
  select p_outlet, p_ym, key, coalesce(value->>'name',''), (value->>'days')::numeric, (value->>'total')::numeric, (value->>'extra')::numeric,
         (value->>'bonus')::numeric, (value->>'debit')::numeric, (value->>'ob')::numeric, (value->>'paid')::numeric,
         (value->>'adv')::numeric, coalesce((value->>'bal')::numeric, 0)
  from jsonb_each(p_rows);
  insert into public.months(outlet_id, ym, status, approved_at, approved_by, totals) values (p_outlet, p_ym, 'approved', now(), auth.uid(), p_tot)
  on conflict (outlet_id, ym) do update set status = 'approved', approved_at = now(), approved_by = auth.uid(), totals = p_tot, updated_at = now();
end $$;

create or replace function public.set_period_lock(p_ym text, p_locked boolean) returns void language plpgsql security definer set search_path='' as $$
begin
  if not public.is_acc() then raise exception 'Only Accounts can lock payroll.'; end if;
  if p_locked then insert into public.period_locks(ym, locked_by) values (p_ym, auth.uid()) on conflict do nothing;
  else delete from public.period_locks where ym = p_ym; end if;
end $$;

-- the outlet's own roster, without salaries
create or replace function public.my_roster() returns table(code text, name text, des text, join_date date, exit_date date, active boolean)
language sql stable security definer set search_path='' as
$$ select code, name, des, join_date, exit_date, active from public.staff where outlet_id = public.my_outlet() order by code $$;

create or replace function public.log_login() returns void language plpgsql security definer set search_path='' as $$
declare p public.profiles;
begin
  update public.profiles set last_login = now() where id = auth.uid() returning * into p;
  if found then insert into public.audit_log(user_id, username, tbl, op, outlet_id, rec) values (p.id, p.username, 'session', 'LOGIN', p.outlet_id, p.username); end if;
end $$;

revoke all on all functions in schema public from anon, public;
grant execute on all functions in schema public to authenticated;

alter publication supabase_realtime add table public.outlets, public.staff, public.months, public.sheets, public.payments, public.adj, public.obal, public.closes, public.period_locks, public.settings, public.profiles, public.audit_log;
