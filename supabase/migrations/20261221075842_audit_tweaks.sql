-- Skip profile changes made by the admin-users function (it writes its own log entry) and last_login updates.
create or replace function public.audit_trg() returns trigger language plpgsql security definer set search_path='' as $$
declare o jsonb; n jsonb; r jsonb; ch jsonb;
begin
  -- user management is logged by the admin-users function itself
  if tg_table_name = 'profiles' and auth.uid() is null then return coalesce(new, old); end if;
  if tg_op <> 'INSERT' then o := to_jsonb(old); end if;
  if tg_op <> 'DELETE' then n := to_jsonb(new); end if;
  r := coalesce(n, o);
  if tg_op = 'UPDATE' then
    select jsonb_object_agg(key, jsonb_build_object('from', o->key, 'to', value)) into ch
      from jsonb_each(n) where (o->key) is distinct from value and key not in ('updated_at','updated_by','last_login');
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
revoke all on function public.audit_trg() from anon, public;
