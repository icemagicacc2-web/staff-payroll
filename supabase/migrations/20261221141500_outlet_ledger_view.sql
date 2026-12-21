-- Outlet S-Ledger, view only: an outlet login may read the inputs of its own outlet's ledger
-- (basic salary, leave-allowed flag, opening balances, extra/bonus/debit) so it can show
-- salary, old balance and balance due. Nothing here lets an outlet change these values,
-- and it never returns another outlet's data.
create or replace function public.outlet_ledger_inputs(p_ym text) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare o text := public.my_outlet(); pv text;
begin
  if o is null then raise exception 'Only an outlet login can use this.'; end if;
  if p_ym !~ '^\d{4}-\d{2}$' then raise exception 'Bad month.'; end if;
  pv := to_char((p_ym || '-01')::date - interval '1 month', 'YYYY-MM');
  return jsonb_build_object(
    'staff',  coalesce((select jsonb_object_agg(code, jsonb_build_object('basic', basic, 'allow2', allow2)) from public.staff where outlet_id = o), '{}'::jsonb),
    'close',  coalesce((select jsonb_object_agg(code, bal) from public.closes where outlet_id = o and ym = pv), '{}'::jsonb),
    'import', coalesce((select jsonb_object_agg(code, amount) from public.obal where outlet_id = o and ym = p_ym and src = 'import'), '{}'::jsonb),
    'manual', coalesce((select jsonb_object_agg(code, amount) from public.obal where outlet_id = o and ym = p_ym and src = 'manual'), '{}'::jsonb),
    'adj',    coalesce((select jsonb_object_agg(code, jsonb_build_object('extra', extra, 'bonus', bonus, 'debit', debit)) from public.adj where outlet_id = o and ym = p_ym), '{}'::jsonb));
end $$;
revoke all on function public.outlet_ledger_inputs(text) from public, anon;
grant execute on function public.outlet_ledger_inputs(text) to authenticated;
