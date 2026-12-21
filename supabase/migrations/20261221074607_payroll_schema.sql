-- Tables, helper functions and Row Level Security for the staff payroll app.
create extension if not exists pgcrypto with schema extensions;

create table public.outlets(
  id text primary key, name text not null, ord int not null default 999,
  active boolean not null default true, created_at timestamptz not null default now());

create table public.profiles(
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null, full_name text not null default '',
  role text not null check (role in ('admin','accounts','outlet')),
  outlet_id text references public.outlets(id) on update cascade,
  active boolean not null default true,
  perms jsonb not null default '{"attendance":true,"leave":true,"payments":true,"advances":true,"remarks":true}',
  created_at timestamptz not null default now(), last_login timestamptz,
  check (role <> 'outlet' or outlet_id is not null));

create table public.staff(
  outlet_id text not null references public.outlets(id) on update cascade,
  code text not null, name text not null, des text not null default '',
  basic numeric not null default 0, join_date date, exit_date date,
  active boolean not null default true, allow2 boolean not null default false,
  updated_at timestamptz not null default now(),
  primary key(outlet_id, code));

create table public.months(
  outlet_id text not null references public.outlets(id) on update cascade,
  ym text not null check (ym ~ '^\d{4}-(0[1-9]|1[0-2])$'),
  status text not null default 'open' check (status in ('open','submitted','returned','approved')),
  submitted_at timestamptz, submitted_by uuid, approved_at timestamptz, approved_by uuid,
  return_note text not null default '', totals jsonb,
  updated_at timestamptz not null default now(),
  primary key(outlet_id, ym));

create table public.sheets(
  outlet_id text not null references public.outlets(id) on update cascade,
  ym text not null check (ym ~ '^\d{4}-(0[1-9]|1[0-2])$'),
  code text not null, d jsonb not null default '{}', note text not null default '',
  updated_at timestamptz not null default now(), updated_by uuid,
  primary key(outlet_id, ym, code));

create table public.payments(
  id uuid primary key default gen_random_uuid(),
  outlet_id text not null references public.outlets(id) on update cascade,
  ym text not null, code text not null, date date not null,
  amt numeric not null check (amt > 0), kind text not null check (kind in ('pay','adv')),
  mode text not null default 'Cash', ref text not null default '', note text not null default '',
  deleted boolean not null default false,
  created_by uuid, created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(), updated_by uuid);
create index on public.payments(outlet_id, ym);

create table public.adj(
  outlet_id text not null references public.outlets(id) on update cascade,
  ym text not null, code text not null,
  extra numeric not null default 0, bonus numeric not null default 0, debit numeric not null default 0,
  updated_at timestamptz not null default now(),
  primary key(outlet_id, ym, code));

create table public.obal(
  outlet_id text not null references public.outlets(id) on update cascade,
  ym text not null, code text not null, amount numeric not null default 0,
  src text not null default 'import' check (src in ('import','manual')), file text not null default '',
  updated_at timestamptz not null default now(),
  primary key(outlet_id, ym, code));

create table public.closes(
  outlet_id text not null references public.outlets(id) on update cascade,
  ym text not null, code text not null, name text not null default '',
  days numeric, total numeric, extra numeric, bonus numeric, debit numeric,
  ob numeric, paid numeric, adv numeric, bal numeric not null default 0,
  primary key(outlet_id, ym, code));

create table public.period_locks(
  ym text primary key, locked_by uuid, locked_at timestamptz not null default now());

create table public.settings(key text primary key, value jsonb not null default '{}');

create table public.audit_log(
  id bigint generated always as identity primary key,
  at timestamptz not null default now(), user_id uuid, username text,
  tbl text not null, op text not null, outlet_id text, ym text, rec text, changes jsonb);
create index on public.audit_log(at desc);
create index on public.audit_log(outlet_id, ym);

-- ---------- helpers ----------
create or replace function public.me_role() returns text language sql stable security definer set search_path='' as
$$ select role from public.profiles where id = auth.uid() and active $$;
create or replace function public.is_acc() returns boolean language sql stable security definer set search_path='' as
$$ select coalesce((select role in ('admin','accounts') from public.profiles where id = auth.uid() and active), false) $$;
create or replace function public.is_admin() returns boolean language sql stable security definer set search_path='' as
$$ select coalesce((select role = 'admin' from public.profiles where id = auth.uid() and active), false) $$;
create or replace function public.my_outlet() returns text language sql stable security definer set search_path='' as
$$ select outlet_id from public.profiles where id = auth.uid() and active and role = 'outlet' $$;
create or replace function public.my_perm(k text) returns boolean language sql stable security definer set search_path='' as
$$ select coalesce((select role in ('admin','accounts') or coalesce((perms->>k)::boolean,false) from public.profiles where id = auth.uid() and active), false) $$;
create or replace function public.period_locked(p_ym text) returns boolean language sql stable security definer set search_path='' as
$$ select exists(select 1 from public.period_locks where ym = p_ym) $$;
create or replace function public.month_status(p_outlet text, p_ym text) returns text language sql stable security definer set search_path='' as
$$ select coalesce((select status from public.months where outlet_id = p_outlet and ym = p_ym), 'open') $$;
-- may the caller change entries of this outlet-month?
create or replace function public.can_edit(p_outlet text, p_ym text) returns boolean language sql stable security definer set search_path='' as
$$ select not public.period_locked(p_ym) and (
     (public.is_acc() and public.month_status(p_outlet,p_ym) <> 'approved')
  or (public.my_outlet() = p_outlet and public.month_status(p_outlet,p_ym) in ('open','returned'))) $$;
create or replace function public.can_read(p_outlet text) returns boolean language sql stable security definer set search_path='' as
$$ select public.is_acc() or public.my_outlet() = p_outlet $$;

-- ---------- RLS ----------
alter table public.outlets enable row level security;
alter table public.profiles enable row level security;
alter table public.staff enable row level security;
alter table public.months enable row level security;
alter table public.sheets enable row level security;
alter table public.payments enable row level security;
alter table public.adj enable row level security;
alter table public.obal enable row level security;
alter table public.closes enable row level security;
alter table public.period_locks enable row level security;
alter table public.settings enable row level security;
alter table public.audit_log enable row level security;

create policy outlets_read on public.outlets for select to authenticated using (public.can_read(id));
create policy outlets_write on public.outlets for all to authenticated using (public.is_acc()) with check (public.is_acc());
create policy profiles_read on public.profiles for select to authenticated using (id = auth.uid() or public.is_acc());
create policy staff_acc on public.staff for all to authenticated using (public.is_acc()) with check (public.is_acc());
create policy months_read on public.months for select to authenticated using (public.can_read(outlet_id));
create policy sheets_read on public.sheets for select to authenticated using (public.can_read(outlet_id));
create policy payments_read on public.payments for select to authenticated using (public.can_read(outlet_id));
create policy adj_read on public.adj for select to authenticated using (public.is_acc());
create policy adj_write on public.adj for insert to authenticated with check (public.is_acc() and public.can_edit(outlet_id, ym));
create policy adj_upd on public.adj for update to authenticated using (public.is_acc() and public.can_edit(outlet_id, ym)) with check (public.is_acc() and public.can_edit(outlet_id, ym));
create policy obal_read on public.obal for select to authenticated using (public.is_acc());
create policy obal_write on public.obal for insert to authenticated with check (public.is_acc() and public.can_edit(outlet_id, ym));
create policy obal_upd on public.obal for update to authenticated using (public.is_acc() and public.can_edit(outlet_id, ym)) with check (public.is_acc() and public.can_edit(outlet_id, ym));
create policy obal_del on public.obal for delete to authenticated using (public.is_acc() and public.can_edit(outlet_id, ym));
create policy closes_read on public.closes for select to authenticated using (public.is_acc());
create policy locks_read on public.period_locks for select to authenticated using (public.me_role() is not null);
create policy settings_read on public.settings for select to authenticated using (public.me_role() is not null);
create policy settings_write on public.settings for all to authenticated using (public.is_acc()) with check (public.is_acc());
create policy audit_read on public.audit_log for select to authenticated using (public.is_acc());

revoke all on all tables in schema public from anon;
revoke all on all functions in schema public from anon, public;
grant execute on all functions in schema public to authenticated;
