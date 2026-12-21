-- Vaccinator Resource Hub: Performance dashboard (attendance, compliance, coverage, defaulters, zero-dose)
-- Paste this whole file into Supabase → SQL Editor → New query, then click Run. Safe to run more than once.
--
-- Supervisors upload the consolidated VR Excel file in Manage → Performance data.
-- perf_people: one row per vaccinator name found in the file (name + district + UC),
--              linked by a supervisor to that person's hub account (profile_id).
-- perf_months: that person's numbers for one month, all sheets together in one JSON value.
-- A vaccinator can read only the rows linked to their own account. Supervisors and admins read and write all.

create table if not exists public.perf_people (
  id uuid primary key default gen_random_uuid(),
  key text not null unique,                 -- lower-case "name|district|uc", used to match rows on every upload
  name text not null,
  district text,
  uc text,
  center text,                              -- latest center seen in the file
  profile_id uuid references public.profiles on delete set null,
  updated_at timestamptz not null default now()
);
create index if not exists perf_people_profile_idx on public.perf_people (profile_id);

create table if not exists public.perf_months (
  person_id uuid not null references public.perf_people on delete cascade,
  month date not null,                      -- first day of the month
  data jsonb not null default '{}'::jsonb,  -- {center, att, comp, cov, ag, def, zd}
  updated_at timestamptz not null default now(),
  primary key (person_id, month)
);

-- When the file was last uploaded, and by whom (shown on the dashboard).
create table if not exists public.perf_uploads (
  id uuid primary key default gen_random_uuid(),
  file_name text,
  months text[],
  people int,
  rows int,
  uploaded_by uuid references public.profiles on delete set null,
  uploaded_by_name text,
  uploaded_at timestamptz not null default now()
);

alter table public.perf_people enable row level security;
alter table public.perf_months enable row level security;
alter table public.perf_uploads enable row level security;

drop policy if exists "perf_people read" on public.perf_people;
create policy "perf_people read" on public.perf_people for select to authenticated
  using (public.is_editor() or profile_id = auth.uid());
drop policy if exists "perf_people write" on public.perf_people;
create policy "perf_people write" on public.perf_people for all to authenticated
  using (public.is_editor()) with check (public.is_editor());

drop policy if exists "perf_months read" on public.perf_months;
create policy "perf_months read" on public.perf_months for select to authenticated
  using (public.is_editor() or exists (select 1 from public.perf_people p where p.id = person_id and p.profile_id = auth.uid()));
drop policy if exists "perf_months write" on public.perf_months;
create policy "perf_months write" on public.perf_months for all to authenticated
  using (public.is_editor()) with check (public.is_editor());

drop policy if exists "perf_uploads read" on public.perf_uploads;
create policy "perf_uploads read" on public.perf_uploads for select to authenticated using (true);
drop policy if exists "perf_uploads write" on public.perf_uploads;
create policy "perf_uploads write" on public.perf_uploads for insert to authenticated with check (public.is_editor());
