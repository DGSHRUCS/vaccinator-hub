-- Vaccinator Resource Hub: database setup (version 2)
-- Paste this whole file into Supabase → SQL Editor → New query, then click Run.
-- Safe to run more than once. On a hub that already has data it upgrades it
-- without deleting any documents, accounts, training modules or progress.

-- ─── People and roles ─────────────────────────────────────────────
-- vaccinator: uses the hub and sees only their own scores
-- supervisor: also uploads materials, builds modules, assesses vaccinators and sees everyone's scores
-- admin:      everything a supervisor can do, plus changing people's roles
create table if not exists public.profiles (
  id uuid primary key references auth.users on delete cascade,
  email text,
  full_name text,
  role text not null default 'vaccinator',
  created_at timestamptz not null default now()
);
alter table public.profiles drop constraint if exists profiles_role_check;
update public.profiles set role = 'admin' where role = 'editor';  -- the old "editor" role becomes admin
alter table public.profiles add constraint profiles_role_check check (role in ('vaccinator', 'supervisor', 'admin'));

-- True for supervisors and admins (they manage content and see everyone's training).
create or replace function public.is_editor() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role in ('supervisor', 'admin'));
$$;

-- True for admins only.
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

-- Every new account gets a profile. The very first account becomes an admin.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name, role)
  values (
    new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name', ''),
    case when exists (select 1 from public.profiles where role = 'admin') then 'vaccinator' else 'admin' end
  );
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- ─── Library ──────────────────────────────────────────────────────
create table if not exists public.resources (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  category text,
  description text,
  kind text not null default 'file' check (kind in ('file', 'link')),
  url text,
  storage_path text,
  file_name text,
  content_type text,
  size_bytes bigint,
  page_count int,
  has_text boolean not null default false,
  added_at timestamptz not null default now(),
  updated_at timestamptz
);
-- Optional Urdu versions, shown when someone switches the hub to Urdu.
alter table public.resources add column if not exists title_ur text;
alter table public.resources add column if not exists description_ur text;
-- The old category name becomes the new fixed one.
update public.resources set category = 'Training Material' where category = 'Training materials';

-- Text pulled out of each PDF page, used by the assistant's search.
create table if not exists public.resource_pages (
  id bigserial primary key,
  resource_id uuid not null references public.resources on delete cascade,
  page int not null,
  content text not null,
  fts tsvector generated always as (to_tsvector('simple', content)) stored
);
create index if not exists resource_pages_resource_idx on public.resource_pages (resource_id, page);
create index if not exists resource_pages_fts_idx on public.resource_pages using gin (fts);

-- Ranked keyword search across pages. Any of the words can match.
create or replace function public.search_pages(q text, rid uuid default null, n int default 8)
returns table (resource_id uuid, title text, page int, snippet text)
language sql stable security invoker set search_path = public as $$
  with words as (
    select distinct w from regexp_split_to_table(lower(q), '[^[:alnum:]°]+') w
    where length(w) > 1 and w not in (
      'the','and','or','of','to','in','on','for','with','is','are','was','be','by','at','as','it',
      'this','that','from','what','which','who','how','when','where','do','does','should','can','my','an','if','about')
  ),
  query as (select to_tsquery('simple', string_agg(quote_literal(w) || ':*', ' | ')) as tsq from words)
  select p.resource_id, r.title, p.page,
         ts_headline('simple', p.content, query.tsq, 'MaxWords=90, MinWords=40, MaxFragments=2') as snippet
  from public.resource_pages p
  join public.resources r on r.id = p.resource_id
  cross join query
  where query.tsq is not null and p.fts @@ query.tsq and (rid is null or p.resource_id = rid)
  order by ts_rank(p.fts, query.tsq) desc
  limit least(greatest(n, 1), 20);
$$;

-- ─── Training ─────────────────────────────────────────────────────
create table if not exists public.modules (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text,
  sort_order int not null default 0,
  steps jsonb not null default '[]',
  updated_at timestamptz default now()
);
alter table public.modules add column if not exists title_ur text;
alter table public.modules add column if not exists description_ur text;

-- Correct quiz answers, kept apart so vaccinators can't read them.
-- q is the question number inside a quiz step (0 = first question).
create table if not exists public.quiz_answers (
  module_id uuid not null references public.modules on delete cascade,
  step_id text not null,
  q int not null default 0,
  answer int not null
);
alter table public.quiz_answers add column if not exists q int not null default 0;
alter table public.quiz_answers drop constraint if exists quiz_answers_pkey;
alter table public.quiz_answers add constraint quiz_answers_pkey primary key (module_id, step_id, q);

-- The old one-question checker is replaced by submit_quiz below.
drop function if exists public.check_quiz_answer(uuid, text, int);

create table if not exists public.progress (
  user_id uuid primary key references auth.users on delete cascade,
  done jsonb not null default '{}',
  modules_done jsonb not null default '{}',
  updated_at timestamptz not null default now()
);

-- Every quiz attempt and its score. Only submit_quiz writes here.
create table if not exists public.quiz_attempts (
  id bigserial primary key,
  user_id uuid not null references auth.users on delete cascade,
  module_id uuid not null references public.modules on delete cascade,
  step_id text not null,
  score int not null,
  correct int not null,
  total int not null,
  passed boolean not null,
  created_at timestamptz not null default now()
);
create index if not exists quiz_attempts_user_idx on public.quiz_attempts (user_id, module_id, step_id);

-- Best score per person per quiz. Uses the reader's own security rules.
create or replace view public.quiz_summary with (security_invoker = true) as
  select user_id, module_id, step_id,
         max(score) as best, count(*)::int as attempts, bool_or(passed) as passed, max(created_at) as last_at
  from public.quiz_attempts
  group by user_id, module_id, step_id;
grant select on public.quiz_summary to authenticated;

-- Scores a quiz on the server (so answers stay hidden), records the attempt and returns the result.
create or replace function public.submit_quiz(p_module uuid, p_step text, p_choices int[]) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_total int; v_correct int; v_wrong int[]; v_pass int; v_score int; v_passed boolean;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select count(*),
         count(*) filter (where a.answer = p_choices[a.q + 1]),
         coalesce(array_agg(a.q order by a.q) filter (where a.answer is distinct from p_choices[a.q + 1]), '{}')
    into v_total, v_correct, v_wrong
    from public.quiz_answers a
   where a.module_id = p_module and a.step_id = p_step;
  if v_total = 0 then raise exception 'This quiz has no answers set'; end if;
  select coalesce(nullif(s->>'passMark', '')::int, 80) into v_pass
    from public.modules m, jsonb_array_elements(m.steps) s
   where m.id = p_module and s->>'id' = p_step;
  v_pass := least(greatest(coalesce(v_pass, 80), 1), 100);
  v_score := round(100.0 * v_correct / v_total);
  v_passed := v_score >= v_pass;
  insert into public.quiz_attempts (user_id, module_id, step_id, score, correct, total, passed)
  values (auth.uid(), p_module, p_step, v_score, v_correct, v_total, v_passed);
  return jsonb_build_object('score', v_score, 'correct', v_correct, 'total', v_total,
                            'passed', v_passed, 'pass_mark', v_pass, 'wrong', to_jsonb(v_wrong));
end $$;
revoke execute on function public.submit_quiz(uuid, text, int[]) from public, anon;
grant execute on function public.submit_quiz(uuid, text, int[]) to authenticated;

-- Supervisor assessments of a vaccinator, scored out of 100.
create table if not exists public.assessments (
  id uuid primary key default gen_random_uuid(),
  vaccinator_id uuid not null references public.profiles on delete cascade,
  assessor_id uuid references auth.users on delete set null,
  assessor_name text,
  title text not null,
  score int not null check (score between 0 and 100),
  assessed_on date not null default current_date,
  comments text,
  file_path text,
  file_name text,
  created_at timestamptz not null default now()
);
create index if not exists assessments_vaccinator_idx on public.assessments (vaccinator_id, assessed_on desc);

-- Counts assistant questions so one person can't run up the bill.
create table if not exists public.chat_log (
  id bigserial primary key,
  user_id uuid not null references auth.users on delete cascade,
  created_at timestamptz not null default now()
);
create index if not exists chat_log_user_idx on public.chat_log (user_id, created_at);

-- ─── Security rules ───────────────────────────────────────────────
alter table public.profiles enable row level security;
alter table public.resources enable row level security;
alter table public.resource_pages enable row level security;
alter table public.modules enable row level security;
alter table public.quiz_answers enable row level security;
alter table public.progress enable row level security;
alter table public.quiz_attempts enable row level security;
alter table public.assessments enable row level security;
alter table public.chat_log enable row level security;

drop policy if exists "See own profile, editors see all" on public.profiles;
create policy "See own profile, editors see all" on public.profiles
  for select to authenticated using (id = auth.uid() or public.is_editor());
drop policy if exists "Editors change roles" on public.profiles;
drop policy if exists "Admins change roles" on public.profiles;
create policy "Admins change roles" on public.profiles
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists "Signed-in users read the library" on public.resources;
create policy "Signed-in users read the library" on public.resources for select to authenticated using (true);
drop policy if exists "Editors manage the library" on public.resources;
create policy "Editors manage the library" on public.resources for all to authenticated using (public.is_editor()) with check (public.is_editor());

drop policy if exists "Signed-in users read page text" on public.resource_pages;
create policy "Signed-in users read page text" on public.resource_pages for select to authenticated using (true);
drop policy if exists "Editors manage page text" on public.resource_pages;
create policy "Editors manage page text" on public.resource_pages for all to authenticated using (public.is_editor()) with check (public.is_editor());

drop policy if exists "Signed-in users read modules" on public.modules;
create policy "Signed-in users read modules" on public.modules for select to authenticated using (true);
drop policy if exists "Editors manage modules" on public.modules;
create policy "Editors manage modules" on public.modules for all to authenticated using (public.is_editor()) with check (public.is_editor());

drop policy if exists "Editors manage quiz answers" on public.quiz_answers;
create policy "Editors manage quiz answers" on public.quiz_answers for all to authenticated using (public.is_editor()) with check (public.is_editor());

drop policy if exists "See own progress, editors see all" on public.progress;
create policy "See own progress, editors see all" on public.progress
  for select to authenticated using (user_id = auth.uid() or public.is_editor());
drop policy if exists "Record own progress" on public.progress;
create policy "Record own progress" on public.progress
  for insert to authenticated with check (user_id = auth.uid());
drop policy if exists "Update own progress" on public.progress;
create policy "Update own progress" on public.progress
  for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists "See own quiz scores, editors see all" on public.quiz_attempts;
create policy "See own quiz scores, editors see all" on public.quiz_attempts
  for select to authenticated using (user_id = auth.uid() or public.is_editor());

drop policy if exists "See own assessments, editors see all" on public.assessments;
create policy "See own assessments, editors see all" on public.assessments
  for select to authenticated using (vaccinator_id = auth.uid() or public.is_editor());
drop policy if exists "Editors add assessments" on public.assessments;
create policy "Editors add assessments" on public.assessments
  for insert to authenticated with check (public.is_editor() and assessor_id = auth.uid());
drop policy if exists "Editors change assessments" on public.assessments;
create policy "Editors change assessments" on public.assessments
  for update to authenticated using (public.is_editor()) with check (public.is_editor());
drop policy if exists "Editors delete assessments" on public.assessments;
create policy "Editors delete assessments" on public.assessments
  for delete to authenticated using (public.is_editor());
-- chat_log has no policies on purpose: only the assistant function writes to it.

-- ─── File storage ─────────────────────────────────────────────────
insert into storage.buckets (id, name, public, file_size_limit)
values ('resources', 'resources', false, 52428800)
on conflict (id) do nothing;

drop policy if exists "Signed-in users open hub files" on storage.objects;
create policy "Signed-in users open hub files" on storage.objects
  for select to authenticated using (bucket_id = 'resources');
drop policy if exists "Editors upload hub files" on storage.objects;
create policy "Editors upload hub files" on storage.objects
  for insert to authenticated with check (bucket_id = 'resources' and public.is_editor());
drop policy if exists "Editors update hub files" on storage.objects;
create policy "Editors update hub files" on storage.objects
  for update to authenticated using (bucket_id = 'resources' and public.is_editor());
drop policy if exists "Editors delete hub files" on storage.objects;
create policy "Editors delete hub files" on storage.objects
  for delete to authenticated using (bucket_id = 'resources' and public.is_editor());

-- Files attached to assessments. Stored as <vaccinator id>/<random>/<file name>,
-- so a vaccinator can open only their own, and supervisors can open all.
insert into storage.buckets (id, name, public, file_size_limit)
values ('assessments', 'assessments', false, 52428800)
on conflict (id) do nothing;

drop policy if exists "Open own assessment files, editors open all" on storage.objects;
create policy "Open own assessment files, editors open all" on storage.objects
  for select to authenticated using (
    bucket_id = 'assessments' and (public.is_editor() or (storage.foldername(name))[1] = auth.uid()::text));
drop policy if exists "Editors upload assessment files" on storage.objects;
create policy "Editors upload assessment files" on storage.objects
  for insert to authenticated with check (bucket_id = 'assessments' and public.is_editor());
drop policy if exists "Editors delete assessment files" on storage.objects;
create policy "Editors delete assessment files" on storage.objects
  for delete to authenticated using (bucket_id = 'assessments' and public.is_editor());

-- ─── Example training module (edit or delete it in the app) ───────
insert into public.modules (id, title, description, sort_order, steps)
select '00000000-0000-4000-8000-000000000001',
  'Example: Cold chain basics',
  'Sample module to show how training works. Edit it to link your own SOP, or delete it.',
  1,
  '[
    {"id":"s1read","kind":"read","title":"Read your cold chain SOP","instructions":"Read the storage and handling SOP for your facility. (Supervisors: link the SOP from the Library in Edit modules.)"},
    {"id":"s2task","kind":"task","title":"Record the refrigerator temperature twice a day","instructions":"Read the thermometer at the start and end of your shift for one full week and write each reading on the temperature log."},
    {"id":"s3quiz","kind":"quiz","title":"Check: cold chain","instructions":"","passMark":80,"questions":[
      {"question":"At what temperature should most routine vaccines be stored in the refrigerator?","options":["Between +2 °C and +8 °C","Below 0 °C","Room temperature (about +25 °C)"]},
      {"question":"When can you use a vial with a vaccine vial monitor (VVM)?","options":["When the inner square is lighter than the outer circle","When the inner square matches or is darker than the outer circle","Whenever the vial is within its expiry date"]}
    ]}
  ]'::jsonb
where not exists (select 1 from public.modules);

insert into public.quiz_answers (module_id, step_id, q, answer)
select '00000000-0000-4000-8000-000000000001', 's3quiz', q, 0 from unnest(array[0, 1]) q
where exists (select 1 from public.modules where id = '00000000-0000-4000-8000-000000000001'
              and steps @> '[{"id":"s3quiz","passMark":80}]')
  and not exists (select 1 from public.quiz_answers where module_id = '00000000-0000-4000-8000-000000000001')
on conflict do nothing;
