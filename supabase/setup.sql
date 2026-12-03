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

-- Districts, UCs and centers that people choose from when they sign up.
-- One row per center. Admins manage the list in Manage → Districts, UCs and centers.
create table if not exists public.places (
  id uuid primary key default gen_random_uuid(),
  district text not null check (length(trim(district)) > 0),
  uc text not null check (length(trim(uc)) > 0),
  center text not null check (length(trim(center)) > 0),
  district_ur text,
  uc_ur text,
  center_ur text,
  created_at timestamptz not null default now(),
  unique (district, uc, center)
);

-- Each person's phone number and center (which also gives their UC and district).
alter table public.profiles add column if not exists phone text;
alter table public.profiles add column if not exists place_id uuid references public.places on delete set null;
-- Fixed site or outreach vaccinator.
alter table public.profiles add column if not exists work_type text;
alter table public.profiles drop constraint if exists profiles_work_type_check;
alter table public.profiles add constraint profiles_work_type_check check (work_type in ('fixed', 'outreach'));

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

-- Every new account gets a profile, with the name, phone and center chosen on the sign-up form.
-- The very first account becomes an admin.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  pl uuid;
begin
  begin
    pl := nullif(new.raw_user_meta_data->>'place_id', '')::uuid;
  exception when others then
    pl := null;
  end;
  if pl is not null and not exists (select 1 from public.places where id = pl) then pl := null; end if;
  insert into public.profiles (id, email, full_name, phone, place_id, work_type, role)
  values (
    new.id,
    -- phone accounts log in with a hidden p<number>@phone.vaccinator-hub.invalid address; keep only a real email
    coalesce(nullif(left(trim(coalesce(new.raw_user_meta_data->>'contact_email', '')), 200), ''),
             case when new.email like '%@phone.vaccinator-hub.invalid' then null else new.email end),
    coalesce(new.raw_user_meta_data->>'full_name', ''),
    nullif(left(trim(coalesce(new.raw_user_meta_data->>'phone', '')), 30), ''), pl,
    case when new.raw_user_meta_data->>'work_type' in ('fixed', 'outreach') then new.raw_user_meta_data->>'work_type' end,
    case when exists (select 1 from public.profiles where role = 'admin') then 'vaccinator' else 'admin' end
  );
  return new;
end $$;

-- Supervisors and admins correct a person's phone number, center and type (fixed site or outreach).
-- (Only admins can change roles; that uses the "Admins change roles" rule below.)
drop function if exists public.set_person_details(uuid, text, uuid);
create or replace function public.set_person_details(p_id uuid, p_phone text, p_place uuid, p_type text) returns void
language plpgsql security definer set search_path = public as $$
declare
  d text;
  login text;
begin
  if not public.is_editor() then
    raise exception 'Only supervisors and admins can change this.';
  end if;
  update public.profiles
     set phone = nullif(left(trim(coalesce(p_phone, '')), 30), ''), place_id = p_place,
         work_type = case when p_type in ('fixed', 'outreach') then p_type end
   where id = p_id;
  if not found then raise exception 'That person was not found.'; end if;
  -- a phone-login account then signs in with the corrected number
  d := regexp_replace(coalesce(p_phone, ''), '\D', '', 'g');
  if d like '0092%' then d := substr(d, 3); end if;
  if d like '0%' then d := '92' || substr(d, 2);
  elsif length(d) = 10 and d like '3%' then d := '92' || d; end if;
  if length(d) between 11 and 15 then
    login := 'p' || d || '@phone.vaccinator-hub.invalid';
    begin
      update auth.users set email = login, updated_at = now()
       where id = p_id and email like '%@phone.vaccinator-hub.invalid' and email <> login;
      update auth.identities set identity_data = jsonb_set(identity_data, '{email}', to_jsonb(login))
       where user_id = p_id and provider = 'email' and identity_data->>'email' like '%@phone.vaccinator-hub.invalid';
    exception when unique_violation then
      raise exception 'Another account already uses this phone number.';
    end;
  end if;
end $$;
revoke execute on function public.set_person_details(uuid, text, uuid, text) from public, anon;
grant execute on function public.set_person_details(uuid, text, uuid, text) to authenticated;

-- Supervisors set a new password for a vaccinator who forgot theirs. Admins can do it for anyone.
create or replace function public.set_person_password(p_id uuid, p_password text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare
  r text;
begin
  if not public.is_editor() then
    raise exception 'Only supervisors and admins can change this.';
  end if;
  if length(coalesce(p_password, '')) < 6 then
    raise exception 'The password must be at least 6 characters.';
  end if;
  select role into r from public.profiles where id = p_id;
  if r is null then raise exception 'That person was not found.'; end if;
  if r <> 'vaccinator' and not public.is_admin() then
    raise exception 'Only admins can change a supervisor''s or admin''s password.';
  end if;
  update auth.users
     set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf')), updated_at = now()
   where id = p_id;
end $$;
revoke execute on function public.set_person_password(uuid, text) from public, anon;
grant execute on function public.set_person_password(uuid, text) to authenticated;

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
alter table public.quiz_attempts add column if not exists choices int[];  -- the option picked for each question

-- Best and first score per person per quiz. Uses the reader's own security rules.
create or replace view public.quiz_summary with (security_invoker = true) as
  select user_id, module_id, step_id,
         max(score) as best, count(*)::int as attempts, bool_or(passed) as passed, max(created_at) as last_at,
         (array_agg(score order by created_at))[1] as first_score
  from public.quiz_attempts
  group by user_id, module_id, step_id;
grant select on public.quiz_summary to authenticated;

-- Scores a quiz on the server (so answers stay hidden), records the attempt and returns the result.
-- A pre-test ("pretest": true on the step) is taken once, always counts as done, and doesn't reveal which answers were wrong.
create or replace function public.submit_quiz(p_module uuid, p_step text, p_choices int[]) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_total int; v_correct int; v_wrong int[]; v_pass int; v_score int; v_passed boolean; v_pre boolean;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select coalesce((s->>'pretest')::boolean, false) into v_pre
    from public.modules m, jsonb_array_elements(m.steps) s
   where m.id = p_module and s->>'id' = p_step;
  v_pre := coalesce(v_pre, false);
  if v_pre and exists (select 1 from public.quiz_attempts
                        where user_id = auth.uid() and module_id = p_module and step_id = p_step) then
    raise exception 'You have already taken this pre-test.';
  end if;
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
  -- 0 means no pass mark: any score completes the step and the answers can be reviewed straight away.
  v_pass := least(greatest(coalesce(v_pass, 80), 0), 100);
  v_score := round(100.0 * v_correct / v_total);
  v_passed := v_pre or v_score >= v_pass;
  insert into public.quiz_attempts (user_id, module_id, step_id, score, correct, total, passed, choices)
  values (auth.uid(), p_module, p_step, v_score, v_correct, v_total, v_passed, p_choices[1:v_total]);
  return jsonb_build_object('score', v_score, 'correct', v_correct, 'total', v_total, 'pretest', v_pre,
                            'passed', v_passed, 'pass_mark', v_pass,
                            'wrong', case when v_pre then '[]'::jsonb else to_jsonb(v_wrong) end);
end $$;
revoke execute on function public.submit_quiz(uuid, text, int[]) from public, anon;
grant execute on function public.submit_quiz(uuid, text, int[]) to authenticated;

-- Lets a vaccinator review their answers next to the correct options, but only once they've earned it:
-- a normal quiz after they pass it (shows their latest try);
-- a pre-test after they pass every other quiz in the module (shows their pre-test try).
create or replace function public.quiz_review(p_module uuid, p_step text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare
  v_pre boolean; v_ok boolean; v_choices int[]; v_correct jsonb;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select coalesce((s->>'pretest')::boolean, false) into v_pre
    from public.modules m, jsonb_array_elements(m.steps) s
   where m.id = p_module and s->>'id' = p_step and s->>'kind' = 'quiz';
  if not found then raise exception 'Quiz not found'; end if;
  if v_pre then
    select bool_and(exists (select 1 from public.quiz_attempts a
                             where a.user_id = auth.uid() and a.module_id = p_module and a.step_id = s->>'id' and a.passed))
      into v_ok
      from public.modules m, jsonb_array_elements(m.steps) s
     where m.id = p_module and s->>'kind' = 'quiz' and not coalesce((s->>'pretest')::boolean, false);
    select choices into v_choices from public.quiz_attempts
     where user_id = auth.uid() and module_id = p_module and step_id = p_step order by created_at asc limit 1;
    v_ok := coalesce(v_ok, true) and found;
  else
    v_ok := exists (select 1 from public.quiz_attempts
                     where user_id = auth.uid() and module_id = p_module and step_id = p_step and passed);
    select choices into v_choices from public.quiz_attempts
     where user_id = auth.uid() and module_id = p_module and step_id = p_step order by created_at desc limit 1;
  end if;
  if not v_ok then raise exception 'Answers can be reviewed after you pass.'; end if;
  select jsonb_agg(answer order by q) into v_correct
    from public.quiz_answers where module_id = p_module and step_id = p_step;
  return jsonb_build_object('choices', to_jsonb(v_choices), 'correct', coalesce(v_correct, '[]'::jsonb));
end $$;
revoke execute on function public.quiz_review(uuid, text) from public, anon;
grant execute on function public.quiz_review(uuid, text) to authenticated;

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

-- The sign-up page shows the list before anyone is signed in, so it can be read without signing in.
alter table public.places enable row level security;
drop policy if exists "Anyone reads places" on public.places;
create policy "Anyone reads places" on public.places for select to anon, authenticated using (true);
drop policy if exists "Admins manage places" on public.places;
create policy "Admins manage places" on public.places
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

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

-- ─── Answers vaccinators submit for a supervisor to mark ──────────
-- One row per person per "Questions" step. Resubmitting after changes were asked for updates the same row.
create table if not exists public.submissions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  module_id uuid not null references public.modules on delete cascade,
  step_id text not null,
  answers jsonb not null default '{}',
  status text not null default 'submitted' check (status in ('submitted', 'approved', 'returned')),
  score int check (score between 0 and 100),
  feedback text,
  reviewer_id uuid references auth.users on delete set null,
  reviewer_name text,
  submitted_at timestamptz not null default now(),
  reviewed_at timestamptz,
  unique (user_id, module_id, step_id)
);
alter table public.submissions enable row level security;

drop policy if exists "See own answers, editors see all" on public.submissions;
create policy "See own answers, editors see all" on public.submissions
  for select to authenticated using (user_id = auth.uid() or public.is_editor());
-- Vaccinators can only submit for review; they can never mark or approve their own answers.
drop policy if exists "Submit own answers" on public.submissions;
create policy "Submit own answers" on public.submissions
  for insert to authenticated with check (user_id = auth.uid() and status = 'submitted' and score is null and reviewer_id is null);
drop policy if exists "Resubmit own answers" on public.submissions;
create policy "Resubmit own answers" on public.submissions
  for update to authenticated using (user_id = auth.uid() and status <> 'approved')
  with check (user_id = auth.uid() and status = 'submitted' and score is null and reviewer_id is null);
drop policy if exists "Editors mark answers" on public.submissions;
create policy "Editors mark answers" on public.submissions
  for update to authenticated using (public.is_editor()) with check (public.is_editor());
drop policy if exists "Editors delete answers" on public.submissions;
create policy "Editors delete answers" on public.submissions
  for delete to authenticated using (public.is_editor());

-- When a supervisor approves answers, mark that step (and the module, if it is now finished) as done
-- in the vaccinator's progress. Undo it if an approval is withdrawn.
create or replace function public.sync_submission_progress() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  k text := new.module_id::text || ':' || new.step_id;
  all_done boolean;
begin
  if new.status = 'approved' and old.status is distinct from 'approved' then
    insert into public.progress (user_id, done, modules_done, updated_at)
    values (new.user_id, jsonb_build_object(k, now()), '{}', now())
    on conflict (user_id) do update set done = public.progress.done || jsonb_build_object(k, now()), updated_at = now();
  elsif new.status <> 'approved' and old.status = 'approved' then
    update public.progress set done = done - k, updated_at = now() where user_id = new.user_id;
  else
    return new;
  end if;
  select coalesce(bool_and(p.done ? (new.module_id::text || ':' || (s->>'id'))), false) into all_done
    from public.modules m
    cross join jsonb_array_elements(m.steps) s
    join public.progress p on p.user_id = new.user_id
   where m.id = new.module_id;
  update public.progress set modules_done = case
      when all_done and not (modules_done ? new.module_id::text) then modules_done || jsonb_build_object(new.module_id::text, now())
      when not all_done then modules_done - new.module_id::text
      else modules_done end
   where user_id = new.user_id;
  return new;
end $$;
drop trigger if exists submissions_progress on public.submissions;
create trigger submissions_progress after update on public.submissions
  for each row execute function public.sync_submission_progress();

-- Files and photos vaccinators upload as answers. Stored as <their id>/<random>/<file name>.
insert into storage.buckets (id, name, public, file_size_limit)
values ('submissions', 'submissions', false, 52428800)
on conflict (id) do nothing;

drop policy if exists "Open own answer files, editors open all" on storage.objects;
create policy "Open own answer files, editors open all" on storage.objects
  for select to authenticated using (
    bucket_id = 'submissions' and (public.is_editor() or (storage.foldername(name))[1] = auth.uid()::text));
drop policy if exists "Upload own answer files" on storage.objects;
create policy "Upload own answer files" on storage.objects
  for insert to authenticated with check (bucket_id = 'submissions' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists "Delete own answer files" on storage.objects;
create policy "Delete own answer files" on storage.objects
  for delete to authenticated using (
    bucket_id = 'submissions' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_editor()));

-- ─── IPC module: pre-test, training, post-test (added once; edit or delete it in the app) ───
-- The same 10 questions are used before and after the training so supervisors can see the change.
do $$
declare
  mid constant uuid := '00000000-0000-4000-8000-000000000002';
  answer_key constant int[] := array[2, 1, 2, 2, 2, 1, 2, 1, 1, 1];  -- C B C C C B C B B B (A = 0)
  qs constant jsonb := '[
    {"question":"A mother refuses vaccination because her first child developed fever after a previous dose. She is calm but firm. Her husband is present and silent.\nWhat should you do FIRST?",
     "options":["Explain scientifically why fever happens and proceed to vaccination","Ask the husband to convince her","Listen to her concern and acknowledge her experience before advising","Mark her as refusal and move on"]},
    {"question":"During a visit, the father interrupts repeatedly and insists the child should not be vaccinated. The mother looks hesitant but does not speak.\nWhat is the BEST action?",
     "options":["Speak only to the father since he is the decision-maker","Encourage the mother gently to share her thoughts while respecting the father","End the visit to avoid conflict","Tell them vaccination is mandatory"]},
    {"question":"A caregiver says: “I know vaccines are important, but I cannot come again and again. Every visit means missing daily wage work. Nobody helps us with transport or time.” She is calm, cooperative, and already understands vaccines are useful. She is not emotionally distressed.\nWhat is the BEST NEXT step in GALIDRAA?",
     "options":["Listen further to understand her emotions in detail","Immediately give reassurance that vaccines are important","Identify the key barrier and move toward practical problem-solving options","End the visit and record as defaulter"]},
    {"question":"Which behaviour MOST undermines trust?",
     "options":["Sitting at mother’s eye level","Using calm tone and open posture","Checking phone during counseling","Using visual aids"]},
    {"question":"A mother says: “I will come later when I get time.” On probing, she reveals she needs permission from elders at home.\nWhat barrier is this?",
     "options":["System barrier","Individual knowledge gap","Household / gender barrier","Vaccine supply issue"]},
    {"question":"A CHW keeps explaining vaccines without letting the caregiver speak. The caregiver becomes disengaged.\nWhat principle was violated?",
     "options":["Use of visual aids","Active listening and client-centered communication","Proper scheduling","Data recording"]},
    {"question":"Which question BEST reflects effective IPC?",
     "options":["“Do you understand vaccination?”","“Why didn’t you come last time?”","“When was your last visit and what concerns did you have?”","“You should bring your child on time, okay?”"]},
    {"question":"What is the purpose of “closing the feedback loop”?",
     "options":["Reporting refusals only","Sharing community insights with supervisors and returning updates","Completing forms after visit","Conducting vaccination campaigns"]},
    {"question":"A caregiver says vaccine causes infertility.\nWhat is the best response?",
     "options":["Ignore and proceed","Empathize, provide correct information, and reassure","Argue aggressively","Mark refusal"]},
    {"question":"Effective IPC MOST directly leads to:",
     "options":["Faster vaccination without counseling","Increased trust and better follow-through on next visits","Reduced workload for CHWs","Elimination of all barriers immediately"]}
  ]';
begin
  if exists (select 1 from public.modules where id = mid) then return; end if;
  insert into public.modules (id, title, description, sort_order, steps) values (
    mid,
    'Interpersonal communication (IPC) with caregivers',
    'Counselling caregivers who are worried or hesitant: listening, gender dynamics, GALIDRAA, barriers and rumours. Take the pre-test, complete the training, then take the post-test.',
    0,
    jsonb_build_array(
      jsonb_build_object('id', 'ipc-pre', 'kind', 'quiz', 'title', 'Pre-test', 'passMark', 80, 'pretest', true, 'questions', qs,
        'instructions', 'Answer these 10 questions before the training. This shows what you already know. You get one try and you don''t need to pass.'),
      jsonb_build_object('id', 'ipc-learn', 'kind', 'read', 'title', 'Complete the IPC training',
        'instructions', 'Attend the IPC training session or go through the IPC material your supervisor shares, then mark this step as done. (Supervisors: attach the IPC document or video to this step in Edit modules.)'),
      jsonb_build_object('id', 'ipc-post', 'kind', 'quiz', 'title', 'Post-test', 'passMark', 0, 'questions', qs,
        'instructions', 'The same questions as the pre-test. There is no pass mark: when you submit, your score is saved and you see the correct answer to each question.')
    ));
  insert into public.quiz_answers (module_id, step_id, q, answer)
  select mid, st, i - 1, answer_key[i]
    from unnest(array['ipc-pre', 'ipc-post']) st, generate_series(1, 10) i
  on conflict do nothing;
end $$;

-- ─── Urdu for the IPC module (safe to re-run) ───
-- Adds Urdu titles, instructions, questions and options. A question only gets its Urdu if its English text
-- still matches and it has the same number of options; Urdu titles someone already typed are kept.
do $$
declare
  mid constant uuid := '00000000-0000-4000-8000-000000000002';
  ur constant jsonb := '{
  "title_ur": "والدین سے بات چیت (IPC)",
  "description_ur": "فکرمند یا ہچکچاتے والدین سے بات کرنا: توجہ سے سننا، گھر میں مرد اور عورت کا کردار، GALIDRAA، رکاوٹیں اور افواہیں۔ پہلے پری ٹیسٹ دیں، پھر تربیت مکمل کریں، پھر پوسٹ ٹیسٹ دیں۔",
  "steps": {
    "ipc-pre": { "title_ur": "پری ٹیسٹ", "instructions_ur": "تربیت سے پہلے ان 10 سوالوں کے جواب دیں۔ اس سے پتا چلتا ہے کہ آپ پہلے سے کتنا جانتے ہیں۔ یہ صرف ایک بار دیا جا سکتا ہے اور اس میں پاس یا فیل نہیں۔" },
    "ipc-learn": { "title_ur": "IPC کی تربیت مکمل کریں", "instructions_ur": "IPC کے تربیتی سیشن میں شرکت کریں یا سپروائزر کا دیا ہوا IPC مواد پڑھیں یا دیکھیں، پھر «مکمل کر لیا» دبائیں۔ (سپروائزر: «ماڈیول بنائیں / بدلیں» میں اس مرحلے کے ساتھ IPC کی دستاویز یا ویڈیو لگائیں۔)" },
    "ipc-post": { "title_ur": "پوسٹ ٹیسٹ", "instructions_ur": "وہی سوال جو پری ٹیسٹ میں تھے۔ اس میں پاس یا فیل نہیں: جواب جمع کرتے ہی آپ کا اسکور محفوظ ہو جائے گا اور ہر سوال کا درست جواب دکھا دیا جائے گا۔" }
  },
  "questions": [
    {
      "en": "A mother refuses vaccination because her first child developed fever after a previous dose. She is calm but firm. Her husband is present and silent.\nWhat should you do FIRST?",
      "question_ur": "ایک ماں ٹیکہ لگوانے سے انکار کرتی ہیں کیونکہ پچھلی خوراک کے بعد ان کے پہلے بچے کو بخار ہو گیا تھا۔ وہ پُرسکون ہیں مگر اپنی بات پر قائم ہیں۔ ان کے شوہر بھی موجود ہیں مگر خاموش ہیں۔\nآپ کو سب سے پہلے کیا کرنا چاہیے؟",
      "options_ur": ["سائنسی طور پر سمجھائیں کہ بخار کیوں ہوتا ہے اور ٹیکہ لگا دیں", "شوہر سے کہیں کہ وہ انہیں راضی کریں", "مشورہ دینے سے پہلے ان کی فکر سنیں اور ان کے تجربے کو تسلیم کریں", "انکار لکھ دیں اور آگے بڑھ جائیں"]
    },
    {
      "en": "During a visit, the father interrupts repeatedly and insists the child should not be vaccinated. The mother looks hesitant but does not speak.\nWhat is the BEST action?",
      "question_ur": "ملاقات کے دوران والد بار بار بات کاٹتے ہیں اور اصرار کرتے ہیں کہ بچے کو ٹیکہ نہیں لگنا چاہیے۔ ماں ہچکچاتی نظر آتی ہیں مگر کچھ نہیں بولتیں۔\nسب سے اچھا قدم کیا ہے؟",
      "options_ur": ["صرف والد سے بات کریں کیونکہ فیصلہ وہی کرتے ہیں", "والد کا احترام کرتے ہوئے ماں کو نرمی سے اپنی بات کہنے کا موقع دیں", "جھگڑے سے بچنے کے لیے ملاقات ختم کر دیں", "انہیں بتائیں کہ ٹیکہ لگوانا لازمی ہے"]
    },
    {
      "en": "A caregiver says: “I know vaccines are important, but I cannot come again and again. Every visit means missing daily wage work. Nobody helps us with transport or time.” She is calm, cooperative, and already understands vaccines are useful. She is not emotionally distressed.\nWhat is the BEST NEXT step in GALIDRAA?",
      "question_ur": "ایک ماں کہتی ہیں: «مجھے پتا ہے ٹیکے ضروری ہیں، مگر میں بار بار نہیں آ سکتی۔ ہر بار آنے کا مطلب ہے دن کی دیہاڑی چھوڑنا۔ آنے جانے یا وقت کے لیے کوئی ہماری مدد نہیں کرتا۔» وہ پُرسکون ہیں، بات مان رہی ہیں، اور جانتی ہیں کہ ٹیکے فائدہ مند ہیں۔ وہ جذباتی طور پر پریشان نہیں ہیں۔\nGALIDRAA میں اگلا سب سے اچھا قدم کیا ہے؟",
      "options_ur": ["ان کے جذبات تفصیل سے سمجھنے کے لیے اور سنیں", "فوراً تسلی دیں کہ ٹیکے ضروری ہیں", "اصل رکاوٹ پہچانیں اور اس کے عملی حل کی طرف بڑھیں", "ملاقات ختم کریں اور انہیں ڈیفالٹر لکھ دیں"]
    },
    {
      "en": "Which behaviour MOST undermines trust?",
      "question_ur": "کون سا رویہ اعتماد کو سب سے زیادہ نقصان پہنچاتا ہے؟",
      "options_ur": ["ماں کی آنکھوں کی سطح پر بیٹھنا", "نرم لہجہ اور دوستانہ انداز رکھنا", "بات چیت کے دوران فون دیکھنا", "تصویروں یا چارٹ کی مدد لینا"]
    },
    {
      "en": "A mother says: “I will come later when I get time.” On probing, she reveals she needs permission from elders at home.\nWhat barrier is this?",
      "question_ur": "ایک ماں کہتی ہیں: «جب وقت ملے گا تب آ جاؤں گی۔» مزید پوچھنے پر وہ بتاتی ہیں کہ انہیں گھر کے بڑوں سے اجازت لینی پڑتی ہے۔\nیہ کون سی رکاوٹ ہے؟",
      "options_ur": ["نظام کی رکاوٹ", "ماں کی معلومات کی کمی", "گھر کے ماحول / عورت ہونے کی وجہ سے رکاوٹ", "ویکسین نہ ہونے کا مسئلہ"]
    },
    {
      "en": "A CHW keeps explaining vaccines without letting the caregiver speak. The caregiver becomes disengaged.\nWhat principle was violated?",
      "question_ur": "ایک ہیلتھ ورکر (CHW) ٹیکوں کے بارے میں بولتا رہتا ہے اور ماں کو بات کرنے کا موقع نہیں دیتا۔ ماں کی دلچسپی ختم ہو جاتی ہے۔\nکون سا اصول ٹوٹا؟",
      "options_ur": ["تصویروں یا چارٹ کا استعمال", "توجہ سے سننا اور سامنے والے کی ضرورت کے مطابق بات کرنا", "صحیح شیڈول بنانا", "ریکارڈ لکھنا"]
    },
    {
      "en": "Which question BEST reflects effective IPC?",
      "question_ur": "کون سا سوال اچھی بات چیت (IPC) کی سب سے اچھی مثال ہے؟",
      "options_ur": ["«کیا آپ کو ٹیکوں کی سمجھ ہے؟»", "«آپ پچھلی بار کیوں نہیں آئیں؟»", "«آپ آخری بار کب آئی تھیں، اور آپ کو کس بات کی فکر تھی؟»", "«آپ کو بچہ وقت پر لانا چاہیے، ٹھیک ہے؟»"]
    },
    {
      "en": "What is the purpose of “closing the feedback loop”?",
      "question_ur": "«فیڈ بیک لوپ مکمل کرنے» کا مقصد کیا ہے؟",
      "options_ur": ["صرف انکار کی رپورٹ کرنا", "علاقے کے لوگوں سے ملنے والی باتیں سپروائزر تک پہنچانا اور پھر جواب لوگوں کو واپس بتانا", "ملاقات کے بعد فارم بھرنا", "ٹیکہ مہم چلانا"]
    },
    {
      "en": "A caregiver says vaccine causes infertility.\nWhat is the best response?",
      "question_ur": "ایک ماں کہتی ہیں کہ ٹیکوں سے بانجھ پن ہو جاتا ہے۔\nسب سے اچھا جواب کیا ہے؟",
      "options_ur": ["بات کو نظرانداز کریں اور ٹیکہ لگا دیں", "ہمدردی دکھائیں، صحیح معلومات دیں اور تسلی دیں", "غصے سے بحث کریں", "انکار لکھ دیں"]
    },
    {
      "en": "Effective IPC MOST directly leads to:",
      "question_ur": "اچھی بات چیت (IPC) کا سب سے سیدھا فائدہ کیا ہوتا ہے؟",
      "options_ur": ["بغیر سمجھائے جلدی ٹیکہ لگانا", "اعتماد بڑھنا اور اگلی باری پر بچے کو وقت پر لانا", "ہیلتھ ورکرز کا کام کم ہونا", "ساری رکاوٹیں فوراً ختم ہو جانا"]
    }
  ]
}';
begin
  update public.modules m set
    title_ur = coalesce(nullif(m.title_ur, ''), ur->>'title_ur'),
    description_ur = coalesce(nullif(m.description_ur, ''), ur->>'description_ur'),
    steps = (
      select jsonb_agg(coalesce(ur->'steps'->(s->>'id'), '{}'::jsonb) || (
        case when s->>'kind' = 'quiz' and jsonb_typeof(s->'questions') = 'array' then
          s || jsonb_build_object('questions', coalesce((
            select jsonb_agg(case when z.u is not null and jsonb_array_length(z.u->'options_ur') = jsonb_array_length(x.q->'options')
                                  then x.q || jsonb_build_object('question_ur', z.u->'question_ur', 'options_ur', z.u->'options_ur')
                                  else x.q end order by x.i)
              from jsonb_array_elements(s->'questions') with ordinality x(q, i)
              left join lateral (select e as u from jsonb_array_elements(ur->'questions') e
                                  where e->>'en' = x.q->>'question' limit 1) z on true), s->'questions'))
        else s end) order by o)
      from jsonb_array_elements(m.steps) with ordinality t(s, o))
  where m.id = mid;
end $$;
-- ─── end of IPC Urdu ───