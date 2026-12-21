-- Well-being survey: questions edited by supervisors/admins in Manage, answered by vaccinators once a month.
-- Run this once in the Supabase SQL editor. It is safe to run again.

create table if not exists public.wb_questions (
  id uuid primary key default gen_random_uuid(),
  position int not null default 0,
  kind text not null check (kind in ('scale', 'choice', 'yesno', 'text')),
  text text not null,
  text_ur text,
  -- choice: options = [{"en": "...", "ur": "..."}]; scale: options = {"low": "...", "high": "...", "low_ur": "...", "high_ur": "..."}
  options jsonb not null default '[]'::jsonb,
  required boolean not null default true,
  -- Which answers a supervisor should follow up: yesno "yes"/"no"; scale "low" (1-2) / "high" (4-5); otherwise null.
  alert text,
  active boolean not null default true,
  updated_at timestamptz not null default now()
);

create table if not exists public.wb_responses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade default auth.uid(),
  month date not null,
  answers jsonb not null default '{}'::jsonb,     -- {question id: answer}
  questions jsonb not null default '[]'::jsonb,   -- the questions as they were when answered
  submitted_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (user_id, month)
);
create index if not exists wb_responses_month on public.wb_responses (month);

alter table public.wb_questions enable row level security;
alter table public.wb_responses enable row level security;

drop policy if exists "wb questions: read" on public.wb_questions;
create policy "wb questions: read" on public.wb_questions for select to authenticated using (true);
drop policy if exists "wb questions: staff write" on public.wb_questions;
create policy "wb questions: staff write" on public.wb_questions for all to authenticated using (public.is_editor()) with check (public.is_editor());

-- Each vaccinator sees and fills in only their own answers; supervisors and admins see everyone's (names included).
drop policy if exists "wb responses: read" on public.wb_responses;
create policy "wb responses: read" on public.wb_responses for select to authenticated using (user_id = auth.uid() or public.is_editor());
drop policy if exists "wb responses: own insert" on public.wb_responses;
create policy "wb responses: own insert" on public.wb_responses for insert to authenticated with check (user_id = auth.uid());
drop policy if exists "wb responses: own update" on public.wb_responses;
create policy "wb responses: own update" on public.wb_responses for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

-- Example questions (added only if there are none yet). Edit or replace them in Manage → Well-being survey questions.
insert into public.wb_questions (position, kind, text, text_ur, options, required, alert)
select * from (values
  (1, 'scale', 'Overall, how have you felt this month?', 'اس مہینے مجموعی طور پر آپ نے کیسا محسوس کیا؟',
     '{"low":"Very bad","high":"Very good","low_ur":"بہت برا","high_ur":"بہت اچھا"}'::jsonb, true, 'low'),
  (2, 'scale', 'How stressed have you felt at work this month?', 'اس مہینے کام پر آپ نے کتنا دباؤ محسوس کیا؟',
     '{"low":"Not at all","high":"Extremely","low_ur":"بالکل نہیں","high_ur":"بہت زیادہ"}'::jsonb, true, 'high'),
  (3, 'scale', 'How well have you been sleeping?', 'آپ کی نیند کیسی رہی ہے؟',
     '{"low":"Very badly","high":"Very well","low_ur":"بہت خراب","high_ur":"بہت اچھی"}'::jsonb, true, 'low'),
  (4, 'yesno', 'Have you felt safe while doing field work this month?', 'کیا اس مہینے فیلڈ میں کام کرتے ہوئے آپ نے خود کو محفوظ محسوس کیا؟',
     '[]'::jsonb, true, 'no'),
  (5, 'choice', 'What has been your biggest challenge this month?', 'اس مہینے آپ کی سب سے بڑی مشکل کیا رہی؟',
     '[{"en":"Workload","ur":"کام کا بوجھ"},{"en":"Travel and transport","ur":"آنے جانے کا مسئلہ"},{"en":"Families refusing vaccination","ur":"والدین کا انکار"},{"en":"Vaccine or supply shortages","ur":"ویکسین یا سامان کی کمی"},{"en":"Family responsibilities at home","ur":"گھر کی ذمہ داریاں"},{"en":"No major challenge","ur":"کوئی بڑی مشکل نہیں"}]'::jsonb, true, null),
  (6, 'yesno', 'Do you feel supported by your supervisor?', 'کیا آپ کو لگتا ہے کہ آپ کے سپروائزر آپ کا ساتھ دیتے ہیں؟',
     '[]'::jsonb, true, 'no'),
  (7, 'scale', 'How satisfied are you with your work?', 'آپ اپنے کام سے کتنے مطمئن ہیں؟',
     '{"low":"Not at all","high":"Very satisfied","low_ur":"بالکل نہیں","high_ur":"بہت مطمئن"}'::jsonb, true, 'low'),
  (8, 'yesno', 'Would you like someone to contact you to talk about how you are feeling?', 'کیا آپ چاہیں گے کہ کوئی آپ سے رابطہ کر کے آپ کی کیفیت کے بارے میں بات کرے؟',
     '[]'::jsonb, true, 'yes'),
  (9, 'text', 'Is there anything else you would like to share?', 'کیا آپ کچھ اور بتانا چاہیں گے؟',
     '[]'::jsonb, false, null)
) v(position, kind, text, text_ur, options, required, alert)
where not exists (select 1 from public.wb_questions);
