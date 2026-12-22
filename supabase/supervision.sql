-- Supervision visits: a checklist a supervisor fills in when visiting a vaccinator.
-- Checklist items are edited in Manage → Supervision checklist. Only supervisors and admins can see or add visits.
-- Run this once in the Supabase SQL editor. It is safe to run again.

create table if not exists public.sv_questions (
  id uuid primary key default gen_random_uuid(),
  position int not null default 0,
  kind text not null check (kind in ('scale', 'choice', 'yesno', 'text')),
  text text not null,
  text_ur text,
  options jsonb not null default '[]'::jsonb,
  required boolean not null default true,
  alert text,   -- which answer counts as "needs action": yesno "yes"/"no"; scale "low" (1-2) / "high" (4-5)
  active boolean not null default true,
  updated_at timestamptz not null default now()
);

create table if not exists public.sv_visits (
  id uuid primary key default gen_random_uuid(),
  vaccinator_id uuid not null references public.profiles(id) on delete cascade,
  supervisor_id uuid references public.profiles(id) on delete set null default auth.uid(),
  supervisor_name text,
  visit_date date not null default current_date,
  answers jsonb not null default '{}'::jsonb,     -- {item id: answer}
  questions jsonb not null default '[]'::jsonb,   -- the checklist as it was on the day
  score int,                                      -- % of yes/no items answered the good way
  created_at timestamptz not null default now()
);
create index if not exists sv_visits_vaccinator on public.sv_visits (vaccinator_id, visit_date desc);

alter table public.sv_questions enable row level security;
alter table public.sv_visits enable row level security;

drop policy if exists "sv questions: read" on public.sv_questions;
create policy "sv questions: read" on public.sv_questions for select to authenticated using (public.is_editor());
drop policy if exists "sv questions: staff write" on public.sv_questions;
create policy "sv questions: staff write" on public.sv_questions for all to authenticated using (public.is_editor()) with check (public.is_editor());

drop policy if exists "sv visits: staff read" on public.sv_visits;
create policy "sv visits: staff read" on public.sv_visits for select to authenticated using (public.is_editor());
drop policy if exists "sv visits: staff add" on public.sv_visits;
create policy "sv visits: staff add" on public.sv_visits for insert to authenticated with check (public.is_editor() and supervisor_id = auth.uid());
drop policy if exists "sv visits: staff delete" on public.sv_visits;
create policy "sv visits: staff delete" on public.sv_visits for delete to authenticated using (public.is_editor());

-- Example checklist (added only if there is none yet). Edit or replace it in Manage → Supervision checklist.
insert into public.sv_questions (position, kind, text, text_ur, options, required, alert)
select * from (values
  (1, 'yesno', 'Vaccinator was present at the site and started on time', 'ویکسینیٹر سائٹ پر موجود تھے اور وقت پر کام شروع کیا', '[]'::jsonb, true, 'no'),
  (2, 'yesno', 'Has enough vaccine stock for the session (all antigens)', 'سیشن کے لیے ویکسین کا کافی اسٹاک موجود ہے (تمام ویکسینز)', '[]'::jsonb, true, 'no'),
  (3, 'yesno', 'Vaccine carrier has conditioned ice packs and is kept at +2 to +8 °C', 'ویکسین کیریئر میں تیار آئس پیک ہیں اور درجہ حرارت +2 سے +8 ڈگری ہے', '[]'::jsonb, true, 'no'),
  (4, 'yesno', 'Checks VVM and expiry date before opening a vial', 'وائل کھولنے سے پہلے VVM اور ختم ہونے کی تاریخ دیکھتے ہیں', '[]'::jsonb, true, 'no'),
  (5, 'yesno', 'Counsels caregivers correctly (which vaccine, possible side effects, next visit date)', 'والدین کو صحیح طرح سمجھاتے ہیں (کون سی ویکسین، ممکنہ اثرات، اگلی تاریخ)', '[]'::jsonb, true, 'no'),
  (6, 'yesno', 'Uses correct injection technique and puts used syringes in the safety box', 'ٹیکہ صحیح طریقے سے لگاتے ہیں اور استعمال شدہ سرنج سیفٹی باکس میں ڈالتے ہیں', '[]'::jsonb, true, 'no'),
  (7, 'yesno', 'Register and vaccination cards are filled in correctly', 'رجسٹر اور ویکسینیشن کارڈ صحیح بھرے ہوئے ہیں', '[]'::jsonb, true, 'no'),
  (8, 'yesno', 'Has an up-to-date defaulter list and is following it up', 'ڈیفالٹر کی تازہ فہرست موجود ہے اور اس پر کام ہو رہا ہے', '[]'::jsonb, true, 'no'),
  (9, 'scale', 'Overall performance during this visit', 'اس دورے میں مجموعی کارکردگی',
     '{"low":"Poor","high":"Excellent","low_ur":"کمزور","high_ur":"بہترین"}'::jsonb, true, 'low'),
  (10, 'choice', 'Main area that needs improvement', 'سب سے زیادہ بہتری کی ضرورت کہاں ہے',
     '[{"en":"Counselling caregivers","ur":"والدین کو سمجھانا"},{"en":"Cold chain","ur":"کولڈ چین"},{"en":"Vaccine stock","ur":"ویکسین کا اسٹاک"},{"en":"Record keeping","ur":"ریکارڈ رکھنا"},{"en":"Injection safety","ur":"محفوظ ٹیکہ"},{"en":"Defaulter tracking","ur":"ڈیفالٹر کی تلاش"},{"en":"Nothing major","ur":"کوئی بڑی بات نہیں"}]'::jsonb, true, null),
  (11, 'text', 'Notes and actions agreed with the vaccinator', 'نوٹس اور ویکسینیٹر کے ساتھ طے شدہ اقدامات', '[]'::jsonb, false, null)
) v(position, kind, text, text_ur, options, required, alert)
where not exists (select 1 from public.sv_questions);
