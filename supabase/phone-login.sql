-- Vaccinator Resource Hub: sign up and sign in with a phone number
-- Paste this whole file into Supabase → SQL Editor → New query, then click Run. Safe to run more than once.
--
-- How it works: an account made with a phone number logs in with a hidden address built from the number,
-- p923001234567@phone.vaccinator-hub.invalid (".invalid" addresses can never receive mail).
-- The real email, if the person gave one, is kept on their profile only.

-- 1. New accounts: save the real email (not the hidden login address) on the profile.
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
    coalesce(nullif(left(trim(coalesce(new.raw_user_meta_data->>'contact_email', '')), 200), ''),
             case when new.email like '%@phone.vaccinator-hub.invalid' then null else new.email end),
    coalesce(new.raw_user_meta_data->>'full_name', ''),
    nullif(left(trim(coalesce(new.raw_user_meta_data->>'phone', '')), 30), ''), pl,
    case when new.raw_user_meta_data->>'work_type' in ('fixed', 'outreach') then new.raw_user_meta_data->>'work_type' end,
    case when exists (select 1 from public.profiles where role = 'admin') then 'vaccinator' else 'admin' end
  );
  return new;
end $$;

-- 2. When a supervisor corrects someone's phone number, a phone-login account signs in with the new number.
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

-- 3. Supervisors set a new password for a vaccinator who forgot theirs. Admins can do it for anyone.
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
