-- Run this in Supabase SQL Editor. It creates role-controlled school content.
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text unique not null,
  role text not null default 'user' check (role in ('user','admin','super_admin')),
  created_at timestamptz not null default now()
);
create table if not exists public.notices (
  id bigint generated always as identity primary key,
  title text not null check (char_length(title) <= 100),
  body text not null check (char_length(body) <= 2000),
  created_by uuid not null references auth.users(id),
  created_at timestamptz not null default now()
);
alter table public.profiles enable row level security;
alter table public.notices enable row level security;
create or replace function public.is_school_admin()
returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.profiles where id=auth.uid() and role in ('admin','super_admin')); $$;
create or replace function public.is_school_super_admin()
returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.profiles where id=auth.uid() and role='super_admin'); $$;
drop policy if exists "read own profile" on public.profiles;
create policy "read own profile" on public.profiles for select to authenticated using (id=auth.uid());
drop policy if exists "public read notices" on public.notices;
create policy "public read notices" on public.notices for select to anon,authenticated using (true);
drop policy if exists "admins publish notices" on public.notices;
create policy "admins publish notices" on public.notices for insert to authenticated with check (public.is_school_admin() and created_by=auth.uid());
drop policy if exists "admins update notices" on public.notices;
create policy "admins update notices" on public.notices for update to authenticated using (public.is_school_admin()) with check (public.is_school_admin());
drop policy if exists "admins delete notices" on public.notices;
create policy "admins delete notices" on public.notices for delete to authenticated using (public.is_school_admin());
-- Only the current Super Admin can promote an existing registered user to Admin.
create or replace function public.grant_school_admin(target_email text)
returns text language plpgsql security definer set search_path=public
as $$
begin
  if not public.is_school_super_admin() then raise exception 'Only the Super Admin can grant Admin access'; end if;
  update public.profiles set role='admin' where lower(email)=lower(target_email) and role='user';
  if not found then raise exception 'User not found, or user already has a privileged role'; end if;
  return 'Admin access granted.';
end; $$;
revoke all on function public.grant_school_admin(text) from public;
grant execute on function public.grant_school_admin(text) to authenticated;
-- After creating your own account in Supabase Authentication, run this ONCE
-- with your exact registered email to make yourself the first Super Admin:
-- update public.profiles set role='super_admin' where lower(email)=lower('YOUR-EMAIL@example.com');
-- Create a profile automatically whenever a new Auth account is registered.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path=public
as $$ begin insert into public.profiles(id,email,role) values(new.id,new.email,'user'); return new; end; $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users for each row execute procedure public.handle_new_user();