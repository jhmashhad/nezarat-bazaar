-- سامانه نظارت بازار | طرح اولیه پایگاه داده مرکزی
-- اجرا در Supabase SQL Editor پس از ایجاد پروژه
create extension if not exists pgcrypto;

create table if not exists public.user_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  role text not null default 'pending'
    check (role in ('manager','commerce_head','senior_inspector','resident_inspector','statistics','pending')),
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create or replace function public.current_role()
returns text language sql stable security definer
set search_path = public
as $$ select coalesce((select role from public.user_profiles where user_id = auth.uid() and active = true),'pending') $$;

create or replace function public.is_manager()
returns boolean language sql stable security definer
set search_path = public
as $$ select public.current_role() = 'manager' $$;

create table if not exists public.app_records (
  id uuid primary key default gen_random_uuid(),
  area text not null,
  record_key text not null,
  center_id text,
  payload jsonb not null default '{}'::jsonb,
  created_by uuid not null default auth.uid() references auth.users(id),
  updated_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(area, record_key)
);

create index if not exists app_records_area_idx on public.app_records(area);
create index if not exists app_records_center_idx on public.app_records(center_id);

-- اطلاعات محرمانه پرسنلی و ارزیابی‌های خصوصی: فقط مدیر
create table if not exists public.private_personnel (
  id uuid primary key default gen_random_uuid(),
  employee_key text not null,
  payload jsonb not null default '{}'::jsonb,
  created_by uuid not null default auth.uid() references auth.users(id),
  updated_at timestamptz not null default now()
);

create table if not exists public.file_metadata (
  id uuid primary key default gen_random_uuid(),
  storage_path text not null unique,
  file_name text not null,
  mime_type text,
  size_bytes bigint,
  area text not null,
  center_id text,
  is_private boolean not null default false,
  uploaded_by uuid not null default auth.uid() references auth.users(id),
  uploaded_at timestamptz not null default now()
);

create table if not exists public.audit_logs (
  id bigint generated always as identity primary key,
  actor_id uuid default auth.uid() references auth.users(id),
  action text not null,
  area text,
  record_key text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

alter table public.user_profiles enable row level security;
alter table public.app_records enable row level security;
alter table public.private_personnel enable row level security;
alter table public.file_metadata enable row level security;
alter table public.audit_logs enable row level security;

drop policy if exists "profile self or manager read" on public.user_profiles;
create policy "profile self or manager read" on public.user_profiles for select to authenticated
using (user_id = auth.uid() or public.is_manager());
drop policy if exists "manager manage profiles" on public.user_profiles;
create policy "manager manage profiles" on public.user_profiles for all to authenticated
using (public.is_manager()) with check (public.is_manager());

drop policy if exists "authenticated read app records" on public.app_records;
create policy "authenticated read app records" on public.app_records for select to authenticated
using (public.current_role() <> 'pending');
drop policy if exists "authorized insert app records" on public.app_records;
create policy "authorized insert app records" on public.app_records for insert to authenticated
with check (
  public.is_manager()
  or (area in ('daily_reports','inspections','sales','statistics') and public.current_role() in ('senior_inspector','resident_inspector','statistics'))
);
drop policy if exists "authorized update app records" on public.app_records;
create policy "authorized update app records" on public.app_records for update to authenticated
using (
  public.is_manager()
  or (area in ('daily_reports','inspections','sales','statistics') and public.current_role() in ('senior_inspector','resident_inspector','statistics'))
)
with check (
  public.is_manager()
  or (area in ('daily_reports','inspections','sales','statistics') and public.current_role() in ('senior_inspector','resident_inspector','statistics'))
);
drop policy if exists "manager delete app records" on public.app_records;
create policy "manager delete app records" on public.app_records for delete to authenticated
using (public.is_manager());

drop policy if exists "manager only personnel" on public.private_personnel;
create policy "manager only personnel" on public.private_personnel for all to authenticated
using (public.is_manager()) with check (public.is_manager());

drop policy if exists "file metadata read" on public.file_metadata;
create policy "file metadata read" on public.file_metadata for select to authenticated
using (public.current_role() <> 'pending' and (not is_private or public.is_manager()));
drop policy if exists "file metadata upload" on public.file_metadata;
create policy "file metadata upload" on public.file_metadata for insert to authenticated
with check (uploaded_by = auth.uid() and public.current_role() <> 'pending');
drop policy if exists "file metadata manager update" on public.file_metadata;
create policy "file metadata manager update" on public.file_metadata for update to authenticated
using (public.is_manager()) with check (public.is_manager());
drop policy if exists "file metadata manager delete" on public.file_metadata;
create policy "file metadata manager delete" on public.file_metadata for delete to authenticated
using (public.is_manager());

drop policy if exists "audit manager read" on public.audit_logs;
create policy "audit manager read" on public.audit_logs for select to authenticated
using (public.is_manager());
drop policy if exists "authenticated append audit" on public.audit_logs;
create policy "authenticated append audit" on public.audit_logs for insert to authenticated
with check (actor_id = auth.uid());

-- مخزن فایل خصوصی؛ مدیر فایل‌های مشترک را در پوشه shared/ بارگذاری می‌کند.
insert into storage.buckets (id, name, public, file_size_limit)
values ('market-files','market-files',false,52428800)
on conflict (id) do update set public = false, file_size_limit = 52428800;

drop policy if exists "read shared or own market files" on storage.objects;
create policy "read shared or own market files" on storage.objects for select to authenticated
using (
  bucket_id = 'market-files'
  and (
    public.is_manager()
    or (storage.foldername(name))[1] = 'shared'
    or ((storage.foldername(name))[1] = 'users' and (storage.foldername(name))[2] = auth.uid()::text)
  )
);
drop policy if exists "upload own market files" on storage.objects;
create policy "upload own market files" on storage.objects for insert to authenticated
with check (
  bucket_id = 'market-files'
  and public.current_role() <> 'pending'
  and (
    public.is_manager()
    or ((storage.foldername(name))[1] = 'users' and (storage.foldername(name))[2] = auth.uid()::text)
  )
);
drop policy if exists "manager update market files" on storage.objects;
create policy "manager update market files" on storage.objects for update to authenticated
using (bucket_id = 'market-files' and public.is_manager())
with check (bucket_id = 'market-files' and public.is_manager());
drop policy if exists "manager delete market files" on storage.objects;
create policy "manager delete market files" on storage.objects for delete to authenticated
using (bucket_id = 'market-files' and public.is_manager());

-- ایجاد پروفایل هنگام ثبت‌نام؛ نقش تا زمان تعیین توسط مدیر pending می‌ماند.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer
set search_path = public
as $$
begin
  insert into public.user_profiles(user_id, full_name, role)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name',''), 'pending')
  on conflict (user_id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();
