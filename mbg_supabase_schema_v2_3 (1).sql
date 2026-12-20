-- ============================================================================
-- MBG RWANDA (MIZI BUSINESS GROUP) — SUPABASE / POSTGRESQL SCHEMA & RLS (v2.3)
-- Run this in Supabase SQL Editor: Dashboard -> SQL Editor -> New Query -> Run
-- ============================================================================

create extension if not exists pgcrypto;

-- 1. SITE SETTINGS (config JSONB, custom pages, custom buttons, aiGate, categories)
create table if not exists public.site_settings (
  id text primary key,
  config jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

insert into public.site_settings (id, config)
values ('main', '{"categories":["Incubators","Incubator Parts","Auto Tools","Poultry"]}'::jsonb)
on conflict (id) do nothing;

-- 2. PRODUCTS (supports specs, condition, location, images, advertiser ownership)
create table if not exists public.products (
  id bigint primary key,
  title text not null,
  category text not null default 'General',
  base_price bigint,
  price bigint not null default 0,
  stock integer not null default 0,
  description text default '',
  specs text default '',
  condition text not null default 'NEW',
  location text default 'Kigali',
  image_url text default '',
  images jsonb not null default '[]'::jsonb,
  source text not null default 'MBG',
  owner_email text not null default 'mbg_admin',
  owner_name text not null default 'Mizi Business Group',
  created_at timestamptz not null default now()
);

create index if not exists idx_products_category on public.products(category);
create index if not exists idx_products_owner on public.products(owner_email);

-- 3. ADVERTISERS (KYC, 30-day timer, Class A/B billing, contract evidence)
create table if not exists public.advertisers (
  id text primary key,
  user_id uuid references auth.users(id) on delete set null,
  name text not null default '',
  full_name text not null default '',
  business_name text not null default '',
  email text not null unique,
  phone text not null default '',
  address text not null default '',
  tin text default '',
  legal_id text default '',
  live_address text default '',
  full_location text default '',
  photos jsonb not null default '[]'::jsonb,
  kyc_status text not null default 'PENDING_SUBMISSION',
  confirmed boolean not null default false,
  suspended boolean not null default false,
  account_class text not null default 'CLASS_A',
  commission_rate_pct numeric(5,2) not null default 7.00,
  monthly_subscription_rwf bigint not null default 15000,
  subscription_expires_at bigint default 0,
  last_security_check_at bigint default 0,
  next_security_check_at bigint default 0,
  contract_signed boolean not null default false,
  contract_data jsonb not null default '{}'::jsonb,
  payment_methods jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_advertisers_email on public.advertisers(email);

-- 4. STAFF MEMBERS
create table if not exists public.staff_members (
  email text primary key,
  name text not null default '',
  phone text not null default '',
  confirmed boolean not null default false,
  created_at timestamptz not null default now()
);

-- 5. ORDERS (split checkout, TxID audit, tracking)
create table if not exists public.orders (
  id bigint generated always as identity primary key,
  order_group_id text not null,
  user_id uuid references auth.users(id) on delete set null,
  seller_email text not null default 'mbg_admin',
  seller_name text not null default 'Mizi Business Group',
  customer_name text not null default '',
  customer_email text not null default '',
  customer_phone text not null default '',
  district text not null default 'Kigali',
  items jsonb not null default '[]'::jsonb,
  total_rwf bigint not null default 0,
  payment_method text default 'Checkout',
  payment_ref text default '',
  payment_status text not null default 'PENDING_PAYMENT',
  tracking_status text not null default 'Order Placed',
  created_at timestamptz not null default now()
);

create index if not exists idx_orders_customer on public.orders(customer_email);
create index if not exists idx_orders_seller on public.orders(seller_email);

-- 6. CHAT MESSAGES
create table if not exists public.chat_messages (
  id text primary key,
  thread_key text not null,
  seller_email text not null,
  customer_email text not null,
  sender_role text not null default 'customer',
  sender_name text not null default '',
  body text not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_chat_thread on public.chat_messages(thread_key, created_at);

-- 7. WISHLISTS (Admin-only inbox)
create table if not exists public.wishlists (
  id text primary key,
  customer_email text not null,
  customer_name text not null default '',
  items jsonb not null default '[]'::jsonb,
  note text default '',
  created_at timestamptz not null default now()
);

-- 8. PAYMENT METHODS & SOCIALS
create table if not exists public.payment_methods (
  id text primary key,
  name text not null,
  code text not null default '',
  enabled boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.socials (
  id text primary key,
  name text not null,
  url text not null,
  icon text default 'fas fa-globe',
  color text default '#082E6B',
  created_at timestamptz not null default now()
);

-- 9. FRAUD ALERTS
create table if not exists public.fraud_alerts (
  id text primary key,
  order_id text not null,
  customer_email text not null default '',
  customer_name text not null default '',
  customer_phone text not null default '',
  advertiser_email text not null default '',
  advertiser_business_name text default '',
  advertiser_legal_name text default '',
  advertiser_tin text default '',
  advertiser_legal_id text default '',
  advertiser_phone text default '',
  advertiser_live_address text default '',
  amount bigint not null default 0,
  status text not null default 'OPEN',
  created_at timestamptz not null default now()
);

-- 10. HELPER FUNCTION FOR ADMIN / STAFF CHECKS IN RLS
create or replace function public.is_mbg_admin()
returns boolean
language sql
stable
as $$
  select
    coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin', false)
    or coalesce((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin', false);
$$;

create or replace function public.is_mbg_staff()
returns boolean
language sql
stable
as $$
  select public.is_mbg_admin()
    or exists (
      select 1 from public.staff_members s
      where lower(s.email) = lower(coalesce(auth.jwt() ->> 'email', ''))
        and s.confirmed = true
    );
$$;

-- 11. ENABLE ROW LEVEL SECURITY ON ALL TABLES
alter table public.site_settings enable row level security;
alter table public.products enable row level security;
alter table public.advertisers enable row level security;
alter table public.staff_members enable row level security;
alter table public.orders enable row level security;
alter table public.chat_messages enable row level security;
alter table public.wishlists enable row level security;
alter table public.payment_methods enable row level security;
alter table public.socials enable row level security;
alter table public.fraud_alerts enable row level security;

-- 12. POLICIES (idempotent via drop/create)
drop policy if exists "site_settings_read" on public.site_settings;
create policy "site_settings_read" on public.site_settings for select using (true);
drop policy if exists "site_settings_admin_write" on public.site_settings;
create policy "site_settings_admin_write" on public.site_settings for all using (public.is_mbg_admin()) with check (public.is_mbg_admin());

drop policy if exists "products_read" on public.products;
create policy "products_read" on public.products for select using (true);
drop policy if exists "products_owner_or_admin_insert" on public.products;
create policy "products_owner_or_admin_insert" on public.products for insert
  with check (
    public.is_mbg_admin()
    or (
      auth.uid() is not null
      and lower(owner_email) = lower(coalesce(auth.jwt() ->> 'email', ''))
      and exists (
        select 1 from public.advertisers a
        where lower(a.email) = lower(coalesce(auth.jwt() ->> 'email', ''))
          and a.confirmed = true and a.suspended = false
      )
    )
  );
drop policy if exists "products_owner_or_admin_update" on public.products;
create policy "products_owner_or_admin_update" on public.products for update
  using (public.is_mbg_admin() or lower(owner_email) = lower(coalesce(auth.jwt() ->> 'email', '')))
  with check (public.is_mbg_admin() or lower(owner_email) = lower(coalesce(auth.jwt() ->> 'email', '')));
drop policy if exists "products_owner_or_admin_delete" on public.products;
create policy "products_owner_or_admin_delete" on public.products for delete
  using (public.is_mbg_admin() or lower(owner_email) = lower(coalesce(auth.jwt() ->> 'email', '')));

drop policy if exists "advertisers_select" on public.advertisers;
create policy "advertisers_select" on public.advertisers for select
  using (public.is_mbg_admin() or confirmed = true or lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')));
drop policy if exists "advertisers_upsert_self" on public.advertisers;
create policy "advertisers_upsert_self" on public.advertisers for insert
  with check (public.is_mbg_admin() or (auth.uid() is not null and lower(email) = lower(coalesce(auth.jwt() ->> 'email', ''))));
drop policy if exists "advertisers_update_self_or_admin" on public.advertisers;
create policy "advertisers_update_self_or_admin" on public.advertisers for update
  using (public.is_mbg_admin() or lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')))
  with check (public.is_mbg_admin() or lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')));

drop policy if exists "staff_select_self_or_admin" on public.staff_members;
create policy "staff_select_self_or_admin" on public.staff_members for select
  using (public.is_mbg_admin() or lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')));
drop policy if exists "staff_admin_write" on public.staff_members;
create policy "staff_admin_write" on public.staff_members for all
  using (public.is_mbg_admin()) with check (public.is_mbg_admin());

drop policy if exists "orders_select_party_or_staff" on public.orders;
create policy "orders_select_party_or_staff" on public.orders for select
  using (
    public.is_mbg_staff()
    or lower(customer_email) = lower(coalesce(auth.jwt() ->> 'email', ''))
    or lower(seller_email) = lower(coalesce(auth.jwt() ->> 'email', ''))
  );
drop policy if exists "orders_insert_auth" on public.orders;
create policy "orders_insert_auth" on public.orders for insert
  with check (auth.uid() is not null);
drop policy if exists "orders_update_staff" on public.orders;
create policy "orders_update_staff" on public.orders for update
  using (public.is_mbg_staff()) with check (public.is_mbg_staff());

drop policy if exists "chat_select_party" on public.chat_messages;
create policy "chat_select_party" on public.chat_messages for select
  using (
    public.is_mbg_admin()
    or lower(customer_email) = lower(coalesce(auth.jwt() ->> 'email', ''))
    or lower(seller_email) = lower(coalesce(auth.jwt() ->> 'email', ''))
  );
drop policy if exists "chat_insert_auth" on public.chat_messages;
create policy "chat_insert_auth" on public.chat_messages for insert
  with check (auth.uid() is not null);

drop policy if exists "wishlists_insert_auth" on public.wishlists;
create policy "wishlists_insert_auth" on public.wishlists for insert
  with check (auth.uid() is not null);
drop policy if exists "wishlists_admin_read" on public.wishlists;
create policy "wishlists_admin_read" on public.wishlists for select
  using (public.is_mbg_admin());

drop policy if exists "payment_methods_read" on public.payment_methods;
create policy "payment_methods_read" on public.payment_methods for select using (true);
drop policy if exists "payment_methods_admin_write" on public.payment_methods;
create policy "payment_methods_admin_write" on public.payment_methods for all
  using (public.is_mbg_admin()) with check (public.is_mbg_admin());

drop policy if exists "socials_read" on public.socials;
create policy "socials_read" on public.socials for select using (true);
drop policy if exists "socials_admin_write" on public.socials;
create policy "socials_admin_write" on public.socials for all
  using (public.is_mbg_admin()) with check (public.is_mbg_admin());

drop policy if exists "fraud_insert_auth" on public.fraud_alerts;
create policy "fraud_insert_auth" on public.fraud_alerts for insert
  with check (auth.uid() is not null);
drop policy if exists "fraud_admin_read" on public.fraud_alerts;
create policy "fraud_admin_read" on public.fraud_alerts for select
  using (public.is_mbg_admin());

-- 13. STORAGE BUCKETS (for product photos & KYC uploads)
insert into storage.buckets (id, name, public)
values ('product-photos', 'product-photos', true),
       ('kyc-photos', 'kyc-photos', false)
on conflict (id) do nothing;
