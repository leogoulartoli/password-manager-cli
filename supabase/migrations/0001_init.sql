-- Passwords are encrypted before they get here. Service and username are not.

create table if not exists public.passwords (
    id                 uuid primary key default gen_random_uuid(),
    user_id            uuid not null references auth.users (id) on delete cascade,
    service            text not null check (length(service) between 1 and 255),
    username           text not null check (length(username) between 1 and 255),
    -- Format: v1.<iv>.<tag>.<ciphertext>
    encrypted_password text not null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now()
);

-- Kept outside `create table` so it also applies to a table that already exists.
create unique index if not exists passwords_user_service_idx
    on public.passwords (user_id, service);

create or replace function public.touch_updated_at()
returns trigger
language plpgsql
as $$
begin
    new.updated_at = now();
    return new;
end;
$$;

drop trigger if exists passwords_touch_updated_at on public.passwords;
create trigger passwords_touch_updated_at
    before update on public.passwords
    for each row
    execute function public.touch_updated_at();

-- The anon key is public, so only these policies keep users out of each other's rows.
alter table public.passwords enable row level security;

-- Policies only filter rows. Supabase no longer gives access to new tables by default.
grant select, insert, update, delete on public.passwords to authenticated;

-- Apply the policies to the table owner too.
alter table public.passwords force row level security;

drop policy if exists "passwords are selectable by owner" on public.passwords;
create policy "passwords are selectable by owner"
    on public.passwords for select
    using (auth.uid() = user_id);

drop policy if exists "passwords are insertable by owner" on public.passwords;
create policy "passwords are insertable by owner"
    on public.passwords for insert
    with check (auth.uid() = user_id);

drop policy if exists "passwords are updatable by owner" on public.passwords;
create policy "passwords are updatable by owner"
    on public.passwords for update
    using (auth.uid() = user_id)
    with check (auth.uid() = user_id);

drop policy if exists "passwords are deletable by owner" on public.passwords;
create policy "passwords are deletable by owner"
    on public.passwords for delete
    using (auth.uid() = user_id);
