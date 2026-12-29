-- Passwords are stored as ciphertext only. Encryption happens on the client
-- with a key derived from the user's master password, so nobody who dumps this
-- table can read them, including whoever runs the database. The service and
-- username columns are plaintext.

create table if not exists public.passwords (
    id                 uuid primary key default gen_random_uuid(),
    user_id            uuid not null references auth.users (id) on delete cascade,
    service            text not null check (length(service) between 1 and 255),
    username           text not null check (length(username) between 1 and 255),
    -- Format: v1.<iv>.<tag>.<ciphertext>, all base64url. See crypto/cipher.ts.
    encrypted_password text not null,
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now()
);

-- One entry per service per user, which is what `get <service>` assumes. Kept
-- outside `create table` so that it also applies to a table that already exists.
create unique index if not exists passwords_user_service_idx
    on public.passwords (user_id, service);

-- Keep updated_at honest even if a client forgets to set it.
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

-- The CLI ships the anon key, so these policies are the only thing preventing
-- one authenticated user from reading another's rows. Without them the vault
-- is world-readable to anyone who signs up.

alter table public.passwords enable row level security;

-- Policies only filter rows. The role also needs access to the table itself,
-- which Supabase no longer grants to new tables by default.
grant select, insert, update, delete on public.passwords to authenticated;

-- FORCE also subjects the table owner to these policies. auth.uid() is null in
-- the dashboard SQL editor, so after this even the project owner cannot select
-- from this table there. That is the intended posture -- the rows are ciphertext
-- and nobody, including you, should be reading them out of band.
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
