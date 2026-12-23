-- buzz-signin schema, version 1 (DESIGN.md section 8). Times are Unix
-- seconds read from the database clock, clock_timestamp() (section 10).

create table server_state (
    id smallint primary key default 1 check (id = 1),
    key_counter bigint not null default 0,
    system_identifier text,
    database_oid bigint,
    table_oid bigint,
    recorded_at bigint
);
insert into server_state (id) values (1);

create table accounts (
    id uuid primary key,
    provider_issuer text not null,
    provider_subject text not null,
    email text,
    status text not null default 'active' check (status in ('active', 'blocked')),
    nostr_pubkey text unique,
    auth_counter bigint not null default 0,
    latest_iat bigint,
    latest_exp bigint,
    cutoff bigint,
    refresh_sealed bytea,
    refresh_client_id text,
    token_count bigint not null default 0,
    last_check_at bigint,
    last_check_claims jsonb,
    unavailable_at bigint,
    -- Set by `users unlink`: a sign-in needs a provider login later than
    -- this (routes/login.rs, fresh_enough).
    fresh_login_after bigint,
    lease_owner uuid,
    lease_until bigint,
    created_at bigint not null,
    unique (provider_issuer, provider_subject)
);

-- Every Nostr key the server has ever known. Never deleted, so a key cannot
-- change role or account, and a retired key cannot come back.
create table key_roles (
    pubkey text primary key,
    role text not null check (role in ('person', 'agent')),
    account_id uuid not null references accounts (id),
    retired_at bigint,
    created_at bigint not null
);

create table login_codes (
    code_hash bytea primary key,
    attempt_id text not null unique,
    account_id uuid not null references accounts (id),
    auth_counter bigint not null,
    challenge bytea not null,
    expires_at bigint not null,
    used_at bigint,
    created_at bigint not null
);

create table sessions (
    session_hash bytea primary key,
    account_id uuid not null references accounts (id),
    auth_counter bigint not null,
    expires_at bigint not null,
    email text,
    created_at bigint not null,
    last_used_at bigint
);
create index sessions_account on sessions (account_id);

create table agents (
    agent_pubkey text primary key,
    account_id uuid not null references accounts (id),
    owner_pubkey text not null,
    revoked_at bigint,
    created_at bigint not null
);
create index agents_account on agents (account_id);

create table agent_grants (
    grant_hash bytea primary key,
    agent_pubkey text not null references agents (agent_pubkey),
    auth_counter bigint not null,
    last_used_at bigint not null,
    final_expiry bigint not null,
    created_at bigint not null
);
create index agent_grants_agent on agent_grants (agent_pubkey);

create table proof_replays (
    route text not null,
    event_id text not null,
    accepted_at bigint not null,
    primary key (route, event_id)
);

create table signing_keys (
    kid text primary key,
    public_jwk jsonb not null,
    private_sealed bytea not null,
    state text not null check (state in ('active', 'standby', 'retired', 'revoked')),
    created_at bigint not null,
    published_at bigint,
    publish_until bigint
);
create unique index signing_keys_one_active on signing_keys (state) where state = 'active';
create unique index signing_keys_one_standby on signing_keys (state) where state = 'standby';

create table relay_commands (
    id bigserial primary key,
    relay_url text not null,
    target_pubkey text not null,
    until_at bigint not null,
    revoke_through bigint,
    reason text not null,
    attempts integer not null default 0,
    last_result text,
    claimed_until bigint,
    delivered_at bigint,
    last_sent_at bigint,
    next_attempt_at bigint not null default 0,
    created_at bigint not null
);

create table audit_events (
    id bigserial primary key,
    at bigint not null,
    account_id uuid,
    action text not null,
    detail jsonb not null default '{}'::jsonb
);
