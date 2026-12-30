-- Directory sync (DESIGN.md section 19). Without a [directory] section in the
-- configuration all of this stays empty.

-- The people the directory lists now, over SCIM. Only these three values are
-- kept of what a directory sends.
create table directory_people (
    id uuid primary key,
    -- The order they are listed in, page by page.
    seq bigserial not null unique,
    user_name text not null,
    -- In lower case: SCIM compares user names without regard to case. Null
    -- once the name passed to somebody else while this person was inactive.
    user_name_key text unique,
    external_id text unique,
    active boolean not null,
    created_at bigint not null,
    changed_at bigint not null
);

-- What the directory said last about each externalId it has ever named.
-- Never deleted: a person it deleted, or whose externalId it changed, has
-- left until it lists that externalId as active again, also somebody who has
-- never signed in here.
create table directory_standing (
    external_id text primary key,
    user_name text not null,
    active boolean not null,
    -- When the directory last said that they have left, in milliseconds: a
    -- sign-in begun before that ends with it, also once they are back.
    left_ms bigint,
    -- Not heard since `recover`: this database is older than the member
    -- lists, so what it says of this person changes none of them until the
    -- directory has said it again, or an admin has run `directory confirm`.
    held boolean not null default false
);

-- The value of the ID token's claim that `match_claim` names, as of the last
-- sign-in, and which claim that was.
alter table accounts
    add column match_claim text,
    add column match_value text;
create index accounts_match on accounts (match_value) where match_value is not null;
create index key_roles_account on key_roles (account_id);

-- Every key that was to go on or come off a member list: the record, and
-- the queue. Rows are never deleted. The newest row of a relay and key that
-- no later one overtook says where the key belongs.
create table member_changes (
    id bigserial primary key,
    event text not null check (event in ('joined', 'left')),
    user_name text not null,
    external_id text not null,
    pubkey text not null,
    relay_url text not null,
    due_at bigint not null,
    done_at bigint,
    overtaken_at bigint,
    -- The relay said this key owns the community.
    owner boolean not null default false,
    problem text,
    attempts integer not null default 0,
    next_attempt_at bigint not null,
    claimed_until bigint,
    -- When the request now under way was sent, and when the last one was
    -- whose answer never came: the relay may still act on it.
    sent_at bigint,
    lost_at bigint,
    -- Until then a request for the opposite, sent earlier, may still reach
    -- the relay, so this change is sent again after it was confirmed.
    stray_until bigint
);
create unique index member_changes_waiting on member_changes (relay_url, pubkey)
    where done_at is null and overtaken_at is null;
create index member_changes_key on member_changes (relay_url, pubkey, id);
create index member_changes_due on member_changes (relay_url, next_attempt_at)
    where overtaken_at is null and (done_at is null or stray_until is not null);

-- When each relay's member list was last read and compared, and what stopped
-- the last try.
create table member_lists (
    relay_url text primary key,
    compared_at bigint,
    problem text,
    -- Counted up to ask the running server for a comparison now. One that
    -- was under way when it was asked for doesn't count as the one.
    asked bigint not null default 0
);
