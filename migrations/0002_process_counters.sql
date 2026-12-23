-- Counters each running server process keeps in memory, written by the
-- process's own timer every five seconds for `status` (DESIGN.md section 14).
-- Requests change only the numbers in memory, so strangers still write
-- nothing to the database (DESIGN.md section 6).
create table process_counters (
    instance uuid primary key,
    started_at bigint not null,
    seen_at bigint not null,
    -- Requests from a trusted proxy with no usable client address.
    proxy_faults bigint not null default 0,
    -- Requests refused by a rate limit (DESIGN.md section 14).
    rate_limited bigint not null default 0,
    -- The one untrusted address every request in a ten-minute window came
    -- from, the sign of a proxy missing from trusted_proxies, and when.
    one_address text,
    one_address_at bigint
);
