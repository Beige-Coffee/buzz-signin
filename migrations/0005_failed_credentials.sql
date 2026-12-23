-- Counters for the limit on failed credential checks per client address
-- (DESIGN.md section 14), written like the others by each process's own timer.
alter table process_counters
    -- Requests refused before the database read because their address had
    -- used up its allowance of failed credential checks.
    add column failed_refused bigint not null default 0,
    -- Requests with a forwarding header from an address not in
    -- trusted_proxies: a proxy missing from the list, or a caller posing as
    -- one. Failed credential checks from them are not counted.
    add column unlisted_forwarded bigint not null default 0;
