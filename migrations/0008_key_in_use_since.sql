-- When the signing key in use came into use (DESIGN.md section 7). A standby
-- is as old as the last rotation by the time it is promoted, so a key's own
-- age does not say how long it has signed. The key in use now counts from
-- this migration.
alter table signing_keys add column active_since bigint;
update signing_keys set active_since = floor(extract(epoch from clock_timestamp()))::bigint where state = 'active';
