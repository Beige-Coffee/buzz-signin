-- What each relay's information document has said, read every minute
-- (DESIGN.md sections 10 and 13): when it was last read, the relay's clock against
-- the database's then, when it last had a `send_later` object, and the
-- longest lengths that object has given. A relay is counted as offering
-- scheduled messages until those lengths have passed since it was last
-- seen, so a relay that is down, or has switched them off, changes nothing.
create table relay_documents (
    relay text primary key,
    read_at bigint,
    clock_offset bigint,
    send_later_seen_at bigint,
    max_not_before_delta bigint,
    release_window bigint
);
