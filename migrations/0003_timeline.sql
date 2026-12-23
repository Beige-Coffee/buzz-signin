-- The timeline the database was last seen on, the one before it, and when
-- it changed (DESIGN.md sections 8 and 14). A change only warns.
alter table server_state
    add column timeline bigint,
    add column timeline_before bigint,
    add column timeline_changed_at bigint;
