-- The sign-in mark and a held refusal (DESIGN.md 6.1 and section 10). A
-- sign-in sets the mark, with its time and the end of its hold, 11 minutes
-- after the login attempt began. While the hold lasts, a refused refresh
-- token is deleted and the refusal is held until the hold's end instead of
-- revoking at once; a token the sign-in brings settles it. Each mark has an
-- id of its own, so a check can tell whether it claimed the account after
-- the mark was set even within one second.
alter table accounts
    add column signin_mark uuid,
    add column signin_mark_at bigint,
    add column signin_hold_until bigint,
    add column refusal_held_until bigint;

create index accounts_refusal_held on accounts (refusal_held_until) where refusal_held_until is not null;
