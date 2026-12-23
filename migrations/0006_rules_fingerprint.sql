-- The fingerprint of the access rules (and the provider-level settings the
-- rules are judged with) that an account's last check or sign-in was judged
-- by (DESIGN.md section 10). An account judged by other rules is checked again
-- before anything more is issued to it. Null, for an account judged before
-- this column, counts as other rules.
alter table accounts add column last_check_rules text;
