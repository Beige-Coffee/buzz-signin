# Running buzz-signin: notes for operators

This is an early version, and it has never run in a real deployment. The notes come from the test stack, from the by-hand tests with Google, Okta and Entra ID, and from the tests of directory sync. [DESIGN.md](DESIGN.md) says how each part works.

- [Setting it up](#setting-it-up)
- [Notes for each provider](#notes-for-each-provider)
- [Directory sync](#directory-sync)
- [Removing someone](#removing-someone)
- [A lost or stolen device](#a-lost-or-stolen-device)
- [A leaked signing key](#a-leaked-signing-key)
- [After restoring a backup](#after-restoring-a-backup)
- [Upgrading from 0.1, and the way back](#upgrading-from-01-and-the-way-back)
- [Relay release 0.3.0](#relay-release-030)
- [Behind a proxy: a refused request may get 502](#behind-a-proxy-a-refused-request-may-get-502)

## Setting it up

1. **Postgres.** Give the server a database of its own, on the same host or a private network, because the connection has no TLS.
2. **The master secret.** `buzz-signin new-master-secret <path>` writes one to a new file that only its owner can read. Keep a copy apart from the database's backups. Without it the stored signing keys and refresh tokens cannot be opened.
3. **The provider.** Register a confidential web application for the authorization code flow. Its one redirect URI is the server's `public_url` followed by `/oidc/callback`.
4. **The client secret.** Put it in a file of its own and name the file with `client_secret_file` in `[oidc]`. The server reads it once, at start, and refuses to start if the file is missing or empty.
5. **The configuration.** Section 9 of the design has an example with the access rules. Nobody gets in unless a rule allows them.
6. **Check and start.** `buzz-signin check-config` checks the file against the provider and doesn't need the database yet, `buzz-signin migrate` sets up the database, and `buzz-signin serve` runs the server.
7. **The proxy in front.** TLS ends there.
   - List its address in `trusted_proxies`. Without that, everyone shares one rate limit, and the limit on failed credentials is off: anyone on the internet can then make the server read its database with made-up tokens, as often as they like.
   - Let only the proxy reach the `listen` address: use a loopback address or a private network, or a firewall. The limit on failed credentials doesn't count a caller who comes in directly with a forwarding header of their own.
   - Give it a time limit for requests that arrive slowly, because the server has none.
8. **The relay.** `buzz-signin print relay-env` prints the relay's settings. The relay fetches the server's keys from its public address over HTTPS, and that name has to resolve to public addresses from where the relay runs.
9. **Wait six minutes.** A new signing key is published for that long before it signs anything, so the first person can enter only after that.

Signing in does not make someone a member of the community. Where the relay requires membership, as Buzz's own Compose settings do, people still need an invite, unless [directory sync](#directory-sync) puts them on the member list.

`/healthz` says the process is up, and `/readyz` says it can serve. `buzz-signin status` shows the keys, the commands a relay has not accepted yet, and what needs your attention.

## Notes for each provider

The server checks with the provider, using a refresh token, that each person still has access: every 15 minutes while they are connected and every hour while they are only signed in. So the provider has to give this client refresh tokens. If every sign-in ends with `server_error` and `status` counts sign-ins without a refresh token, it is not giving them.

A provider that ends refresh tokens at a fixed age, whatever their use, signs each person out at that age. Give this client a limit on idle time, or a fixed age longer than the 30-day session and the 90 days an agent can run.

### Google Workspace

Use the `google` preset, and list your domains in `hosted_domains`. Create the client as a web application, of the "Internal" user type, which limits it to your Workspace organization.

For the way back in after a lost device, turn on "Session age claims" in the Google Auth Platform, under Settings, Advanced Settings. Google then says when a person last logged in. Google's page says the app has to be published and verified for that (https://developers.google.com/identity/siwg/security-bundle).

### Microsoft Entra ID

Use the `generic` preset with the issuer `https://login.microsoftonline.com/<tenant id>/v2.0`.

**Rules by email or domain admit nobody.** They count only an email the provider says is verified, and Entra ID's tokens do not say so. Use another claim, but not `email` or `preferred_username`: both can change, and Microsoft says not to decide access by them (https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference). `stack/signin-entra.toml` has a rule that lets in everyone in the tenant whom the application lets in:

```toml
[[access.rules]]
claim = "tid"
claim_values = ["YOUR-TENANT-ID"]
```

### Okta

Use the `generic` preset. In the application's General Settings, select Refresh Token as a grant type (https://developer.okta.com/docs/guides/refresh-tokens/main/). `stack/signin-okta.toml` is the pattern the test used, with the issuer `https://YOUR-ORG.okta.com`.

After `users unlink`, Okta let a person back in without the server having to ask for a new login. The test did not record whether Okta asked for the password. For a lost device, end the person's Okta sessions as well.

### Keycloak

Use the `generic` preset. The client in `stack/keycloak/team-test-realm.json` is a working example: confidential, with the standard flow on, direct access grants off, PKCE with `S256`, and one redirect URI. The test realm gives offline sessions an idle limit of 30 days and no fixed age.

Keycloak 26.4 ended a browser session whose only application was this server as soon as the sign-in finished. So a person whose only application at Keycloak is Buzz types their password at every sign-in.

## Directory sync

Your company's directory can tell this server who joins and who leaves. Whoever it lists as active is put on the community's member list with the first pass their app gets, with no invite. Whoever it switches off or deletes is signed out within seconds, can't sign in any more, and comes off the member list with their agents. People the directory has never listed, and guests you invited by hand, stay as they are.

**1. The relay.** It needs Buzz's operator API for members, which came with release 0.4.0. The automated tests ran on 0.5.0. Release 0.3.0 [doesn't have it](#relay-release-030). Make a Nostr key for this server alone, and give the relay:

```sh
RELAY_OPERATOR_API_ORIGIN=https://admin.buzz.example.com
RELAY_OPERATOR_PUBKEYS=<this server's operator public key>
```

`buzz-signin print relay-env` names the public key once the configuration below is in place. The `community_id` you need there is in Buzz's own database: `select id, host from communities;`. Two things to know about the list of operators:

- **An operator may do more than change member lists:** Buzz lets one create, transfer and delete communities. So keep the key's file as safe as the master secret.
- While `RELAY_OPERATOR_PUBKEYS` is empty, the relay's owner can use Buzz's admin console. Once it holds a key, the owner no longer can. Add the owner's own key if they use the console.

**2. This server.** Put a long random token in a file, such as from `openssl rand -hex 32`, and the operator's secret key, 64 hex characters, in another.

```toml
[directory]
token_files = ["/etc/buzz-signin/directory-token"]
match_claim = "sub"  # Okta. For Entra ID: "oid"
compare_interval_seconds = 3600

[[relays]]
url = "wss://buzz.example.com"
community_id = "0f8f3c52-6a51-4c37-9a5b-6f0d1c2b3a4d"
operator_origin = "https://admin.buzz.example.com"
operator_key_file = "/etc/buzz-signin/operator-key"
```

- `match_claim` is the claim of the ID token that holds the same value as the directory's `externalId`. That is how this server knows that the person signing in is the one the directory means. The value must never change and never pass to somebody else, so an email address or a user name won't do: somebody whose value changes counts as a person the directory has never listed.
- `operator_origin` is the relay's `RELAY_OPERATOR_API_ORIGIN`, letter for letter. Requests go to `command_url` if the relay has one, and to `operator_origin` if not.

`buzz-signin check-config` asks each relay for its member list and says what is wrong.

**3. The directory.** Its address here is `<public_url>/scim/v2`, and it signs in with the token as a bearer token. A directory in the cloud has to reach that address from outside. This server takes people and no groups, so turn groups off where that is possible.

The steps below use two commands. The first shows a person's entry here with its `id`, and the second deletes it:

```sh
curl -G -H "Authorization: Bearer $(cat /etc/buzz-signin/directory-token)" --data-urlencode 'filter=userName eq "kim@example.com"' https://signin.example.com/scim/v2/Users
curl -X DELETE -H "Authorization: Bearer $(cat /etc/buzz-signin/directory-token)" https://signin.example.com/scim/v2/Users/<id>
```

*Okta.* These steps were tried on 2026-12-29 with a real Okta, version 2026.50.1 in its free developer plan.

1. **Make a second integration that is only for the directory.** The OIDC integration that people signed in with had no setting for SCIM. (Okta's documentation says that one made in the Okta Integration Wizard can have it: https://help.okta.com/en-us/content/topics/apps/apps_app_integration_wizard_scim.htm.) Under Applications choose Create App Integration, then SWA. Nobody signs in there, so any address will do as its login page, and you can hide its icon from the users. Then, under General, App Settings, Edit, choose SCIM as Provisioning and save.
2. Under Provisioning, Integration, Edit, enter the address as the SCIM connector base URL and `userName` as the unique identifier field for users. Of the provisioning actions turn on Push New Users and Push Profile Updates, and leave Push Groups off. Choose HTTP Header as the authentication mode and enter the token alone: Okta's form already has "Bearer" in front of the field. Test the connection and save.
3. Under Provisioning, To App, Edit, turn on Create Users, **Update User Attributes** and Deactivate Users. Leave Sync Password off. Okta sends a password with a new person even so. This server neither uses nor keeps it.
4. Under Assignments, assign the same people as in the integration they sign in with. At first nobody is assigned, not even you.

Okta sends its own id of the user as `externalId`, and the ID token has the same id as `sub`, so `match_claim = "sub"` fits. A new person, a new user name, a deactivation and an assignment to this integration that is taken away arrive here within seconds. Whoever loses only the integration they sign in with stays on the member list, so take both away.

**Somebody who is only suspended stays on the member list,** because Okta sends nothing about it. Their access still ends, with this server's next check at Okta: within 15 minutes if they are connected, and within an hour if not. So deactivate whoever leaves.

**After an outage of this server, look in Okta under Dashboard, Tasks.** Okta sends each change once, and in the test it hadn't tried again half an hour later. Whoever was deactivated during the outage loses access here with the next check, as above, but stays on the member list, and whoever was assigned isn't listed yet. The tasks are called "Application accounts need deprovisioning" and "Application assignments encountered errors". Open each, tick your integration, which has the number of people beside it, and choose Retry Selected. **Not Mark Selected Complete:** that sends nothing and takes the person off Okta's list, so a leaver stays on the member list here. If it has happened, delete their entry with the second command above. Leave "Don't create deprovisioning tasks" alone, or Okta no longer shows you which leavers failed.

**When a user name passes to somebody else,** Okta finds the old entry by that name, switches it on again, and writes the new person into it a moment later. So the new one is in and the one before stays out. The last step needs Update User Attributes, and it has to arrive. Without it, or when this server is just restarting at that moment, the one who left counts as back and the new one isn't matched. This server can't tell that from the same person coming back, so it logs a warning with the entry's id each time an update switches an entry on again. **Look at the entry after every such warning,** with the first command above or by its id, at `https://signin.example.com/scim/v2/Users/<id>`: its `externalId` has to be the id at the end of the address of the person's page in Okta's admin console. If it isn't, make sure that Update User Attributes is on, then take the person's assignment away and give it again.

**To have Okta send everybody again,** give a field that nobody uses another value: under Provisioning, To App, Attribute Mappings, for example Organization with "Same value for all users". Save it, then choose Force Sync above the list. Force Sync alone sends only what has changed. Those who have left aren't sent.

*Microsoft Entra ID.* These steps were tried on 2026-12-29 and 30 with a real tenant on the free plan. That plan assigns single people to an application. Assigning groups needs a paid one.

1. **Make a second application that is only for the directory.** The app registration that people sign in with can't send people to this server, and its Provisioning page says so. Under Enterprise apps choose New application, Create your own application, and "Integrate any other application you don't find in the gallery".
2. In it, under Provisioning, New configuration, leave Bearer authentication and enter the address as Tenant URL and the token as Secret token. Test the connection, then create.
3. **Under Attribute mapping, let `externalId` come from `objectId`.** Entra's default is `mailNickname`, which matches nobody here. With `match_claim = "oid"` the two are the same. The pencil at the end of a row opens it. Choose Apply there, then Save below the list and Yes. This server uses only `userName`, `externalId` and `active`, so the other rows aren't needed.
4. Under Scoping filters choose Edit. On the tab Groups of the first page set Enable group provisioning to Disabled. On the page "Select users and groups" add the same people as in the application they sign in with, then save.
5. Try one person with Provision on demand. The result lists what was sent, and `externalId` there has to be the person's object ID. Then choose Start provisioning in the overview.

Good to know about it:

- It works in rounds, about every 40 minutes by Microsoft's documentation and every 20 in the test. Whoever loses the directory's application, or whose account is switched off, comes off the member list with the next round. Whoever loses only the application they sign in with stays on it, because the directory still lists them as active. So take both away. Switching the account off ends their access before the round: this server's next check at Entra ID does it, within 15 minutes if they are connected and within an hour if not. **For somebody who has to be out at once,** take the directory's application away from them and then choose them under Provision on demand. In the test that message came within seconds, and their connection ended a tenth of a second later.
- **After a long outage of this server it may take a day.** When its requests fail, Entra ID puts the job in quarantine and tries less and less often, down to once a day. In the test the next try was more than an hour and a half away after a night without an answer, and almost a day away after 15 hours. So after an outage look at the overview, and choose Restart provisioning if it says so (https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-quarantine-status). In the test the next round then came after 20 minutes, and it also reported an account that had been switched off in between.
- **If this server gets another address, enter the token again** together with the new Tenant URL. With only the address changed, Entra ID didn't send the stored token, and the connection test failed with a 401.
- Somebody new whose account is switched off isn't sent at all, so they aren't listed here.
- A user name that passes to somebody else hasn't been tried with Entra ID. Look at the new person's entry afterwards, with the first command above: its `externalId` has to be their object ID. If it isn't, the one who left counts as back, so delete the entry with the second command.
- With "Prevent accidental deletions" on, a round with more leavers than its threshold waits for an admin to allow it. This one comes from Microsoft's documentation and wasn't part of the test.

*authentik.* This one has been tried, with version 2026.11.1 and its own defaults (`stack/tests/authentik_checks.py`).

1. Under Applications, Providers, make a SCIM provider with the address as URL and the token as a static token.
2. Edit the application people sign in with, and add it there under Backchannel Providers.
3. Set `match_claim = "sub"`.
4. authentik says of every email address that it isn't verified, so a rule about addresses or domains lets nobody in. A rule on `iss` lets in everybody whom the application lets in, and one on `groups` only some of them.

Good to know about it:

- A change reaches this server at once. If this server is down, authentik tries again for about twelve minutes. After that a switch-off comes with its next full sync, which it does every four hours. Taking the application away from somebody waits for that, too.
- **A deletion it gave up on never comes,** because authentik forgets the person's entry here together with the person. Their session still ends and they can't sign in, but their key stays on the member list until you delete their entry here, with the two `curl` commands above. So switch people off in authentik before you delete them.
- It also sends its groups and shows a warning for each, "this server takes people and no groups". That does no harm.

**Is it right?** Have one person sign in, then run `buzz-signin users show <email>`. It says which value the person is matched by and what the directory says about it. "Never listed" for somebody the directory does list means that `externalId` and `match_claim` don't fit together. Until they do, somebody who leaves is not cut off by the directory.

**The first time.** A person who has signed in before is matched at once with `match_claim = "sub"`, and at their next sign-in with any other claim. Until then a leave refuses that sign-in but doesn't end the session they have or take their key off, and neither does `users block` take the key off. `buzz-signin status` counts these people as "not matched". After choosing another claim than `sub`, or changing `match_claim`, run `buzz-signin users revoke <email>` for those who shouldn't wait, so that they have to sign in again. The directory may send everybody in one go.

**How long it takes.** In the tests somebody who was switched off lost their connection within a tenth of a second or so, and was off the member list within the same second. That was so with a real Okta and a real Entra ID, too. When somebody's join and leave come right after each other, the two requests can cross on the way to a relay, and its list is right about six seconds later. Their session ends at once all the same. 5,000 people sent in one go were all on the lists of two relays after one to two minutes. Leave room for that on the relay's disk: Buzz writes its whole member list again with every change, and its database grew by some 800 MB in that time. Postgres uses that room again later.

**Seeing what happened.** `buzz-signin directory log` prints every key that was to go on or come off a member list, when it was due (`due_at`), when the relay confirmed it (`done_at`), and what is in the way if it hasn't. The times are in UTC. `buzz-signin status` counts what is waiting.

- **A relay that is down** gets its changes when it is back, within a minute. Nobody else waits for it.
- **The owner of a community can't be taken off its member list.** The rest of their access ends, and `status` names them until the community has another owner.
- **To keep somebody out whom the directory lists,** use `buzz-signin users block`. It needs an account here, so somebody who has never signed in can't be blocked yet: switch them off in the directory. If you only take them off the member list by hand, they are back at the next comparison.
- **An agent's key** is never put on a member list by this server. It comes off with its owner, and you put it back by hand if they return. After `agents revoke` the agent has no access any more, but a key you put on a list stays there until you take it off or its owner leaves.
- **The directory gets a 409 for somebody who comes back.** It didn't find them by their user name, most likely because that is a new one, and sends them as new, but their old, switched-off entry still has their `externalId`. Find that entry with the first `curl` command above and the filter `externalId eq "<their id>"`, delete it with the second, and have the directory send them again.
- **A new token.** Add a second file to `token_files`, restart, change the token at the directory, then take the first file out and restart.
- **What it keeps.** Of everybody the directory has ever listed, the user name, the `externalId` and whether they are active, and the record of the member list changes. That stays when they have left and are deleted, because it is what keeps them out. No command deletes it.
- **Switching it off.** First wait until `buzz-signin status` says `0 waiting` for every member list. Without the `[directory]` section this server changes no member list any more, so a leaver whose removal still waits for a relay stays on its list. Nor does it look at what the directory said. Somebody it had switched off can then sign in again if the provider lets them, so run `buzz-signin users block <email>` for those first. That needs an account here: for a leaver who has never signed in, see to it that the provider refuses them.

## Removing someone

With [directory sync](#directory-sync), switch the person off in the directory, and steps 1 and 2 are done. How soon the directory passes that on is up to the directory: Entra ID, for one, works in rounds of about 40 minutes. For somebody who has to be out this minute, do step 1 as well.

1. **Cut them off.** `buzz-signin users block <email>` ends their sessions and their agents' access, tells each relay to drop them, and refuses their next sign-in. It takes seconds.

   Removing them at the provider does the same without a command, but later: at the next check, within about 15 minutes for someone connected and about an hour for someone who is only signed in. If you removed them from a group that a rule tests, block them here as well, because no test covers that case yet.
2. **Remove their key from the community's member list,** and their agents' keys if they are on it. For somebody the directory has listed and this server has matched, `users block` does it. For anybody else this server doesn't.
3. **Look at the community's NIP-FI allowlist,** if it has one turned on. It came with release 0.4.0 and is off by default. A key on that list gets in without signing in, so take the person's key off it too.

`buzz-signin users show <email>` shows the person's state and key, and `buzz-signin agents list` shows the agents. The commands take an email address, the person's public key in hex, or the account id.

## A lost or stolen device

1. `buzz-signin users unlink <email>`. The person's key and their agents' keys stop working at once and can never be linked again.
2. End the person's sessions at the provider, so that the lost device cannot sign in there.
3. Remove the old key from the community's member list. For somebody the directory lists, this server does it.
4. The person signs in on their new device, which links a new key, and you invite that key, unless the directory lists them. The server lets them in only after a login at the provider that is newer than the unlink.

**With Google,** step 4 needs one more thing, because Google takes no request for a new login:

- With "Session age claims" on, the person signs out of Google in the browser and signs in again from the app. The page they see tells them so.
- With it off, no sign-in can show that it is newer than the unlink, so every one is refused. A Workspace admin first ends all of the person's Google sessions with the Admin SDK's [`users.signOut`](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/signOut). Then run `buzz-signin users allow-login <email> --yes`, which lets the next sign-in in. Never run it before `users.signOut`: the lost device's own Google login would be let in too.

## A leaked signing key

1. `buzz-signin keys list` shows the keys, and `buzz-signin keys revoke <key id>` removes one. Wait until the command returns, about ten seconds.
2. Check that the key set, at `<public_url>/.well-known/jwks.json`, no longer lists the key.
3. Restart the relay. Every connection closes, and the relay fetches the new key set before it lets anyone in. Without the restart, connections made with the old key stay open for up to an hour.
4. Tell people to quit and reopen the app. "Try again" keeps presenting the old pass.

**If the database or the master secret may have been stolen,** the thief may hold every key. Stop every copy of the server, put a new master secret in the configuration in place of the old one, and run `buzz-signin keys reset --yes`. Start the server, wait until the key set shows the new keys, and restart the relay. Nothing is issued for the first six minutes, and everyone signs in again.

## After restoring a backup

A database restored to an earlier moment lets back in everyone who was removed since.

- **It may have gone back in time:** a restored backup, a snapshot, a point-in-time recovery, or a failover to a replica that was behind. Run `buzz-signin recover`. It ends every session, replaces the signing keys and tells each relay to drop everyone. Then start the server, and once the key set shows the new keys, restart the relay. Enter again every block, unlink and agent revocation made since the backup, and compare the community's member list with the provider.

  With directory sync, the restored data still has as active whoever has left since the backup. So after `recover` it changes no member list by what that data says about a person until the directory has said again whether that person is active. **They can still sign in until then, if the provider lets them.** `buzz-signin status` counts who is waiting. Once the server runs:

  1. Have the directory send everybody again: in Entra ID with "Restart provisioning", in Okta with a changed field and Force Sync ([Directory sync](#directory-sync)).
  2. Switch off once more in the directory whoever has left since the backup, or run `buzz-signin users block <email>` for them. Where the directory can't say it any more, because the person is deleted there or switched off already, delete their entry here with the two `curl` commands from [Directory sync](#directory-sync). That also works for somebody who never signed in here.
  3. Run `buzz-signin directory confirm --yes`. It takes the data as it is now for everybody still waiting, and the member lists are put right within seconds.
  4. Look through the community's member list once by hand. A key that somebody linked after the backup isn't in the restored data, so it doesn't come off by itself unless they sign in again before they leave.
- **It lost nothing:** a planned move or upgrade with every copy of the server stopped. Run `buzz-signin adopt-database --yes`.

The server notices some of these by itself and refuses to serve until you have run one of the two. It cannot notice a restore that copies the database's files, such as a disk snapshot or a point-in-time recovery, so don't wait for it.

Most operator actions are recorded only in the database. Keep a list of blocks, unlinks and agent revocations somewhere else.

## Upgrading from 0.1, and the way back

1. Make a backup of the database, and stop every copy of the server. A copy of 0.1 left running knows no directory and lets in whom the directory has switched off.
2. Put the new program in place and start it. It changes the database by itself in well under a second. People and agents stay signed in, and their connections to the relay stay open.

Without a `[directory]` section nothing else changes.

**Back to 0.1.** The old program doesn't start on the changed database: "migration 9 was previously applied but is missing". To take the change out, wait until `buzz-signin status` says `0 waiting` for every member list, stop the new server, run this in its database, and start the old one, with the `[directory]` section and the relays' three settings for it removed from the configuration:

```sql
begin;
drop table directory_people, directory_standing, member_changes, member_lists;
alter table accounts drop column match_claim, drop column match_value;
drop index key_roles_account;
delete from _sqlx_migrations where version = 9;
commit;
```

People and agents stay signed in once more, and the member lists stay as they are. What is lost is all the directory has said. **Somebody it had switched off can sign in again if the provider lets them,** so run `buzz-signin users block <email>` for those first. For a leaver who has never signed in here, see to it that the provider refuses them.

## Relay release 0.3.0

Nothing in this section holds for 0.4.0 and later, so move to one of those if you can. That step changes Buzz's database, needs downtime, and has no way back but a backup. Follow [Buzz's own steps](https://github.com/block/buzz/blob/relay-v0.4.0/crates/buzz-relay/CHANGELOG.md#before-you-upgrade-from-030).

**Directory sync can only end access there.** 0.3.0 has no operator API for members, so this server can neither put people on the member list nor take them off it. Leave `community_id`, `operator_origin` and `operator_key_file` out for that relay. People need an invite as before. Whoever leaves the directory is signed out and disconnected at once, and you take their key off the list by hand.

**A person allowed back waits up to one assertion lifetime.** On 0.3.0, cutting someone off blocks their key until every pass they were given has expired. So a person who is removed and then allowed back is refused for up to an hour, even after a new sign-in. Release 0.4.0 and later let them in at once. With 0.3.0, a shorter lifetime makes the wait shorter, and voice calls shorter too:

```toml
assertion_lifetime_seconds = 600
```

Change the lifetime here first, wait until the longer passes have run out, and then change the relay's setting to match (`print relay-env`).

**A gap after the relay restarts.** 0.3.0 forgets its blocks when it restarts. This server sends each one again every minute until it has run out, so a removed person who still holds a pass can connect for up to a minute after a restart. It took 46 seconds in the test. Release 0.4.0 and later keep their blocks across a restart.

**Scheduled messages.** Release 0.3.0 has none, so `watch_signed_out` can stay off. From 0.4.0 on, a relay offers them if its operator turns them on. Then turn `watch_signed_out` on, too. `status` warns if the two disagree.

## Behind a proxy: a refused request may get 502

When the server refuses a request before it has read all of its body, it closes the connection. If the proxy is still sending the body at that moment, it answers 502 in place of the server's own answer, such as a 429. Only that one refused request is affected.

In a test behind Caddy, a flood of 3,000 requests whose bodies arrived 50 ms after their headers got 11 answers of 502 and 2,987 of 429. Floods whose bodies arrived with their headers got none.
