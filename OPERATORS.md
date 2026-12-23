# Running buzz-signin: notes for operators

This is an early version, and it has never run in a real deployment. The notes come from the test stack and from the by-hand tests with Google, Okta and Entra ID. [DESIGN.md](DESIGN.md) says how each part works.

- [Setting it up](#setting-it-up)
- [Notes for each provider](#notes-for-each-provider)
- [Removing someone](#removing-someone)
- [A lost or stolen device](#a-lost-or-stolen-device)
- [A leaked signing key](#a-leaked-signing-key)
- [After restoring a backup](#after-restoring-a-backup)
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

Signing in does not make someone a member of the community. Where the relay requires membership, as Buzz's own Compose settings do, people still need an invite.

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

## Removing someone

1. **Cut them off.** `buzz-signin users block <email>` ends their sessions and their agents' access, tells each relay to drop them, and refuses their next sign-in. It takes seconds.

   Removing them at the provider does the same without a command, but later: at the next check, within about 15 minutes for someone connected and about an hour for someone who is only signed in. If you removed them from a group that a rule tests, block them here as well, because no test covers that case yet.
2. **Remove their key from the community's member list,** and their agents' keys if they are on it. This server does not do it.
3. **Look at the community's NIP-FI allowlist,** if your relay has one. It is new on Buzz's main branch (block/buzz#10484) and off by default. A key on that list gets in without signing in, so take the person's key off it too.

`buzz-signin users show <email>` shows the person's state and key, and `buzz-signin agents list` shows the agents. The commands take an email address, the person's public key in hex, or the account id.

## A lost or stolen device

1. `buzz-signin users unlink <email>`. The person's key and their agents' keys stop working at once and can never be linked again.
2. End the person's sessions at the provider, so that the lost device cannot sign in there.
3. Remove the old key from the community's member list.
4. The person signs in on their new device, which links a new key, and you invite that key. The server lets them in only after a login at the provider that is newer than the unlink.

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
- **It lost nothing:** a planned move or upgrade with every copy of the server stopped. Run `buzz-signin adopt-database --yes`.

The server notices some of these by itself and refuses to serve until you have run one of the two. It cannot notice a restore that copies the database's files, such as a disk snapshot or a point-in-time recovery, so don't wait for it.

Most operator actions are recorded only in the database. Keep a list of blocks, unlinks and agent revocations somewhere else.

## Relay release 0.3.0

**A person allowed back waits up to one assertion lifetime.** On 0.3.0, cutting someone off blocks their key until every pass they were given has expired. So a person who is removed and then allowed back is refused for up to an hour, even after a new sign-in. A relay built from Buzz's main branch, from block/buzz#9917 on, lets them in at once. With 0.3.0, a shorter lifetime makes the wait shorter, and voice calls shorter too:

```toml
assertion_lifetime_seconds = 600
```

Change the lifetime here first, wait until the longer passes have run out, and then change the relay's setting to match (`print relay-env`).

**A gap after the relay restarts.** 0.3.0 forgets its blocks when it restarts. This server sends each one again every minute until it has run out, so a removed person who still holds a pass can connect for up to a minute after a restart. It took 46 seconds in the test. A relay built from the main branch keeps its blocks across a restart (block/buzz#9860).

**Scheduled messages.** Release 0.3.0 has none, so `watch_signed_out` can stay off. On a relay that offers them, turn it on. `status` warns if the two disagree.

## Behind a proxy: a refused request may get 502

When the server refuses a request before it has read all of its body, it closes the connection. If the proxy is still sending the body at that moment, it answers 502 in place of the server's own answer, such as a 429. Only that one refused request is affected.

In a test behind Caddy, a flood of 3,000 requests whose bodies arrived 50 ms after their headers got 11 answers of 502 and 2,987 of 429. Floods whose bodies arrived with their headers got none.
