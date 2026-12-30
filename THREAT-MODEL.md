# Threat model

What the server protects, whom it trusts, what the tests show, and what it does not defend against. The table of threats and defences is in [DESIGN.md](DESIGN.md), section 13, and is not repeated here.

This is an early version. It has had no independent security audit.

## What the server protects

| What | Where it is kept | Why it matters |
|---|---|---|
| Who may enter | The access rules in the configuration, and each account's state in the database | It is the community's door |
| The link between a provider account and a Nostr public key | The database | Whoever holds the linked key speaks as that person in the community |
| The keys that sign assertions | The database, encrypted | Their holder could make an agent assertion naming any member as owner |
| The master secret | The files `master_secret_files` names | It decrypts the signing keys and the refresh tokens |
| Refresh tokens | The database, encrypted | They let the server ask the provider whether a person still has access |
| Session tokens, login codes and agent grants | Hashes in the database, the tokens themselves on devices | Each is a bearer credential at this server |
| The directory's tokens and the operators' keys | The files `token_files` and `operator_key_file` name; of a token only its hash stays in memory | A token's holder can say who has left and who is back. An operator's key can change member lists and more at the relay |
| Who works at the company: the user name, the `externalId` and whether they are active, of everybody the directory has ever listed | The database, for good: it is what keeps out those who have left | It is a list of people, usually with their email addresses |
| The commands that cut connections | Signed, single use, sent to each relay | A lost one leaves a removed person connected |

## Whom it trusts

- **The provider,** for who a person is, and **the operator's configuration,** for who may enter. A provider that signs in the wrong person, or that lets a browser back in without a new login after an unlink, gets past the server's checks (below).
- **The company's directory,** with directory sync, for who has joined and who has left. It can't let anybody in whom the access rules refuse, and can't undo a block.
- **Whoever can write to the database.** They control who may enter.
- **The relay,** to check assertions and to act on the server's commands.
- **The person's device,** which holds their Nostr key and their session token.
- **The proxy in front,** where TLS ends, and the proxies listed in `trusted_proxies`, for client addresses.
- **The network between the server and Postgres,** because that connection has no TLS (below).

## Whom it defends against

1. A stranger on the internet, who can reach the public routes.
2. A member who wants more than the rules allow, or another member's identity.
3. A removed person who wants to stay in.
4. Someone holding a person's lost or stolen laptop.
5. A hostile page, app or sign-in server in the browser flow: login forgery, code injection, mix-up, and a sign-in started by an app that claims a phone app's callback.
6. Someone with a copy of the database but not the master secret.

## What the tests show

The automated checks run on a local stack with Keycloak and a Buzz relay (`stack/tests/run_all.sh`). These results are from the run of 2026-12-30 on relay release 0.5.0. The same checks passed on release 0.3.0.

| Threat | Test | Result |
|---|---|---|
| A person blocked by an admin | `removal_checks.py` | Their connection closed within 10 seconds of the block, and they could not sign in again |
| A person disabled at the provider | `removal_checks.py` | The server's own check ended their session within about a minute, with the check interval set to 60 s |
| A lost laptop, after `users unlink` | `removal_checks.py` | Both connections closed within a second, the old key could not be linked again, and Keycloak asked for the password |
| Login forgery, code injection and mix-up | `mixup.py` | The server's side held in every case. An app that checks neither `iss` nor `state` is open (below) |
| A removed person's agents | `agent_checks.py` | Dropped with their owner, and refused afterwards |
| Flooding | `limited_login_checks.py`, `failed_checks.py`, `pool_checks.py` | Rate limits held for each client address, for made-up sessions and agent grants and at sign-out too. Real sessions and agent grants still worked from an address that others had flooded with made-up ones, and an address over its login limit still got the key set |
| A restored backup | `removal_checks.py`, `db_checks.py` | Started on the restored data, the server refused to serve and left it as it was. `recover` then dropped everyone that data knew |
| A hostile phone app's sign-in while the person is still signed in at the provider | `continue_checks.py` | The "Continue as ...?" page appeared. Its answer was refused without the cookie, with a wrong form value and from another site |
| A provider that fails, or answers late | `session_checks.py` | Nobody was signed out by a failure, and a late refusal did not end a newer sign-in |
| A person the directory switches off or deletes | On 2026-12-27: `directory_checks.py` with stand-in relays, `directory_relay_checks.py` with a real one, and `authentik_checks.py` with a directory that isn't ours | Sessions and agents' grants ended with the directory's answer, the key was off every list that answered within a second, and a leave during a sign-in left neither a session nor a key behind |
| Secrets in the logs | `log_leak_checks.py` | None found: not the stack's own secrets, not one round's credentials, and nothing with a credential's shape |

The by-hand tests with Entra ID, Okta and Google are in [DESIGN.md](DESIGN.md), section 9.

## What it does not defend against

1. **A provider that doesn't force a new login after an unlink.** After `users unlink`, the server lets the person back in only with an ID token whose `auth_time` is later than the unlink. Otherwise it sends them back once with `max_age=0` and `prompt=login`, except with the `google` preset, since Google answers that request with the same older login. A login still too old gets a page that names the way out. All of that relies on what the provider says.
   - Keycloak stopped at its password form.
   - Entra ID made the trip back, and the login it let in came after the unlink.
   - Okta gave an `auth_time` later than the unlink at once, so the server made no trip back. Whether Okta asked for the password first was not recorded.

   Assume a provider can skip the new login unless a test shows otherwise. For a lost laptop, also end the person's sessions at the provider before they sign in again ([OPERATORS.md](OPERATORS.md)).
2. **An app that skips the `iss` and `state` checks.** In the test, a hostile sign-in server got a session at this server, and a pass for its own key, through an app that checks neither. An app that checks both was safe in every case tried. The fix belongs in the apps and is part of [block/buzz#10475](https://github.com/block/buzz/issues/10475).
3. **A sign-in that completes without the person.** When the person's browser is still signed in at the provider, a sign-in can finish without a click. Any program on a computer can start one with a loopback callback of its own. On a phone, another app can register the same private-use scheme as an app callback, and either app may receive the result ([RFC 8252, section 8.1](https://www.rfc-editor.org/rfc/rfc8252#section-8.1)).
   - The handoff secret makes a code caught this way useless to the app that caught it.
   - Against a hostile app that starts its own sign-in, the server asks the person "Continue as ...?" before a code goes to a private-use callback, unless the provider made them log in during that sign-in.
   - What is left: a person who continues a sign-in they did not start; a hostile sign-in started within 60 seconds after the person's own login at the provider, which the server counts as that login; a provider that gives a new `auth_time` without a login, for which `confirm_sign_in = "always"` is the setting; loopback, which gets the page only with `confirm_loopback`; and an app that shows the provider's login in its own embedded browser.
   - Prefer a claimed `https` app callback to a private-use scheme. It needs no page.
4. **An eavesdropper between the server and Postgres.** The database driver is built without TLS, so anyone on that path can read or change what crosses it. Keep Postgres on the same host or on a private network. A database that requires TLS refuses the server.
5. **A stolen session token before its account is linked.** A session token is a bearer token. Before a key is linked, a thief with the token could link their own key, within the 15 minutes an unlinked session lives. Once a key is linked, the token yields assertions only for that key, which are useless without it. It can still revoke that person's agents. Bound sessions (DPoP) would close this and are not in this version.
6. **A removal that the server can't see.** The server learns of a removal at the provider when the provider refuses the person's refresh token. It checks every 15 minutes for someone connected and every hour for someone signed in but not connected. If the person has no live session or agent and `watch_signed_out` is off, the server learns nothing until they sign in again. Their key stays on the relay's member list until someone removes it there. With directory sync the directory says so itself, and none of this holds for the people it lists (DESIGN.md, section 19). It depends on the directory telling this server: one that is set up wrong, so that `externalId` doesn't equal `match_claim`, matches nobody and cuts nobody off.
7. **A revocation the relay never receives.** A live connection then lasts until its assertion runs out, one hour by default. The relay refuses every command while its clock and the server's are more than 60 seconds apart. `status` shows both.
8. **Relay release 0.3.0's coarse revocation.** It blocks a revoked key outright for up to one assertion lifetime, even when the person is allowed straight back. Release 0.4.0 and later don't.
9. **Whoever holds both the database and the master secret.** They control access, and a stolen signing key lets its holder make an agent assertion naming any member as owner. `keys reset` replaces every key and ends every session.
10. **A compromised device.** Keys stay on devices, so a key is only as safe as its device. `users unlink` is the response to a lost one.
11. **A secret the log check does not know.** The check searches the server's whole log for the run's own secrets and for the shapes of all credentials. A secret that is neither would be missed.
12. **A flaw nobody has reported yet in a dependency.** `cargo audit` compares the pinned crates with the RustSec list, and finds only what is on it. GitHub's advisory list holds more, and was checked by hand for this version ([SECURITY.md](SECURITY.md#dependencies)).
13. **A server that doesn't know its proxy.** The limit on failed credentials runs only while `trusted_proxies` is set, and counts only a caller whose own address the server knows. With `trusted_proxies` empty, or with the server's port open to the internet beside the proxy, made-up tokens can make it read its database without limit. Each read is small: the clock, or one lookup by a hash. [OPERATORS.md](OPERATORS.md#setting-it-up) says how to set the proxy up.

## Out of scope

- **Buzz's relay and apps.** Block's code, with [Block's own policy](https://github.com/block/buzz/blob/main/SECURITY.md).
- **The provider,** the proxy in front, and the host.
- **Phone apps.** The server accepts app callbacks for them, and the test stack's own client has used them. The stock apps cannot sign in here until [block/buzz#10475](https://github.com/block/buzz/issues/10475) or something like it lands.
