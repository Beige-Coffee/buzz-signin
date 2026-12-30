# buzz-signin

A sign-in server for self-hosted [Buzz](https://github.com/block/buzz) communities. People sign in with the account they already have at Google Workspace, Okta, Microsoft Entra ID, Keycloak or another OpenID Connect provider. When that account is turned off, or an admin blocks the person, the server cuts them and their agents off.

It does four things, and a fifth if you want it:

1. Signs a person in through the provider and decides whether they may enter, by verified email, email domain, or claims such as groups.
2. Links their provider account to the Nostr key on their device, once the app proves it holds that key. Keys stay on people's devices. The server never sees a private key.
3. Issues the short-lived passes the relay checks, for people and for their agents.
4. Tells the relay to drop a person or agent when their access ends.
5. With directory sync, takes the word of your company's directory for who joins and who leaves. Whoever joins is put on the community's member list, and whoever leaves is signed out and taken off it. It speaks SCIM 2.0, as Okta, Microsoft Entra ID and authentik do.

It is one program with one Postgres database. In Buzz's terms it is a NIP-FA adapter and a NIP-FI issuer.

Since release 0.4.0, Buzz's relay can also let in keys from a list that the community's admins keep by hand, without a sign-in server. That list knows nothing of your company's accounts: somebody adds each key, and takes it off when the person leaves. This server is for access that follows the accounts.

## Status: an early version to try

This is version 0.2.0. **Don't use it in production yet.** It has not run in a real deployment and has had no independent security audit. It is here so that people can try it, find what breaks and help improve it.

**What has been tested**

| Provider | How |
|---|---|
| Keycloak 26.4 | Automated: more than 500 checks of the running server on each of two relays, Buzz's releases 0.5.0 and 0.3.0. All passed on 2026-12-30 |
| Microsoft Entra ID, Okta | By hand on 2026-12-19: signing in, getting back in after a lost device, and removing a person at the provider. On 2026-12-29 and 30 once more: signing in, and switching a person off there |
| Google Workspace | By hand on 2026-12-19: signing in, and getting back in after a lost device. Removing a person at Google has not been tried with this server |

Directory sync, on 2026-12-27 where no other day is named:

| With | What |
|---|---|
| authentik 2026.11, a directory that isn't ours | Automated: people made, renamed, switched off, switched on and deleted there, its own full sync, and this server away meanwhile |
| Okta, its free developer plan | By hand on 2026-12-29, with three made-up people: they arrive, sign in and are on the member list with no invite, get a new user name, are suspended, deactivated and deleted. An old user name given to somebody new, and this server away meanwhile |
| Microsoft Entra ID, its free plan | By hand on 2026-12-29 and 30, with one made-up person: they arrive, sign in and are on the member list with no invite. The application is taken away from them, they are cut off at once, and the next sign-in is refused. They get it back and sign in again. Their account is switched off: the next check at Entra ID ends their connection, and its next round takes them off the member list. Switched on again, they are back on it |
| Buzz release 0.5.0 | On 2026-12-30: ten people the whole way, from the sign-in to being switched off. 5,000 people in one go while this server was killed three times. A Buzz server that was away for a minute, one that answers slowly, and one with an old backup put back. The one away for an hour was a build of Buzz's main branch, on 2026-12-27 |
| Buzz release 0.3.0 | On 2026-12-30: a leave ends sessions and connections. The member list stays by hand, because that release has no way to change it |
| scim2-tester 0.6.6, an independent SCIM test program | 43 of 47 checks. The other four are choices of this server ([DESIGN.md](DESIGN.md#19-directory-sync), "Checks") |

The tests by hand of 2026-12-19 ran on the code of that day. What has changed since, the library that checks ID tokens among it, has signed people in with Keycloak, authentik, Okta and Entra ID, not with Google. Sections 9 and 18 of [DESIGN.md](DESIGN.md) say what each test showed and what nobody has tried yet.

**The catch: Buzz's regular apps can't use it yet**

Buzz's apps trust only the sign-in servers built into them.

| App | Today |
|---|---|
| Desktop | Needs your own build of the app. `buzz-signin print desktop-descriptor` prints the setting that names your server. A person who already has a Buzz key can then sign in. A person without one can't get past the app's first run |
| `buzz` command line | Works. `buzz-signin login` signs you in through the browser and saves the session token it needs |
| Phone, web | Can't use it |

[block/buzz#10475](https://github.com/block/buzz/issues/10475) proposes the changes the apps need. This server already does its side of them: it accepts callbacks for phone apps, and it sends `iss` and `state` with every callback.

**Relays.** The relay needs NIP-FI turned on. Use Buzz's release 0.4.0 or later. The automated tests ran on 0.5.0, the tests by hand on builds from before 0.4.0. On 0.3.0, a person who is removed and then allowed back waits up to an hour, and directory sync can't change the member list. [OPERATORS.md](OPERATORS.md#relay-release-030) has the details.

**Not in this version:** more than one provider per server, SAML, LDAP, groups from the directory, and sessions bound to a device (DPoP).

## Try it on one machine

The test stack runs everything on your machine with made-up people: Postgres, Keycloak, a Buzz relay, a TLS proxy and the server, on `127.0.0.1:9444`. You need Docker with Compose, about 2 GB of memory and 5 GB of disk to spare, Python 3.12 or newer, and curl.

```sh
cd stack
python3 -m venv ~/buzz-signin-venv
~/buzz-signin-venv/bin/pip install -r tests/requirements.txt
export PY=~/buzz-signin-venv/bin/python

./stack.sh pki        # make a test certificate authority (once)
./stack.sh build      # build the server
./stack.sh up         # start everything, with fresh data
tests/run_all.sh      # run every check, about 25 minutes
./stack.sh down       # delete the containers and their data
```

To run only some of the checks, name them: `tests/run_all.sh up signin leaks`.

`./stack.sh up` makes new passwords and keys each time and keeps them in `stack/state/`, which git ignores. None are in this repository. The stack is for testing only, so don't deploy from it.

**With your own provider.** The stack also runs against Okta, Entra ID and Google, with test accounts of yours:

1. Register a client at the provider with the redirect URI `https://signin.test:9444/oidc/callback`. For Google it is `http://localhost:9445/oidc/callback`.
2. Copy `stack/signin-okta.toml` (or `-entra`, `-google`) to `stack/signin-okta.local.toml`, which git ignores, and fill in your values.
3. Export `PROVIDER=okta` and `PROVIDER_CLIENT_SECRET_FILE`, the full path of a file outside this repository that holds the client secret. Then run `./stack.sh up`.
4. For Okta and Entra ID, point `signin.test` at `127.0.0.1` in your hosts file, and expect your browser to warn about the test certificate. For Google, export `BSITEST_SIGNIN_BASE=http://localhost:9445`.
5. In `stack/tests/`, run `$PY -B hand_signin.py serve` and open the page it names. Beside it, run `$PY -B hand_flow.py` for Okta or Entra ID, which goes through a sign-in, a lost device and removing a person. For Google, run `$PY -B google_flow.py`, which goes through a sign-in and a lost device.

## Run it

1. Build the image: `docker build -t buzz-signin .` It runs as an unprivileged user, in an image with no shell.
2. Write the configuration. Section 9 of [DESIGN.md](DESIGN.md#9-provider-configuration-and-access-rules) has an example.
3. Run `buzz-signin new-master-secret <path>`, then `check-config`, `migrate` and `serve`.
4. Give the relay the settings that `buzz-signin print relay-env` prints.

[OPERATORS.md](OPERATORS.md) goes through the setup, each provider, directory sync, removing someone, a lost device, a leaked key, a restored backup, and the upgrade from 0.1.

## Help improve it

Please open an issue with what you tried and what happened, above all with a provider or a setup that nobody has tested yet. Leave out secrets and people's addresses. Pull requests are welcome. For a larger change, open an issue first. `cargo test --locked` runs directory sync's checks, too, which need Python 3, curl and Postgres's own programs (`initdb`, `postgres`, `psql`) on this machine.

Report a security problem privately, as [SECURITY.md](SECURITY.md) says.

## Documents

- [OPERATORS.md](OPERATORS.md): how to run it.
- [DESIGN.md](DESIGN.md): how it works, each endpoint matched to the specs, and what has not been tried.
- [THREAT-MODEL.md](THREAT-MODEL.md): what the server protects, whom it trusts, and what it does not defend against.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.

## License

[Apache License 2.0](LICENSE)
