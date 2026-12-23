# Security policy

## Reporting a vulnerability

Please don't report a vulnerability in a public issue. Use GitHub's private reporting: open this repository's **Security** tab and choose **Report a vulnerability**. The report and its discussion stay private until a fix is out.

A useful report says:

- what you found, and what an attacker gains from it;
- the commit or version;
- how to reproduce it, with the configuration if it matters, secrets removed;
- whether anyone else knows.

You should hear back within 7 days and get a first assessment within 30. There is no fixed date for a fix. Reporters are credited in the fix's notes unless they would rather not be.

## Supported versions

There is no release yet. Fixes go to the `main` branch. Once there are releases, the newest one gets fixes.

This is an early version. It has had no independent security audit and has not run in production.

## Scope

In scope: the server (`src/`, `migrations/`), its image (`Dockerfile`), and the documents, where following them leaves a deployment open.

Not vulnerabilities in this server:

- **The test stack.** Everything in `stack/` is for testing on one machine. Its passwords and keys are made there at each `./stack.sh up`, and none are in the repository.
- **The limits it states.** [THREAT-MODEL.md](THREAT-MODEL.md) lists what the server does not defend against. A way past what that section says is in scope.
- **Buzz itself.** Report a vulnerability in Buzz's relay or apps to Block, as [Buzz's own policy](https://github.com/block/buzz/blob/main/SECURITY.md) says.
- **The provider.** Report a vulnerability in an OpenID Connect provider to its vendor.

## Dependencies

`Cargo.lock` pins every crate, and `cargo audit` checks them against the RustSec list. `.cargo/audit.toml` names the two advisories it leaves out and why: both are for crate versions that stand in `Cargo.lock` and are never compiled into the server. GitHub's advisory list has entries that RustSec's lacks, so the crates of version 0.1.0 were checked against that one too, and it named the same two. Both checks were run by hand on 2026-12-23. CI runs neither yet.
