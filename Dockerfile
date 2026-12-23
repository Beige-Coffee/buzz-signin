# syntax=docker/dockerfile:1
#
# buzz-signin's image: the release binary on a base with glibc and nothing
# else, run as an unprivileged user.
#
#   docker build -t buzz-signin .
#
# The build stage is the Rust image the test stack builds with
# (stack/compose.yml), pinned by digest. The migrations are compiled into the
# binary (src/db.rs), so the image needs neither them nor the source. TLS to
# the provider and the relay uses rustls with root certificates built into
# the binary (reqwest's rustls-tls in Cargo.toml, which brings webpki-roots),
# so the image needs no system CA bundle. A provider with a private CA names
# it in `ca_file` (src/net.rs).
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && cp target/release/buzz-signin /buzz-signin

# Distroless: glibc and libgcc, which the binary links, and no shell or
# package manager. The `nonroot` tag runs as uid 65532. Pinned by digest, so
# take its security fixes by moving the digest.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /buzz-signin /usr/local/bin/buzz-signin
USER 65532:65532
# The configuration's `listen` decides the port; 8080 is the example's
# (stack/signin.toml). The image has no shell for a HEALTHCHECK, so probe
# /healthz and /readyz over HTTP from outside (DESIGN.md section 14).
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/buzz-signin"]
CMD ["serve"]
