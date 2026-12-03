# Deployment workflow

This stack contains PostgreSQL, migration, web, authz, frps, Caddy, the scheduled
backup worker, and an opt-in initial administrator service. Scoped appliance and
public relay acceptance is recorded in the [W4 evidence](validation-native-public-certificate.md). Public TLS,
external reachability, and complete deployed browser behavior must be verified
before calling the deployment ready. The isolated acceptance script uses an
internal test CA, not a public certificate.

Use a Linux Docker host with Docker Engine 28 or newer and Compose supporting `!override`
([Compose 2.24.4 or later](https://docs.docker.com/reference/compose-file/merge/#replace-value)). Keep the source checkout available for image builds.
Build the console with Node 24.14.0, then the CLI with Go 1.26.11, or use the pinned
default runtime target of deploy/Dockerfile. Runtime is static distroless nonroot (UID 65532).
Run host initialization/file checks as root because local Compose bind mounts
preserve host ownership. The PostgreSQL 16 Alpine image uses UID 70; runtime secrets remain UID 65532.
Docker's [file-based service secret model](https://docs.docker.com/compose/how-tos/use-secrets/)
is the reference for the explicit read-only mounts and ownership checks.

For a fresh Debian 13 host without an existing container installation, use
[Docker's official apt repository](https://docs.docker.com/engine/install/debian/).
Run as root:

```sh
apt-get update
apt-get install -y ca-certificates curl
install -d -m 0755 /etc/apt/keyrings
curl --fail --silent --show-error --location https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: trixie
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
docker version
docker compose version
```

Confirm Engine 28+ and Compose 2.24.4+ before proceeding. Existing Docker,
Podman, containerd or distribution packages require the official conflict/upgrade
procedure and a reviewed maintenance plan; this fresh-host recipe does not migrate
running services. Keep default NAT bridge behavior for
[localhost port isolation](https://docs.docker.com/engine/network/port-publishing/).
The original W3 Debian observation used Docker 26.1.5 and Compose 2.26.1 before
loopback callback publication; those dated results do not establish current readiness.
The Docker-only path below needs no host Go, Node, or npm.
Keep the source checkout and protected state/backup parents available.

1. Arrange the console DNS hostname outside the device wildcard, wildcard DNS,
   and inbound TCP 80/443 for Caddy's certificate issuance, plus 7000/8443 for frps.
   Select an unused RFC1918 /24 for the edge network. The gateway uses .1, Caddy .2,
   web .3 and authz .4. Web/authz trust only Caddy's address for forwarded clients.
   Host-network frps binds its authenticated admin API only to the private gateway.
   If an existing host proxy owns HTTPS, select `--proxy-mode external`. Select
   unused loopback ports with `--web-port` and `--device-port`. If the console
   has a separate HTTPS ingress, `--relay-host` sets the agent's TCP endpoint;
   configure the device wildcard for direct passthrough. Install the generated
   [Caddy or NGINX routes](external-proxy.md) in the console vhost.
2. Choose a new deployment directory and a separate protected backup directory.
   Their parents must already exist. A local checksum-verified copy does not prove
   off-host durability; use protected external storage and retain a separate copy.
3. From the source checkout, run the built CLI as root:

   ```sh
   nethub init --directory /opt/nethub \
     --backup-directory /protected-backups/nethub \
     --source-directory "$PWD" \
     --console-host console.example.com --device-domain router.example.com \
     --expected-address YOUR_PUBLIC_RELAY_ADDRESS
   ```

   Replace the sample DNS names/address and choose a real protected backup parent.
   Missing DNS names and backup location are prompted. The command probes random
   wildcard names plus the console against the expected address, generates keys,
   copies and verifies every secret, then requires the exact printed acknowledgement.
   It does not start services, alter firewall rules, or change existing listeners.

   If Node/Go are not installed on the Linux host, build the pinned image first
   and run the same initializer in it. Use new protected parent directories and
   preserve identical absolute mount paths so generated Compose paths remain valid:

   ```sh
   docker build -f deploy/Dockerfile -t nethub-local:dev .
   sudo mkdir -m 0700 /opt/nethub-state /protected-backups
   sudo docker run --rm -it --user 0 \
     -v "$PWD:$PWD:ro" \
     -v /opt/nethub-state:/opt/nethub-state \
     -v /protected-backups:/protected-backups \
     nethub-local:dev init --source-directory "$PWD" \
     --directory /opt/nethub-state/deployment \
     --backup-directory /protected-backups/nethub \
     --console-host console.example.com --device-domain router.example.com \
     --expected-address YOUR_PUBLIC_RELAY_ADDRESS
   ```

   The initializer runs as root to assign service UIDs. Only the chosen state and
   backup parents are writable mounts; source remains read-only. Afterward use
   `/opt/nethub-state/deployment` for step 4. These local paths are examples;
   independent off-host backup durability still needs separate verification.
4. After confirmation, change into the generated deployment directory:

   ```sh
   docker compose build migrate postgres caddy frps backup
   docker compose up -d
   docker compose run --rm admin-bootstrap --email YOUR_EMAIL
   ```

   Enter the administrator password in the hidden prompt. Migrate must exit zero
   before web/authz start; Caddy waits for their health. frps waits for authz health.
   Admin-bootstrap is a separate
   opt-in one-shot service with owner credentials, and cannot reset an existing
   account. Web never gets owner, claim-signing, or relay credentials.

   Check the initialized files and DNS as root with the host CLI:

   ```sh
   sudo nethub doctor --directory "$PWD" --expected-address YOUR_PUBLIC_RELAY_ADDRESS
   ```

   If you used the Docker-only initializer, the CLI is in the image rather than
   on the host. For the example paths in step 3, use the same built image with
   the deployment and backup parents mounted read-only at their original paths:

   ```sh
   sudo docker run --rm --user 0 \
     -v /opt/nethub-state:/opt/nethub-state:ro \
     -v /protected-backups:/protected-backups:ro \
     nethub-local:dev doctor --directory /opt/nethub-state/deployment \
     --expected-address YOUR_PUBLIC_RELAY_ADDRESS
   ```

   Substitute the actual absolute parents if you chose different paths. This
   base file/DNS check needs no Docker socket mount and does not run the separate
   runtime-container or relay-hook modes. Its success is not complete readiness.

5. Check the public certificate and sign in through the configured HTTPS origin.
   Verify empty inventory, token generation, logout, session expiry, and browser CSP.
   `/healthz` is private to the Docker network; Caddy returns 404 publicly.

`init --offline` is for isolated preparation/tests. It still verifies backup and
ownership but explicitly leaves DNS/public readiness unverified. If interrupted
before acknowledgement, preserve the unconfirmed bundle and run `init --resume`
with the same directory and backup location. Resume verifies existing files and
never generates or rotates keys. A confirmed directory is never reinitialized.
Do not use Compose until initialization succeeds. Existing volumes do not rerun
PostgreSQL initialization; role-secret rotation is a separate operator procedure.

The generated bundle and backup each contain an ignore-all .gitignore. Secret files
are mode 0600 in private directories; do not force-add them to Git or change modes
to make a container start. Files are duplicated only for services explicitly
sharing a value. PostgreSQL bootstrap alone receives all database role passwords;
it receives no signing, relay, or OIDC encryption keys. Web gets pg_nethub_web and
secrets_key, migrate/admin get pg_nethub_owner, and authz/frps receive only their
respective directories. Session synchronizer derivation needs no global key.
The version-3 backup includes the deployment CA/key, initial relay leaf/key and
private rendered frps config. Runtime leaf/key and public trust live in separate
read-only mounts. No application runtime mounts the issuer state. Runtime leaf
renewal has a separate [protected host maintenance procedure](relay-maintenance.md).
Controlled trust transitions and router GUI issuance/application have
[scoped W4 acceptance](validation-native-public-certificate.md). Initialization
does not enable those operations automatically; follow the
[certificate ownership and lifecycle record](../docs/certificate-automation.md).
The initial backup alone does not cover separately configured GUI issuer,
ACME account, HTTP-01/publisher or systemd state. Retain that protected state
separately; complete cold-host restoration and off-host durability remain open.

Version-1/2 bundles are rejected rather than silently regenerated or migrated.
Preserve the original checkout, authority/secret backups and database state; use
a separate fresh bundle/volume for this deployment topology. Do not attach existing
data or delete old bundles as an implicit upgrade. An in-place migration/restore
procedure needs separate review and validation.

The source tree includes reviewed base Compose/Caddy/bootstrap templates. The
initializer embeds identical copies; unit tests fail if they drift. The generated
override holds nonsecret DNS/build/network configuration only. The Docker context
allowlist excludes host secrets, local dependencies, and generated assets.

`doctor --directory` checks exact secret coverage/checksums, private file modes,
UIDs, acknowledgement, the independent backup copy, and current relay certificate
identity/key/validity against the backed-up authority. Optional expected-address
checking probes DNS. `doctor --health-url` accepts only an exact loopback HTTP
/healthz endpoint and is used inside web/authz containers. The command explicitly
lists checks it has not performed: it does not claim public connectivity, runtime
mount/grant correctness, relay/authz health, or scheduled database backup.
The [readiness guide](../docs/deployment.md#verify-readiness) documents the
additional public-TLS, actual database-role, container, relay-hook and recent-backup
checks. A successful base invocation does not run those modes implicitly.

Run `sudo sh server/tests/compose.sh` for a new temporary project/image/volumes,
private loopback test TLS, real first-admin creation/login, empty inventory, token
issuance, health isolation, secret/log checks, and migration-failure startup gating.
The script removes only its own resources. Optional NETHUB_COMPOSE_EVIDENCE retains
private evidence including disposable credentials; never publish that archive.
