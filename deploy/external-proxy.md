# Use an existing host reverse proxy

Select external mode during fresh initialization:

```sh
sudo ./nethub init \
  --source-directory /srv/nethub \
  --directory /srv/nethub-deployment \
  --backup-directory /protected/nethub-backup \
  --console-host console.example.com \
  --device-domain router.example.com \
  --expected-address 203.0.113.10 \
  --proxy-mode external
```

The generated Compose bundle contains no Caddy service. It publishes the web
origin at `127.0.0.1:18080` and device API at `127.0.0.1:18081`; both remain HTTP.
Use `--web-port` and `--device-port` for unused alternative ports. The console
origin remains HTTPS, including secure cookies and same-origin request checks.
This choice does not change the relay's required TLS listener on 7000 or TLS
passthrough on 8443.

When the HTTPS console and the agent TCP endpoint use different DNS records,
set `--relay-host relay.example.com` during initialization. The relay record
must resolve directly to the TCP 7000 listener. Device wildcard records must
reach the SNI passthrough listener on 8443. The enrollment response uses the
relay hostname as its dial target and the console hostname as its pinned relay
TLS identity. Omitting the flag uses the console hostname for both. With a
separate relay name, `--expected-address` checks the relay name and two random
device names against the ingress address and verifies the console name resolves.
A separate HTTPS proxy must preserve the real client source for Open grants.

Deployments using device GUI certificate HTTP-01 validation also need a separate public TCP-80
challenge route. The console proxy examples below do not install that route or
provision the protected issuer. Follow [certificate ingress and lifecycle](../docs/certificate-automation.md):
serve only the bounded public challenge material for the exact host/token, return
404 for unmatched or expired requests, and never mount issuer private state in the
public proxy. Keep device GUI TLS on the passthrough route. For private ingress the protected issuer also supports [manual DNS-01](../server/internal/guiissuer/HOST.md#manual-dns-validation-for-private-ingress), which requires an operator to publish the TXT record for each challenge, including renewals.

Use Linux Docker Engine 28 or newer with the default NAT bridge behavior. Docker
documents a localhost-publication isolation issue in older releases; do not use
this path with older engines, routed bridge gateway modes or customized direct
routing that exposes the containers. See [Docker's port-publishing documentation](https://docs.docker.com/engine/network/port-publishing/).
The host, its local processes and administrators remain trusted; loopback binding
does not isolate one local user from another.

Install the generated `external-Caddyfile.example` into an existing **host-network**
Caddy configuration, or reproduce its routing in the administrator's host proxy.
It is an example, never activated by NetHub. The existing proxy owns public
listeners, certificate issuance, renewal and reload. A proxy in an unrelated
container cannot reach the host's loopback origins; this configuration does not
support that topology by opening origin ports publicly.

For NGINX/OpenResty, fresh bundles include `external-nginx.conf.example` with
the configured console hostname and both selected loopback ports. Include its
locations inside the existing console HTTPS server block. Replace any existing
catch-all `location /` for that vhost and review more-specific and regex
locations that could intercept NetHub routes. Keep the site's certificate and
renewal configuration. The generated proxy locations disable access logs to keep
SSO callback queries out of normal access logs. Check the merged configuration
with the host's NGINX configuration test before reloading.

Overwrite client-supplied forwarding headers at the public proxy. The generated
web/authz commands trust exactly the deployment edge gateway `/32`, which is the
host proxy's peer after loopback publication. They do not trust all private
networks. Do not add another proxy/CDN without reviewing that trust boundary and
testing its actual source address. See [NGINX's header handling](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header).

The web and authz origins close idle keep-alive connections after 150 s. A
proxy that pools upstream connections must close idle ones sooner, or a
reused connection can be closed under a POST and return 502. Caddy's default
upstream keep-alive (2 minutes in v2.11.9, the bundled version) satisfies this;
check the default of the version you run and any `keepalive` override. The NGINX
example above does not pool upstream connections; if you add an `upstream`
`keepalive` pool, keep its `keepalive_timeout` (60 s by default) below 150 s.

After deployment, verify the public certificate/hostname, login and secure
session, device enrollment, private health/hook denial, and the recorded source
address with a forged incoming X-Forwarded-For header. Confirm origins are
unreachable through every non-loopback host address and from another machine.
The deployment CI exercises the generated bundle through an independent
host-network Caddy with explicit fixture TLS, including source-spoof rejection.
That fixture does not validate an administrator's NGINX configuration or prove
isolation for arbitrary host firewall/NAT settings.

OIDC callbacks at `/api/v1/console/oidc/<slug>/callback` contain authorization
codes and state in their query. If access logging is enabled, redact those
queries or exclude callback access logs; do not log request cookies or bodies.
NetHub redirects to a fixed clean URL with no-referrer and no-store responses.
See [SSO state and diagnostic boundaries](oidc-login.md).

This is a fresh-bundle option. Existing bundles keep their recorded proxy mode;
`init --resume` does not migrate a running bundle or rotate its authority. Stop
and review existing public services before deliberately changing ingress.
