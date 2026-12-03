import { AccountPage, Brand, Crumbs, ThemeButton } from "./console-shell";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";
import {
  ArrowRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Activity,
  LogOut,
  Plus,
  RefreshCw,
  Router,
  Search,
  ShieldCheck,
  Users as UsersIcon,
  Mail,
  Shield,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  api,
  clearSession,
  onUnauthorized,
  type DevicePage,
  type Device,
  type RelayAlert,
  type Disconnect,
  type Enrollment,
  type Session,
  type LoginProvider,
} from "./api";
import { NativeDialog } from "./dialog";
import { Users } from "./users";
import { Invitations } from "./invitations";
import { Providers } from "./providers";
import { SAMLProviders } from "./saml-providers";
import { Traffic } from "./traffic";
import { Audit } from "./audit";
import {
  canOpenDevice,
  accessBlocker,
  certificateLabel,
  deviceDestination,
} from "./device-access";

function DeviceAccess({
  device,
  onRevoked,
}: {
  device: Device;
  onRevoked: () => void;
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [revokedHere, setRevokedHere] = useState(false);
  const revoked = device.revoked || revokedHere;
  const [disconnecting, setDisconnecting] = useState(false);
  const [disconnect, setDisconnect] = useState<Disconnect | null>(null);
  const currentDisconnect =
    device.disconnect?.state === "armed"
      ? device.disconnect
      : disconnect || device.disconnect;
  const [grant, setGrant] = useState<{ url: string; expires: string } | null>(
    null,
  );
  async function openDevice() {
    if (pending || revoking || revoked || !canOpenDevice(device)) return;
    // Reserve the tab during the gesture; sever access before any navigation.
    const tab = window.open("about:blank", "_blank");
    if (tab) tab.opener = null;
    setPending(true);
    setError("");
    setGrant(null);
    try {
      const access = await api.openDevice(device.id);
      const destination = deviceDestination(device);
      if (
        !destination ||
        new URL(access.url).href !== destination.href ||
        !(Date.parse(access.gate_expires_at) > Date.now())
      ) {
        throw new Error("The console returned an invalid device destination.");
      }
      setGrant({ url: destination.href, expires: access.gate_expires_at });
      if (tab && !tab.closed) tab.location.replace(destination.href);
    } catch (error) {
      tab?.close();
      setError(message(error));
    } finally {
      setPending(false);
    }
  }
  async function revokeDevice() {
    if (revoking || revoked) return;
    setRevoking(true);
    setError("");
    try {
      const result = await api.revokeDevice(device.id);
      if (
        result.revoked !== true ||
        !Number.isFinite(Date.parse(result.revoked_at))
      )
        throw new Error(
          "Revocation was not confirmed. Refresh before retrying.",
        );
      setRevokedHere(true);
      setGrant(null);
      setConfirm(false);
      onRevoked();
    } catch (error) {
      setError(message(error));
    } finally {
      setRevoking(false);
    }
  }
  async function requestDisconnect() {
    if (!revoked || disconnecting || currentDisconnect?.state === "armed")
      return;
    setDisconnecting(true);
    setError("");
    try {
      const result = await api.requestDisconnect(device.id);
      if (
        !["pending", "armed"].includes(result.state) ||
        !Number.isFinite(Date.parse(result.requested_at)) ||
        (result.state === "armed" &&
          (!result.armed_at ||
            !Number.isFinite(Date.parse(result.armed_at)))) ||
        (result.state === "pending" && result.armed_at !== null) ||
        !result.request_id
      )
        throw new Error(
          "Disconnect request was not confirmed. Refresh before retrying.",
        );
      setDisconnect(result);
      onRevoked();
    } catch (error) {
      setError(message(error));
    } finally {
      setDisconnecting(false);
    }
  }
  const blocker = revoked ? "Enrollment revoked" : accessBlocker(device);
  const validGrant =
    !revoked &&
    grant &&
    Date.parse(grant.expires) > Date.now() &&
    canOpenDevice(device);
  return (
    <div className="device-access">
      <div className="device-access-buttons">
        <Button
          size="sm"
          disabled={pending || revoking || Boolean(blocker)}
          onClick={() => void openDevice()}
        >
          {pending ? "Opening…" : "Open"}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={pending || revoking || revoked}
          onClick={() => {
            setError("");
            setConfirm(true);
          }}
        >
          Revoke
        </Button>
        {revoked && (
          <Button
            variant="outline"
            size="sm"
            disabled={disconnecting || currentDisconnect?.state === "armed"}
            onClick={() => void requestDisconnect()}
          >
            {disconnecting
              ? "Requesting…"
              : currentDisconnect?.state === "pending"
                ? "Retry disconnect request"
                : "Request disconnect"}
          </Button>
        )}
      </div>
      {blocker && <p className="access-reason">{blocker}</p>}
      {revokedHere && (
        <p role="status">
          Revoked. Heartbeat disconnection may take time; existing browser
          streams may continue.
        </p>
      )}
      {revoked && currentDisconnect && (
        <p role="status">
          {currentDisconnect.state === "armed"
            ? "Heartbeat rejection ready. Existing streams may continue; this is not a connection-closure receipt."
            : "Disconnect request pending. Authz has not confirmed heartbeat rejection yet."}
        </p>
      )}
      <NativeDialog
        open={confirm}
        title="Revoke device?"
        onClose={() => setConfirm(false)}
      >
        <p className="revocation-copy">
          Revoke {device.label || device.hostname || device.subdomain}? This
          permanently disables this enrollment. Restoring access requires
          enrolling again.
        </p>
        <p className="revocation-copy">
          New connections will be denied. The tunnel disconnects through
          heartbeat checks; existing browser streams may continue briefly. Keep
          another way to reach the router.
        </p>
        {error && (
          <p className="error-message" role="alert">
            {error}
          </p>
        )}
        <div className="revocation-actions">
          <Button
            variant="outline"
            disabled={revoking}
            onClick={() => setConfirm(false)}
          >
            Cancel
          </Button>
          <Button
            variant="destructive"
            disabled={revoking}
            onClick={() => void revokeDevice()}
          >
            {revoking ? "Revoking…" : "Permanently revoke"}
          </Button>
        </div>
      </NativeDialog>
      {validGrant && (
        <p className="muted">
          <a href={grant.url} target="_blank" rel="noopener noreferrer">
            Continue to router
          </a>
          <br />
          Allowed until {new Date(grant.expires).toLocaleTimeString()}
        </p>
      )}
      {error && !confirm && (
        <p className="error-message" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

const message = (error: unknown) =>
  error instanceof Error
    ? error.message
    : "The request could not be completed.";
function SignIn({ onLogin }: { onLogin: (session: Session) => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(() =>
    new URLSearchParams(window.location.search).get("error") === "sso_failed"
      ? "SSO sign-in could not be completed. Start again or contact your administrator."
      : "",
  );
  const [providers, setProviders] = useState<LoginProvider[]>([]);
  const [ssoError, setSsoError] = useState("");
  const signInPending = useRef(false);
  useEffect(() => {
    const controller = new AbortController();
    api
      .ssoProviders(
        AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]),
      )
      .then((value) => {
        if (!controller.signal.aborted) {
          setProviders(value.items);
          if (value.partial)
            setSsoError(
              "Some SSO choices are unavailable. You can still use another provider or a local password.",
            );
        }
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setSsoError(
            "SSO choices are unavailable. You can still use a local password.",
          );
      });
    return () => controller.abort();
  }, []);
  async function sso(provider: LoginProvider) {
    if (signInPending.current || busy) return;
    signInPending.current = true;
    setBusy(true);
    setError("");
    setPassword("");
    try {
      const destination = await (provider.protocol === "saml"
        ? api.startSAML(provider.slug)
        : api.startOIDC(provider.slug));
      window.location.assign(destination);
    } catch (value) {
      setError(message(value));
      signInPending.current = false;
      setBusy(false);
    }
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || signInPending.current) return;
    signInPending.current = true;
    const supplied = password;
    setPassword("");
    setBusy(true);
    setError("");
    try {
      onLogin(await api.login(email, supplied));
    } catch (error) {
      setError(message(error));
    } finally {
      signInPending.current = false;
      setBusy(false);
    }
  }
  return (
    <AccountPage title="Sign in to NetHub">
      <form onSubmit={submit} aria-busy={busy}>
        <div className="field">
          <Label htmlFor="email">Email address</Label>
          <Input
            id="email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
            maxLength={320}
            placeholder="you@example.com"
            autoFocus
          />
        </div>
        <div className="field">
          <Label htmlFor="password">Password</Label>
          <Input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            maxLength={1024}
          />
        </div>
        {error && (
          <p role="alert" className="error-message">
            {error}
          </p>
        )}
        <Button className="signin-submit" disabled={busy} type="submit">
          {busy ? "Signing in…" : "Sign in"}
          <ArrowRight />
        </Button>
      </form>
      {providers.length > 0 && (
        <div className="sso-choices" aria-label="SSO sign-in">
          <span className="sso-divider">or use single sign-on</span>
          {providers.map((provider) => (
            <Button
              key={`${provider.protocol}:${provider.slug}`}
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() => void sso(provider)}
            >
              Continue with {provider.display_name}
            </Button>
          ))}
        </div>
      )}
      {ssoError && (
        <p className="signin-note" role="status">
          {ssoError}
        </p>
      )}
    </AccountPage>
  );
}

function EnrollmentDialog({
  open,
  close,
}: {
  open: boolean;
  close: () => void;
}) {
  const [issued, setIssued] = useState<Enrollment | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [expired, setExpired] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const [copied, setCopied] = useState(false);
  const [originCopied, setOriginCopied] = useState(false);
  const pending = useRef<AbortController | null>(null);
  function reset() {
    pending.current?.abort();
    pending.current = null;
    setIssued(null);
    setBusy(false);
    setError("");
    setExpired(false);
    setCopied(false);
    setOriginCopied(false);
  }
  function dismiss() {
    reset();
    close();
  }
  useEffect(() => {
    if (!open) reset();
    return () => {
      pending.current?.abort();
    };
  }, [open]);
  useEffect(() => {
    if (!issued) return;
    function tick() {
      const remaining = Math.max(
        0,
        Math.ceil((Date.parse(issued!.expires_at) - Date.now()) / 1000),
      );
      setSeconds(remaining);
      if (!remaining) {
        setIssued(null);
        setExpired(true);
        setCopied(false);
        setOriginCopied(false);
      }
    }
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [issued]);
  async function generate() {
    if (busy) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    setExpired(false);
    try {
      const result = await api.enroll(controller.signal);
      if (!controller.signal.aborted) {
        setIssued(result);
        setCopied(false);
        setOriginCopied(false);
      }
    } catch (error) {
      if (!controller.signal.aborted) setError(message(error));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  async function copy(kind: "token" | "origin") {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(
        kind === "token" ? issued.token : window.location.origin,
      );
      if (kind === "token") setCopied(true);
      else setOriginCopied(true);
    } catch {
      setError(
        "Clipboard access is unavailable. Select the value and copy it manually.",
      );
    }
  }
  return (
    <NativeDialog open={open} title="Add a device" onClose={dismiss}>
      <p className="muted dialog-description">
        On your OPNsense router, open Services → NetHub Agent → Enrollment.
        Enter the console address and one-time token there, then return to
        Devices to check the tunnel.
      </p>
      {expired && (
        <p role="status" className="notice">
          This token expired. Generate a new one when you are ready.
        </p>
      )}
      {issued ? (
        <>
          <div className="token-heading">
            <Label htmlFor="enrollment-console-url">
              Console HTTPS address
            </Label>
            <Button variant="outline" size="sm" onClick={() => copy("origin")}>
              {originCopied ? <Check /> : <Copy />}
              {originCopied ? "Copied address" : "Copy console address"}
            </Button>
          </div>
          <Input
            id="enrollment-console-url"
            type="url"
            readOnly
            value={window.location.origin}
            onFocus={(event) => event.target.select()}
          />
          <div className="token-heading">
            <Label htmlFor="enrollment-token">Enrollment token</Label>
            <span className="expiry" aria-label="Time remaining">
              Expires in {Math.floor(seconds / 60)}:
              {String(seconds % 60).padStart(2, "0")}
            </span>
          </div>
          <textarea
            id="enrollment-token"
            className="token-value"
            readOnly
            value={issued.token}
            spellCheck={false}
            onFocus={(event) => event.target.select()}
          />
          <p className="token-warning">
            <ShieldCheck size={16} />
            Shown only once. Closing this dialog clears it.
          </p>
          <div className="dialog-actions">
            <Button variant="outline" onClick={() => copy("token")}>
              {copied ? <Check /> : <Copy />}
              {copied ? "Copied" : "Copy token"}
            </Button>
            <Button onClick={dismiss}>Done</Button>
          </div>
        </>
      ) : (
        <div className="token-placeholder">
          <p className="muted">
            The token expires after 15 minutes.
            <br />
            Generate it just before enrolling.
          </p>
          <Button onClick={generate} disabled={busy}>
            {busy ? "Generating…" : "Generate token"}
          </Button>
        </div>
      )}
      {error && (
        <p role="alert" className="error-message">
          {error}
        </p>
      )}
    </NativeDialog>
  );
}

const deviceName = (device: Device) =>
  device.label || device.hostname || device.subdomain;
const deviceHref = (id: string) => `/?device=${encodeURIComponent(id)}`;
const when = (value: string | null | undefined, fallback = "—") =>
  value ? new Date(value).toLocaleString() : fallback;

const alertTitle = (kind: RelayAlert["kind"]) =>
  kind === "unknown_proxy"
    ? "Unassigned relay proxy"
    : kind === "domain_mismatch"
      ? "Domain assignment mismatch"
      : "Revoked proxy still observed online";
const alertDetail = (response: RelayAlert["response"]) =>
  response === "alarm_only"
    ? "Manual review required; automatic revocation was not applied."
    : response === "revoked"
      ? "Enrollment was revoked. Existing connections may take time to close."
      : "Enrollment remains revoked; existing connections may remain.";

function StatusBadge({ device }: { device: Device }) {
  const state = device.revoked
    ? { tone: "revoked", label: "Revoked" }
    : device.online
      ? { tone: "online", label: "Recently online" }
      : { tone: "offline", label: "Offline" };
  return (
    <span className={`status-badge ${state.tone}`}>
      <span />
      {state.label}
    </span>
  );
}

function StatTile({
  label,
  count,
  total,
  tone,
}: {
  label: string;
  count: number;
  total: number;
  tone: "ok" | "off" | "danger" | "warn";
}) {
  const share = total ? Math.round((count / total) * 100) : 0;
  const fill = tone === "ok" ? "fill" : `fill-${tone}`;
  return (
    <div className="stat-tile">
      <span className="stat-label">{label}</span>
      <div className="stat-value">
        {count} <small>of {total} on this page</small>
      </div>
      <svg
        className="stat-bar"
        viewBox="0 0 100 4"
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        <rect className="track" width="100" height="4" />
        <rect className={fill} width={share} height="4" />
      </svg>
    </div>
  );
}

function Devices({ isAdmin }: { isAdmin: boolean }) {
  const [page, setPage] = useState<DevicePage>({
    items: [],
    next_cursor: null,
  });
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const [status, setStatus] = useState("all");
  const [search, setSearch] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [updated, setUpdated] = useState("");
  const [open, setOpen] = useState(false);
  const cursor = cursors[cursors.length - 1];
  useEffect(() => {
    const controller = new AbortController();
    let pending = false;
    async function load(background = false) {
      if (pending || controller.signal.aborted) return;
      pending = true;
      setLoading(true);
      setError("");
      try {
        const result = await api.devices(
          cursor,
          status,
          controller.signal,
          background,
        );
        if (!controller.signal.aborted) {
          setPage(result);
          setUpdated(
            new Date().toLocaleTimeString([], {
              hour: "2-digit",
              minute: "2-digit",
            }),
          );
        }
      } catch (error) {
        if (!controller.signal.aborted) setError(message(error));
      } finally {
        pending = false;
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    function refreshVisible() {
      if (document.visibilityState === "visible") void load(true);
    }
    void load();
    const timer = setInterval(refreshVisible, 5000);
    document.addEventListener("visibilitychange", refreshVisible);
    return () => {
      controller.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refreshVisible);
    };
  }, [cursor, status, refresh]);
  const visible = page.items.filter((device) =>
    [
      device.id,
      device.label,
      device.hostname,
      device.subdomain,
      device.owner.email,
    ].some((value) => value.toLowerCase().includes(search.toLowerCase())),
  );
  return (
    <>
      <header className="page-heading">
        <div>
          <h1>Devices</h1>
          <p>
            Routers enrolled through the NetHub Agent plugin. Select a device to
            see its details and manage remote access.
          </p>
        </div>
        <div className="heading-actions">
          <Button onClick={() => setOpen(true)}>
            <Plus />
            Add device
          </Button>
        </div>
      </header>
      {!!page.items.length && (
        <section className="stat-tiles" aria-label="Devices on this page">
          <StatTile
            label="Online now"
            count={page.items.filter((d) => !d.revoked && d.online).length}
            total={page.items.length}
            tone="ok"
          />
          <StatTile
            label="Offline"
            count={page.items.filter((d) => !d.revoked && !d.online).length}
            total={page.items.length}
            tone="off"
          />
          <StatTile
            label="Revoked"
            count={page.items.filter((d) => d.revoked).length}
            total={page.items.length}
            tone="danger"
          />
          <StatTile
            label="Certificate needs attention"
            count={
              page.items.filter(
                (d) =>
                  !d.revoked &&
                  ["failed", "renewal_failed", "expired"].includes(
                    d.gui_certificate?.state ?? "",
                  ),
              ).length
            }
            total={page.items.length}
            tone="warn"
          />
        </section>
      )}
      {isAdmin && !!page.relay_alerts?.length && (
        <section className="relay-alerts" aria-label="Relay alerts">
          <h2>Relay alerts</h2>
          <p role="status">
            Showing {page.relay_alerts.length} active relay{" "}
            {page.relay_alerts.length === 1 ? "alert" : "alerts"}
          </p>
          <p className="muted">
            Repeated relay inconsistencies need review. Use the device’s Revoke
            action to bypass automatic confirmation.
          </p>
          {page.relay_alerts.length === 100 && (
            <p className="muted">Showing the latest 100 active alerts.</p>
          )}
          <ul tabIndex={0} aria-label="Active relay alerts">
            {page.relay_alerts.map((alert) => {
              const device = page.items.find(
                (item) => item.id === alert.device_id,
              );
              const title = alertTitle(alert.kind);
              const detail = alertDetail(alert.response);
              return (
                <li key={alert.id}>
                  <strong>{title}</strong>
                  {alert.device_id && (
                    <span className="relay-alert-device">
                      {device?.label || device?.hostname || alert.device_id}
                    </span>
                  )}
                  <p>{detail}</p>
                  <time dateTime={alert.confirmed_at}>
                    Confirmed {new Date(alert.confirmed_at).toLocaleString()}
                  </time>
                </li>
              );
            })}
          </ul>
        </section>
      )}
      <section
        className="device-panel router-inventory"
        aria-label="Device inventory"
        aria-busy={loading}
      >
        <div className="inventory-toolbar">
          <div className="search-box">
            <Search size={17} aria-hidden="true" />
            <Input
              aria-label="Search this page"
              placeholder="Search this page…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
          <div className="toolbar-actions">
            <Label className="sr-only" htmlFor="device-status">
              Filter devices
            </Label>
            <select
              id="device-status"
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setCursors([null]);
                setSearch("");
                setPage({ items: [], next_cursor: null });
              }}
            >
              <option value="all">All statuses</option>
              <option value="online">Recently online</option>
              <option value="offline">Offline</option>
              <option value="revoked">Revoked</option>
            </select>
            <Button
              variant="outline"
              size="icon"
              aria-label="Refresh devices"
              disabled={loading}
              onClick={() => setRefresh(refresh + 1)}
            >
              <RefreshCw className={loading ? "spinning" : ""} />
            </Button>
          </div>
        </div>
        {error && (
          <p className="error-message inventory-error" role="alert">
            {error}
          </p>
        )}
        {loading && !page.items.length ? (
          <div className="empty-state" role="status">
            <RefreshCw className="spinning" />
            <p>Loading devices…</p>
          </div>
        ) : error && !page.items.length ? null : !visible.length ? (
          <div className="empty-state">
            <span className="empty-icon">
              <Router />
            </span>
            <h2>
              {search || status !== "all"
                ? "No matching devices"
                : "No devices enrolled"}
            </h2>
            <p className="muted">
              {search || status !== "all"
                ? "Try another filter or search on this page."
                : "Use Add device to connect an OPNsense router through its NetHub Agent plugin."}
            </p>
          </div>
        ) : (
          <div className="table-region" tabIndex={0} aria-label="Device table">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Device</TableHead>
                  <TableHead>Tunnel / last seen</TableHead>
                  <TableHead>GUI certificate</TableHead>
                  <TableHead>Owner</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map((device) => (
                  <TableRow key={device.id}>
                    <TableCell>
                      <div className="device-name">
                        <a className="device-link" href={deviceHref(device.id)}>
                          {deviceName(device)}
                        </a>
                        <span className="device-domain">
                          {deviceDestination(device)?.host || device.subdomain}{" "}
                          · {device.platform}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell data-label="Tunnel / last seen">
                      <StatusBadge device={device} />
                      <span className="device-domain">
                        {when(device.last_seen_at, "Not observed")}
                      </span>
                    </TableCell>
                    <TableCell data-label="GUI certificate">
                      {certificateLabel(device)}
                      {device.gui_certificate?.valid_until && (
                        <span className="device-domain">
                          Valid until {when(device.gui_certificate.valid_until)}
                        </span>
                      )}
                    </TableCell>
                    <TableCell data-label="Owner" className="owner-cell">
                      {device.owner.email}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        <footer className="inventory-footer">
          <span>
            {visible.length} shown{updated ? ` · Refreshed ${updated}` : ""}
          </span>
          <div>
            <Button
              variant="ghost"
              size="sm"
              disabled={loading || cursors.length === 1}
              onClick={() => setCursors(cursors.slice(0, -1))}
            >
              <ChevronLeft />
              Previous
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={loading || !page.next_cursor}
              onClick={() => {
                if (page.next_cursor) {
                  setCursors([...cursors, page.next_cursor]);
                  setSearch("");
                }
              }}
            >
              Next
              <ChevronRight />
            </Button>
          </div>
        </footer>
      </section>
      <EnrollmentDialog
        open={open}
        close={() => {
          setOpen(false);
          setRefresh((value) => value + 1);
        }}
      />
    </>
  );
}

const deviceIdPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// The console has no single-device read, so the device page searches the
// existing paged inventory. Bound the search so a huge inventory cannot make
// one page view issue unbounded requests.
const deviceWalkLimit = 100;
class DeviceWalkLimit extends Error {
  constructor() {
    super(
      `This device was not found in the first ${deviceWalkLimit} pages of the inventory. Find it from the Devices list.`,
    );
  }
}

function DevicePage({ id }: { id: string }) {
  const validId = deviceIdPattern.test(id);
  const [found, setFound] = useState<{
    device: Device;
    alerts: RelayAlert[];
  } | null>(null);
  const [missing, setMissing] = useState(!validId);
  const [loading, setLoading] = useState(validId);
  const [error, setError] = useState("");
  const [updated, setUpdated] = useState("");
  const [refresh, setRefresh] = useState(0);
  // Cursor of the inventory page that last held this device; it survives
  // refreshes so only that page is read until the device leaves it.
  const anchor = useRef<{ id: string; cursor: string | null } | null>(null);
  useEffect(() => {
    if (!validId) return;
    const controller = new AbortController();
    let pending = false;
    let timer: ReturnType<typeof setInterval> | undefined;
    function stop() {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refreshVisible);
    }
    async function find(background: boolean) {
      let cursor: string | null =
        anchor.current?.id === id ? anchor.current.cursor : null;
      let anchored = anchor.current?.id === id;
      for (let pages = 0; pages < deviceWalkLimit; pages++) {
        const result = await api.devices(
          cursor,
          "all",
          controller.signal,
          background,
        );
        const device = result.items.find((item) => item.id === id);
        if (device) {
          anchor.current = { id, cursor };
          return { device, alerts: result.relay_alerts ?? [] };
        }
        if (anchored) {
          anchored = false;
          anchor.current = null;
          cursor = null;
          continue;
        }
        if (!result.next_cursor) return null;
        cursor = result.next_cursor;
      }
      throw new DeviceWalkLimit();
    }
    async function load(background = false) {
      if (pending || controller.signal.aborted) return;
      pending = true;
      // Background polls neither disable controls nor re-render as "loading".
      if (!background) setLoading(true);
      setError("");
      try {
        const result = await find(background);
        if (controller.signal.aborted) return;
        if (!result) {
          setMissing(true);
          setFound(null);
          stop();
          return;
        }
        setMissing(false);
        setFound(result);
        setUpdated(
          new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
          }),
        );
      } catch (error) {
        if (controller.signal.aborted) return;
        setError(message(error));
        if (error instanceof DeviceWalkLimit) {
          setFound(null);
          stop();
        }
      } finally {
        pending = false;
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    function refreshVisible() {
      if (document.visibilityState === "visible") void load(true);
    }
    timer = setInterval(refreshVisible, 5000);
    document.addEventListener("visibilitychange", refreshVisible);
    void load();
    return () => {
      controller.abort();
      stop();
    };
  }, [id, validId, refresh]);
  const devices = { href: "/", label: "Devices" };
  if (!found)
    return (
      <>
        <Crumbs
          trail={[{ label: "Workspace" }, devices]}
          current={missing ? "Not found" : "Device"}
        />
        {missing ? (
          <section className="not-found">
            <h1>Device not found</h1>
            <p className="muted">
              This device is not available to your account or does not exist.
              Check the link, or choose a device from the list.
            </p>
            <p className="not-found-actions">
              <a href="/">Return to devices</a>
              {validId && (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={loading}
                  onClick={() => {
                    setMissing(false);
                    setRefresh((value) => value + 1);
                  }}
                >
                  Check again
                </Button>
              )}
            </p>
          </section>
        ) : (
          <section className="not-found" aria-busy={loading}>
            <h1>Device</h1>
            {error ? (
              <>
                <p role="alert" className="error-message">
                  {error}
                </p>
                <Button onClick={() => setRefresh((value) => value + 1)}>
                  Try again
                </Button>
              </>
            ) : (
              <p className="muted" role="status">
                Loading device…
              </p>
            )}
          </section>
        )}
      </>
    );
  const { device, alerts } = found;
  const destination = deviceDestination(device);
  const certificate = device.gui_certificate;
  const own = alerts.filter((alert) => alert.device_id === device.id);
  return (
    <>
      <Crumbs
        trail={[{ label: "Workspace" }, devices]}
        current={deviceName(device)}
      />
      <header className="page-heading">
        <div>
          <div className="device-title">
            <h1>{deviceName(device)}</h1>
            <StatusBadge device={device} />
          </div>
          <p className="mono">
            {destination?.host || device.subdomain} · {device.platform}
          </p>
        </div>
        <div className="heading-actions">
          <Button
            variant="outline"
            aria-label="Refresh device"
            disabled={loading}
            onClick={() => setRefresh((value) => value + 1)}
          >
            <RefreshCw className={loading ? "spinning" : ""} />
            Refresh
          </Button>
        </div>
      </header>
      {error && (
        <p className="error-message" role="alert">
          {error}
        </p>
      )}
      <div className="device-layout" aria-busy={loading}>
        <section className="info-card" aria-label="Remote access">
          <h2>Remote access</h2>
          <div className="info-card-body">
            <DeviceAccess
              device={device}
              onRevoked={() => setRefresh((value) => value + 1)}
            />
          </div>
        </section>
        <section className="info-card">
          <h2>Tunnel observation</h2>
          <div className="info-card-body">
            <dl className="facts">
              <dt>Last seen</dt>
              <dd>{when(device.last_seen_at, "Not observed")}</dd>
              <dt>Enrolled</dt>
              <dd>{when(device.enrolled_at)}</dd>
              {device.revoked_at && (
                <>
                  <dt>Revoked at</dt>
                  <dd>{when(device.revoked_at)}</dd>
                </>
              )}
              {device.disconnect && (
                <>
                  <dt>Disconnect requested</dt>
                  <dd>{when(device.disconnect.requested_at)}</dd>
                </>
              )}
            </dl>
          </div>
        </section>
        <section className="info-card">
          <h2>GUI certificate</h2>
          <div className="info-card-body">
            <dl className="facts">
              <dt>State</dt>
              <dd>{certificateLabel(device)}</dd>
              <dt>Assigned host</dt>
              <dd className="mono">{certificate?.assigned_host || "—"}</dd>
              <dt>Valid until</dt>
              <dd>{when(certificate?.valid_until)}</dd>
              <dt>Installation confirmed</dt>
              <dd>{when(certificate?.confirmed_at)}</dd>
            </dl>
          </div>
        </section>
        <section className="info-card">
          <h2>Owner and agent</h2>
          <div className="info-card-body">
            <dl className="facts">
              <dt>Owner</dt>
              <dd>{device.owner.email}</dd>
              <dt>Router address</dt>
              <dd className="mono">{destination?.host || "Unavailable"}</dd>
              <dt>Hostname</dt>
              <dd className="mono">{device.hostname || "—"}</dd>
              <dt>Platform</dt>
              <dd>
                {[device.platform, device.platform_version]
                  .filter(Boolean)
                  .join(" ") || <span className="muted">Not reported</span>}
              </dd>
              <dt>Agent version</dt>
              <dd className={device.agent_version ? "mono" : undefined}>
                {device.agent_version || (
                  <span className="muted">Not reported</span>
                )}
              </dd>
              {device.cluster_hint && (
                <>
                  <dt>Cluster hint</dt>
                  <dd className="mono">{device.cluster_hint}</dd>
                </>
              )}
              <dt>Capabilities</dt>
              <dd>
                {device.capabilities.length
                  ? device.capabilities.map((capability) => (
                      <span className="chip" key={capability}>
                        {capability}
                      </span>
                    ))
                  : "None reported"}
              </dd>
              <dt>Device ID</dt>
              <dd className="mono">{device.id}</dd>
            </dl>
          </div>
        </section>
        {!!own.length && (
          <section
            className="relay-alerts device-alerts"
            aria-label="Relay alerts for this device"
          >
            <h2>Relay alerts</h2>
            <ul tabIndex={0} aria-label="Active relay alerts for this device">
              {own.map((alert) => (
                <li key={alert.id}>
                  <strong>{alertTitle(alert.kind)}</strong>
                  <p>{alertDetail(alert.response)}</p>
                  <time dateTime={alert.confirmed_at}>
                    Confirmed {new Date(alert.confirmed_at).toLocaleString()}
                  </time>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
      <details className="observation-note">
        <summary>How remote access works</summary>
        <p>
          Online reflects a recent tunnel observation. This page updates
          automatically while visible. Certificate status is reported by the
          device; your browser verifies the connection. Open allows your current
          network for 30 minutes. Click again to renew, or after changing
          networks. The router still requires its own login. Others may share
          your public IP (CGNAT); IPv4 and IPv6 routes may use different
          addresses.
        </p>
      </details>
      {updated && (
        <p className="observation-note">
          Refreshed {updated}. This page updates automatically while visible.
        </p>
      )}
    </>
  );
}

export function App() {
  const auditView = window.location.pathname === "/audit";
  const trafficView = window.location.pathname === "/traffic";
  const userView = window.location.pathname === "/users";
  const invitationView = window.location.pathname === "/invitations";
  const samlProviderView = window.location.pathname === "/saml-providers";
  const providerView =
    window.location.pathname === "/providers" || samlProviderView;
  const adminView = userView || invitationView || providerView || trafficView;
  const rawDeviceId =
    window.location.pathname === "/"
      ? new URLSearchParams(window.location.search).get("device")
      : null;
  const deviceId = rawDeviceId === null ? null : rawDeviceId.toLowerCase();
  const [session, setSession] = useState<Session | null>(null);
  const [booting, setBooting] = useState(true);
  const [failure, setFailure] = useState("");
  const [retry, setRetry] = useState(0);
  const [leaving, setLeaving] = useState(false);
  const confirmAuthority = useCallback(async (active = true) => {
    setBooting(true);
    setSession(null);
    setFailure("");
    try {
      const value = await api.session(undefined, !active);
      if (value?.user.role !== "admin")
        window.history.replaceState(null, "", "/");
      setSession(value);
    } catch (error) {
      clearSession();
      setFailure(message(error));
    } finally {
      setBooting(false);
    }
  }, []);
  useEffect(
    () =>
      onUnauthorized(() => {
        setSession(null);
        setFailure("");
      }),
    [],
  );
  useEffect(() => {
    const controller = new AbortController();
    setBooting(true);
    setFailure("");
    api
      .session(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setSession(value);
      })
      .catch((error) => {
        if (!controller.signal.aborted) setFailure(message(error));
      })
      .finally(() => {
        if (!controller.signal.aborted) setBooting(false);
      });
    return () => controller.abort();
  }, [retry]);
  async function logout() {
    setLeaving(true);
    setFailure("");
    try {
      await api.logout();
      clearSession();
      setSession(null);
    } catch (error) {
      setFailure(message(error));
    } finally {
      setLeaving(false);
    }
  }
  if (booting)
    return (
      <main className="boot-screen" role="status">
        <Brand />
        <p className="muted">Connecting to your console…</p>
      </main>
    );
  if (!session && failure)
    return (
      <main className="boot-screen">
        <Brand />
        <p className="error-message" role="alert">
          {failure}
        </p>
        <Button onClick={() => setRetry(retry + 1)}>Try again</Button>
      </main>
    );
  if (!session) return <SignIn onLogin={setSession} />;
  const admin = session.user.role === "admin";
  const initials = session.user.email.slice(0, 2).toUpperCase();
  const current = auditView
    ? "Audit log"
    : trafficView
      ? "Traffic"
      : providerView
        ? "Identity providers"
        : userView
          ? "Users"
          : invitationView
            ? "Invitations"
            : "Devices";
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Brand />
        <nav aria-label="Main navigation">
          <span className="nav-label">Workspace</span>
          <a
            href="/"
            aria-current={
              adminView || auditView || deviceId !== null ? undefined : "page"
            }
          >
            <Router size={16} aria-hidden="true" />
            Devices
          </a>
          {admin && (
            <a href="/traffic" aria-current={trafficView ? "page" : undefined}>
              <Activity size={16} aria-hidden="true" /> Traffic
            </a>
          )}
          <a href="/audit" aria-current={auditView ? "page" : undefined}>
            <ShieldCheck size={16} aria-hidden="true" /> Audit log
          </a>
          {admin && <span className="nav-label">Administration</span>}
          {admin && (
            <a href="/users" aria-current={userView ? "page" : undefined}>
              <UsersIcon size={16} aria-hidden="true" />
              Users
            </a>
          )}
          {admin && (
            <a
              href="/invitations"
              aria-current={invitationView ? "page" : undefined}
            >
              <Mail size={16} aria-hidden="true" />
              Invitations
            </a>
          )}
          {admin && (
            <a
              href="/providers"
              aria-current={providerView ? "page" : undefined}
            >
              <Shield size={16} aria-hidden="true" />
              Identity providers
            </a>
          )}
        </nav>
        <div className="sidebar-footer">
          <div className="account">
            <span className="avatar" aria-hidden="true">
              {initials}
            </span>
            <div className="account-id">
              <span className="account-email">{session.user.email}</span>
              <span className="role-badge">{session.user.role}</span>
            </div>
            <ThemeButton />
            <Button
              variant="ghost"
              size="icon"
              aria-label="Sign out"
              disabled={leaving}
              onClick={logout}
            >
              <LogOut />
            </Button>
          </div>
          <a
            className="licenses-link"
            href="/third-party-licenses.txt"
            target="_blank"
            rel="noopener noreferrer"
          >
            Third-party licenses
          </a>
        </div>
      </aside>
      <div className="workspace">
        <main className="page-content">
          {!deviceId && (
            <Crumbs trail={[{ label: "Workspace" }]} current={current} />
          )}
          {failure && (
            <p role="alert" className="error-message">
              {failure}
            </p>
          )}
          {auditView ? (
            <Audit
              isAdmin={session.user.role === "admin"}
              onAuthorityChanged={confirmAuthority}
            />
          ) : adminView ? (
            session.user.role === "admin" ? (
              trafficView ? (
                <Traffic onAuthorityChanged={confirmAuthority} />
              ) : providerView ? (
                samlProviderView ? (
                  <SAMLProviders onAuthorityChanged={confirmAuthority} />
                ) : (
                  <Providers onAuthorityChanged={confirmAuthority} />
                )
              ) : invitationView ? (
                <Invitations onAuthorityChanged={confirmAuthority} />
              ) : (
                <Users
                  currentUserId={session.user.id}
                  onAuthorityChanged={confirmAuthority}
                />
              )
            ) : (
              <section>
                <h1>Administrator access required</h1>
                <p>
                  <a href="/">Return to devices</a>
                </p>
              </section>
            )
          ) : deviceId !== null ? (
            <DevicePage id={deviceId} />
          ) : (
            <Devices isAdmin={admin} />
          )}
        </main>
      </div>
    </div>
  );
}
