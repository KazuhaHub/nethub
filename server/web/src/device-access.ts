import type { Device } from "./api";

export function deviceDestination(device: Device): URL | null {
  try {
    const url = new URL(device.url);
    if (
      url.protocol !== "https:" ||
      url.port !== "8443" ||
      url.username ||
      url.password ||
      url.pathname !== "/" ||
      url.search ||
      url.hash
    )
      return null;
    return url;
  } catch {
    return null;
  }
}

export function accessBlocker(device: Device, now = Date.now()): string | null {
  if (device.revoked) return "Enrollment revoked";
  if (!device.online) return "No recent tunnel observation";
  const destination = deviceDestination(device);
  if (!destination) return "Router address unavailable";
  const certificate = device.gui_certificate;
  if (
    !certificate ||
    !["applied", "renewing", "renewal_failed"].includes(certificate.state)
  )
    return certificateLabel(device);
  if (certificate.assigned_host !== destination.hostname)
    return "Certificate hostname mismatch";
  if (!Number.isFinite(Date.parse(certificate.confirmed_at ?? "")))
    return "Installation unconfirmed";
  const expiry = Date.parse(certificate.valid_until ?? "");
  if (!Number.isFinite(expiry)) return "Certificate expiry unknown";
  return expiry > now ? null : "Certificate expired";
}

export function canOpenDevice(device: Device, now = Date.now()): boolean {
  return accessBlocker(device, now) === null;
}

export function certificateLabel(device: Device): string {
  if (device.revoked) return "Revoked";
  switch (device.gui_certificate?.state) {
    case "applied":
      return "Reported installed";
    case "renewing":
      return "Renewal pending";
    case "renewal_failed":
      return "Renewal needs attention";
    case "expired":
      return "Certificate expired";
    case "failed":
      return "Installation needs attention";
    case "unsupported":
      return "Certificate support unavailable";
    default:
      return "Awaiting installation report";
  }
}
