import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve, join, dirname, basename } from "node:path";
import { createInterface } from "node:readline";
import { chromium } from "playwright";
import { verifyUsers } from "./users-browser.mjs";
import { verifyInvitations } from "./invitations-browser.mjs";
import { verifyProviders } from "./providers-browser.mjs";
import { verifySAMLProviders } from "./saml-providers-browser.mjs";
import { verifyTraffic } from "./traffic-browser.mjs";
import { verifyAudit } from "./audit-browser.mjs";

const root = resolve(import.meta.dirname, "../..");
const stage = mkdtempSync(join(tmpdir(), "nethub-ui-"));
const evidence = process.env.NETHUB_UI_EVIDENCE
  ? resolve(process.env.NETHUB_UI_EVIDENCE)
  : join(stage, "evidence");
mkdirSync(evidence, { recursive: true });
const executable = join(
  stage,
  process.platform === "win32" ? "fixture.exe" : "fixture",
);
const build = spawnSync(
  process.env.GO_BINARY || "go",
  ["build", "-o", executable, "./web/tests/fixture"],
  {
    cwd: root,
    env: { ...process.env, GOWORK: "off", CGO_ENABLED: "0" },
    encoding: "utf8",
  },
);
assert.equal(build.status, 0, build.stderr);
const child = spawn(executable, [], {
  env: { ...process.env, NETHUB_UI_FIXTURE: "1" },
  stdio: ["ignore", "pipe", "pipe"],
  windowsHide: true,
});
let browser;
let serverLog = "";
child.stderr.on("data", (chunk) => {
  serverLog += chunk;
});
try {
  const origin = await new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(Error("Fixture startup timed out")),
      20000,
    );
    const lines = createInterface({ input: child.stdout });
    lines.once("line", (line) => {
      clearTimeout(timer);
      lines.close();
      try {
        resolve(JSON.parse(line).origin);
      } catch (error) {
        reject(error);
      }
    });
    child.once("exit", () => {
      clearTimeout(timer);
      reject(Error("Fixture exited before readiness"));
    });
  });
  browser = await chromium.launch({
    headless: true,
    channel: process.env.PLAYWRIGHT_CHANNEL || undefined,
  });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 1000 },
    colorScheme: "light",
  });
  await context.grantPermissions(["clipboard-read", "clipboard-write"], {
    origin,
  });
  const page = await context.newPage();
  const violations = [];
  const failures = [];
  const external = [];
  let inventoryRequests = 0;
  let activeInventoryRefreshes = 0;
  await context.exposeBinding("recordCSP", (_, value) =>
    violations.push(value),
  );
  await context.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (event) =>
      window.recordCSP({
        directive: event.violatedDirective,
        blocked: event.blockedURI,
      }),
    );
  });
  page.on("pageerror", (error) => failures.push(error.message));
  page.on("request", (request) => {
    if (!request.url().startsWith(origin + "/")) external.push(request.url());
    if (new URL(request.url()).pathname === "/api/v1/console/devices") {
      inventoryRequests++;
      if (request.headers()["x-nethub-background"] === undefined) {
        activeInventoryRefreshes++;
      }
    }
  });
  await page.goto(origin);
  await page.getByRole("heading", { name: "Sign in to NetHub" }).waitFor();
  await page.screenshot({
    path: join(evidence, "login-light.png"),
    fullPage: true,
  });
  async function login({ waitForRateLimit = false } = {}) {
    await page.getByLabel("Email address").fill("ui-test@example.com");
    await page
      .getByLabel("Password", { exact: true })
      .fill("isolated UI fixture passphrase");
    for (let attempt = 0; attempt < 2; attempt++) {
      const reply = page.waitForResponse(
        (response) =>
          new URL(response.url()).pathname === "/api/v1/console/login" &&
          response.request().method() === "POST",
      );
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      const response = await reply;
      if (response.status() === 429 && waitForRateLimit && attempt === 0) {
        const delay = Number(response.headers()["retry-after"]);
        assert.ok(Number.isInteger(delay) && delay >= 1 && delay <= 60);
        console.log(
          "Browser fixture honored the production login Retry-After before one explicit retry.",
        );
        await page.waitForTimeout(delay * 1000 + 100);
        await page
          .getByLabel("Password", { exact: true })
          .fill("isolated UI fixture passphrase");
        continue;
      }
      assert.equal(
        response.status(),
        200,
        "Fixture password login must succeed",
      );
      await page
        .getByRole("heading", { name: "Devices", exact: true })
        .waitFor();
      return;
    }
    assert.fail("Fixture login did not recover after Retry-After");
  }
  await login();
  await page.getByRole("heading", { name: "No devices enrolled" }).waitFor();
  await page.screenshot({
    path: join(evidence, "devices-empty.png"),
    fullPage: true,
  });
  const cookies = await context.cookies();
  const session = cookies.find(
    (cookie) => cookie.name === "__Host-nethub_session",
  );
  assert.ok(session?.httpOnly && session.secure && session.path === "/");
  assert.ok(
    !(await page.evaluate(() => document.cookie)).includes(
      "__Host-nethub_session",
    ),
  );
  await page.reload();
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  const opener = page.getByRole("button", { name: "Add device", exact: true });
  await opener.click();
  const dialog = page.getByRole("dialog", { name: "Add a device" });
  async function closeDialogOnce(action) {
    const before = activeInventoryRefreshes;
    await action();
    await dialog.waitFor({ state: "hidden" });
    await page.waitForTimeout(200);
    await page.waitForFunction(
      () =>
        !document.querySelector('button[aria-label="Refresh devices"]')
          ?.disabled,
    );
    assert.equal(
      activeInventoryRefreshes - before,
      1,
      "One dialog dismissal must trigger exactly one active inventory refresh",
    );
  }
  await dialog.waitFor();
  await page
    .getByRole("button", { name: "Generate token", exact: true })
    .click();
  const tokenField = page.getByLabel("Enrollment token", { exact: true });
  await tokenField.waitFor();
  const token = await tokenField.inputValue();
  assert.equal(token.length, 43);
  const consoleField = page.getByLabel("Console HTTPS address", {
    exact: true,
  });
  assert.equal(await consoleField.inputValue(), origin);
  assert.equal(await consoleField.getAttribute("readonly"), "");
  await page
    .getByRole("button", { name: "Copy console address", exact: true })
    .click();
  await page
    .getByRole("button", { name: "Copied address", exact: true })
    .waitFor();
  assert.equal(
    await page.evaluate(() => navigator.clipboard.readText()),
    origin,
  );
  await page.getByRole("button", { name: "Copy token", exact: true }).click();
  await page.getByRole("button", { name: "Copied", exact: true }).waitFor();
  for (let step = 0; step < 12; step++) {
    await page.keyboard.press(step < 6 ? "Tab" : "Shift+Tab");
    assert.ok(
      await page.evaluate(() =>
        document
          .querySelector("dialog[open]")
          ?.contains(document.activeElement),
      ),
    );
  }
  await closeDialogOnce(() => page.keyboard.press("Escape"));
  await dialog.waitFor({ state: "hidden" });
  assert.equal(await tokenField.count(), 0);
  assert.ok(
    await opener.evaluate((element) => element === document.activeElement),
  );
  const storage = await page.evaluate(() =>
    JSON.stringify({
      local: { ...localStorage },
      session: { ...sessionStorage },
    }),
  );
  assert.ok(!storage.includes(token) && !storage.includes(session.value));
  await page.request.post(origin + "/test/short-token");
  await opener.click();
  await page
    .getByRole("button", { name: "Generate token", exact: true })
    .click();
  await tokenField.waitFor();
  await page
    .getByText("This token expired. Generate a new one when you are ready.")
    .waitFor();
  assert.equal(await tokenField.count(), 0);
  await closeDialogOnce(() =>
    page.getByRole("button", { name: "Close dialog" }).click(),
  );
  console.log(
    "Dialog Escape and close button each triggered exactly one active inventory refresh.",
  );
  await page.request.post(origin + "/test/devices");
  await page
    .getByText("Branch office", { exact: true })
    .waitFor({ timeout: 8000 });
  let activeInventoryRequests = 0;
  const branchRow = page.getByRole("row").filter({ hasText: "Branch office" });
  const labRow = page.getByRole("row").filter({ hasText: "Lab gateway" });
  // The list stays scannable: it links to each device page and carries no
  // access actions of its own.
  assert.equal(
    await page.getByRole("button", { name: "Open", exact: true }).count(),
    0,
    "The device list must not carry Open",
  );
  assert.equal(
    await page.getByRole("button", { name: "Revoke", exact: true }).count(),
    0,
    "The device list must not carry Revoke",
  );
  await labRow
    .getByText("Awaiting installation report", { exact: true })
    .waitFor();
  async function openDevicePage(row, name) {
    await row.getByRole("link", { name, exact: true }).click();
    await page.getByRole("heading", { name, exact: true }).waitFor();
    assert.equal(new URL(page.url()).pathname, "/");
    assert.match(
      new URL(page.url()).searchParams.get("device") ?? "",
      /^[0-9a-f-]{36}$/,
    );
  }
  async function backToDevices() {
    await page
      .getByRole("link", { name: "Devices", exact: true })
      .first()
      .click();
    await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  }
  await openDevicePage(labRow, "Lab gateway");
  assert.equal(
    await page.getByRole("button", { name: "Open", exact: true }).isDisabled(),
    true,
  );
  await page
    .locator(".access-reason")
    .filter({ hasText: "Awaiting installation report" })
    .waitFor();
  // Back/forward and reload behave like the other pages.
  await page.goBack();
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  await page.goForward();
  await page
    .getByRole("heading", { name: "Lab gateway", exact: true })
    .waitFor();
  await page.reload();
  await page
    .getByRole("heading", { name: "Lab gateway", exact: true })
    .waitFor();
  await page.goBack();
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  await openDevicePage(branchRow, "Branch office");
  await page.screenshot({
    path: join(evidence, "device-page.png"),
    fullPage: true,
  });
  let opens = 0;
  page.on("request", (request) => {
    if (request.url().endsWith("/open")) opens++;
  });
  const routerURL = "https://branch.router.example.com:8443/";
  await context.route(routerURL, async (route) => {
    const headers = await route.request().allHeaders();
    assert.equal(headers.cookie, undefined, "Console cookie reached router");
    assert.equal(headers.referer, undefined, "Console referrer reached router");
    await route.fulfill({
      contentType: "text/html",
      body: "<!doctype html><title>Isolated router</title><p>Router login</p>",
    });
  });
  for (let attempt = 1; attempt <= 2; attempt++) {
    const popupEvent = context.waitForEvent("page");
    await page.getByRole("button", { name: "Open", exact: true }).click();
    const popup = await popupEvent;
    await popup.waitForURL(routerURL);
    assert.equal(await popup.evaluate(() => window.opener), null);
    assert.equal(await popup.evaluate(() => document.referrer), "");
    assert.equal(opens, attempt, "Only explicit clicks renew access");
    await popup.close();
  }
  await page.evaluate(() => {
    window.fixtureOpen = window.open;
    window.open = () => null;
  });
  await page.getByRole("button", { name: "Open", exact: true }).click();
  const fallback = page.getByRole("link", { name: "Continue to router" });
  await fallback.waitFor();
  assert.equal(await fallback.getAttribute("href"), routerURL);
  assert.equal(await fallback.getAttribute("rel"), "noopener noreferrer");
  assert.equal(opens, 3);
  await page.evaluate(() => {
    window.open = window.fixtureOpen;
    delete window.fixtureOpen;
  });
  await page.route("**/api/v1/console/devices/*/open", (route) =>
    route.fulfill({
      status: 409,
      contentType: "application/json",
      body: JSON.stringify({
        error: {
          code: "device_revoked",
          message: "This device has been revoked",
        },
      }),
    }),
  );
  const rejectedPopup = context.waitForEvent("page");
  await page.getByRole("button", { name: "Open", exact: true }).click();
  const rejected = await rejectedPopup;
  if (!rejected.isClosed()) await rejected.waitForEvent("close");
  await page
    .getByRole("region", { name: "Remote access", exact: true })
    .getByRole("alert")
    .waitFor();
  await page.unroute("**/api/v1/console/devices/*/open");
  const explicitOpens = opens;
  console.log(
    "Explicit Open and renewal passed with disabled pending certificate, detached opener, no referrer/cookie leakage and rejected-popup cleanup.",
  );
  await backToDevices();
  // Device page poller: the same README behaviours as the list poller.
  const devicePathname = "/api/v1/console/devices";
  const deviceReads = [];
  const recordDeviceRead = (request) => {
    if (new URL(request.url()).pathname === devicePathname)
      deviceReads.push(request.headers()["x-nethub-background"]);
  };
  page.on("request", recordDeviceRead);
  await openDevicePage(labRow, "Lab gateway");
  const labId = new URL(page.url()).searchParams.get("device");
  assert.ok(deviceReads.length >= 1);
  assert.ok(
    deviceReads.every((value) => value === undefined),
    "Initial device page loads must not be background reads",
  );
  const deviceRefresh = page.getByRole("button", {
    name: "Refresh device",
    exact: true,
  });
  // A background poll sets the header and must not drop focus or disable Refresh.
  await deviceRefresh.focus();
  const backgroundRead = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === devicePathname &&
      response.request().headers()["x-nethub-background"] === "1",
    { timeout: 8000 },
  );
  await backgroundRead;
  assert.equal(await deviceRefresh.isDisabled(), false);
  assert.ok(
    await deviceRefresh.evaluate(
      (element) => element === document.activeElement,
    ),
    "Background polling must keep keyboard focus",
  );
  // User-initiated reads are not background reads.
  const userRead = page.waitForRequest(
    (request) => new URL(request.url()).pathname === devicePathname,
  );
  await deviceRefresh.click();
  assert.equal((await userRead).headers()["x-nethub-background"], undefined);
  // A slow response spanning a poll tick must not overlap.
  let activeDeviceRequests = 0;
  let maximumDeviceRequests = 0;
  let finishSlowDevice;
  const slowDevice = new Promise((resolve) => {
    finishSlowDevice = resolve;
  });
  const deviceRoute = /\/api\/v1\/console\/devices(?:\?|$)/;
  await page.route(deviceRoute, async (route) => {
    assert.equal(route.request().headers()["x-nethub-background"], "1");
    activeDeviceRequests++;
    maximumDeviceRequests = Math.max(
      maximumDeviceRequests,
      activeDeviceRequests,
    );
    try {
      const response = await route.fetch();
      await new Promise((resolve) => setTimeout(resolve, 6500));
      await route.fulfill({ response });
    } finally {
      activeDeviceRequests--;
      finishSlowDevice();
    }
  });
  await Promise.race([
    slowDevice,
    new Promise((_, reject) =>
      setTimeout(
        () => reject(new Error("Device page polling timed out")),
        13000,
      ),
    ),
  ]);
  assert.equal(maximumDeviceRequests, 1);
  await page.unroute(deviceRoute);
  await page.waitForTimeout(300);
  // Hidden pages pause polling; becoming visible refreshes in the background.
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => "hidden",
    });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  const hiddenDeviceReads = deviceReads.length;
  await page.waitForTimeout(6500);
  assert.equal(deviceReads.length, hiddenDeviceReads);
  const resumedDevice = page.waitForRequest(
    (request) => new URL(request.url()).pathname === devicePathname,
    { timeout: 2000 },
  );
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => "visible",
    });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  assert.equal((await resumedDevice).headers()["x-nethub-background"], "1");
  // Uppercase ids are accepted and normalised.
  await page.goto(origin + "/?device=" + labId.toUpperCase());
  await page
    .getByRole("heading", { name: "Lab gateway", exact: true })
    .waitFor();
  // Unknown ids: not found, then every poll and visibility listener stops.
  await page.goto(origin + "/?device=00000000-0000-4000-8000-0000000000ff");
  await page.getByRole("heading", { name: "Device not found" }).waitFor();
  await page
    .getByText("not available to your account or does not exist")
    .waitFor();
  await page.waitForTimeout(300);
  const missingReads = deviceReads.length;
  await page.evaluate(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await page.waitForTimeout(6500);
  assert.equal(deviceReads.length, missingReads, "Not-found must stop polling");
  const retried = page.waitForRequest(
    (request) => new URL(request.url()).pathname === devicePathname,
  );
  await page.getByRole("button", { name: "Check again", exact: true }).click();
  assert.equal((await retried).headers()["x-nethub-background"], undefined);
  // Malformed ids never reach the inventory API.
  const beforeInvalid = deviceReads.length;
  await page.goto(origin + "/?device=not-a-device-id");
  await page.getByRole("heading", { name: "Device not found" }).waitFor();
  assert.equal(
    await page.getByRole("button", { name: "Check again" }).count(),
    0,
  );
  await page.waitForTimeout(300);
  assert.equal(deviceReads.length, beforeInvalid);
  // A bounded search: an endless cursor chain stops with a clear message.
  let walked = 0;
  await page.route(deviceRoute, (route) => {
    walked++;
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        items: [],
        next_cursor: Buffer.from(
          "00000000-0000-4000-8000-000000000001",
        ).toString("base64url"),
      }),
    });
  });
  await page.goto(origin + "/?device=00000000-0000-4000-8000-0000000000fe");
  await page.getByText("not found in the first 100 pages").waitFor();
  assert.equal(walked, 100);
  const stoppedAt = walked;
  await page.waitForTimeout(5600);
  assert.equal(walked, stoppedAt, "Walk limit must stop polling");
  await page.unroute(deviceRoute);
  page.off("request", recordDeviceRead);
  await page.goto(origin);
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  let maximumInventoryRequests = 0;
  let finishSlowInventory;
  const slowInventory = new Promise((resolve) => {
    finishSlowInventory = resolve;
  });
  const inventoryRoute = /\/api\/v1\/console\/devices(?:\?|$)/;
  await page.route(inventoryRoute, async (route) => {
    assert.equal(route.request().headers()["x-nethub-background"], "1");
    activeInventoryRequests++;
    maximumInventoryRequests = Math.max(
      maximumInventoryRequests,
      activeInventoryRequests,
    );
    try {
      const response = await route.fetch();
      await new Promise((resolve) => setTimeout(resolve, 6500));
      await route.fulfill({ response });
    } finally {
      activeInventoryRequests--;
      finishSlowInventory();
    }
  });
  await Promise.race([
    slowInventory,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("Inventory polling timed out")), 13000),
    ),
  ]);
  assert.equal(maximumInventoryRequests, 1);
  await page.unroute(inventoryRoute);
  await page.waitForFunction(
    () =>
      document
        .querySelector('[aria-label="Device inventory"]')
        .getAttribute("aria-busy") === "false",
  );
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => "hidden",
    });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  const hiddenInventoryRequests = inventoryRequests;
  await page.waitForTimeout(6500);
  assert.equal(inventoryRequests, hiddenInventoryRequests);
  const resumedInventory = page.waitForRequest(
    (request) => new URL(request.url()).pathname === "/api/v1/console/devices",
    { timeout: 2000 },
  );
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => "visible",
    });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await resumedInventory;
  await page.getByLabel("Search this page").fill("home");
  assert.equal(await page.getByRole("row").count(), 2);
  await page.getByLabel("Search this page").fill("");
  await page.screenshot({
    path: join(evidence, "devices-light.png"),
    fullPage: true,
  });
  await page.getByRole("button", { name: "Use dark theme" }).click();
  // Wait for the theme transition guard and any running animation to finish.
  await page.waitForFunction(
    () =>
      document.documentElement.classList.contains("dark") &&
      !document.documentElement.classList.contains("theme-switching") &&
      document.getAnimations().length === 0,
  );
  await page.screenshot({
    path: join(evidence, "devices-dark.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await page.screenshot({
    path: join(evidence, "devices-mobile.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await openDevicePage(branchRow, "Branch office");
  let revocations = 0;
  page.on("request", (request) => {
    if (request.url().endsWith("/revoke")) revocations++;
  });
  const revokeButton = page.getByRole("button", {
    name: "Revoke",
    exact: true,
  });
  const revokeDialog = page.getByRole("dialog", {
    name: "Revoke device?",
    exact: true,
  });
  await revokeButton.click();
  await revokeDialog.waitFor();
  assert.ok(
    await revokeDialog.evaluate(
      (element) => element.scrollWidth <= element.clientWidth,
    ),
    "Confirmation copy overflowed horizontally",
  );
  await page.setViewportSize({ width: 390, height: 844 });
  assert.ok(
    await revokeDialog.evaluate(
      (element) => element.scrollWidth <= element.clientWidth,
    ),
    "Mobile confirmation copy overflowed horizontally",
  );
  await page.screenshot({
    path: join(evidence, "revoke-confirmation-mobile.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.screenshot({
    path: join(evidence, "revoke-confirmation.png"),
    fullPage: true,
  });
  await revokeDialog
    .getByRole("button", { name: "Cancel", exact: true })
    .click();
  await revokeDialog.waitFor({ state: "hidden" });
  await revokeButton.click();
  await page.keyboard.press("Escape");
  await revokeDialog.waitFor({ state: "hidden" });
  assert.equal(revocations, 0, "Dismissal must not revoke a device");
  await page.route("**/api/v1/console/devices/*/revoke", (route) =>
    route.fulfill({
      status: 500,
      contentType: "application/json",
      body: JSON.stringify({
        error: {
          code: "internal",
          message: "The request could not be completed",
        },
      }),
    }),
  );
  await revokeButton.click();
  await revokeDialog
    .getByRole("button", { name: "Permanently revoke", exact: true })
    .click();
  await revokeDialog.getByRole("alert").waitFor();
  assert.equal(await revokeDialog.isVisible(), true);
  assert.equal(
    await page.getByRole("button", { name: "Open", exact: true }).isDisabled(),
    false,
  );
  await page.unroute("**/api/v1/console/devices/*/revoke");
  await revokeDialog
    .getByRole("button", { name: "Permanently revoke", exact: true })
    .click();
  await revokeDialog.waitFor({ state: "hidden" });
  await page
    .locator(".device-title")
    .getByText("Revoked", { exact: true })
    .waitFor();
  assert.equal(
    await page.getByRole("button", { name: "Open", exact: true }).isDisabled(),
    true,
  );
  assert.equal(await revokeButton.isDisabled(), true);
  assert.equal(
    await page.getByRole("link", { name: "Continue to router" }).count(),
    0,
  );
  assert.equal(revocations, 2, "Only explicit confirmation may call revoke");
  await page
    .getByRole("button", { name: "Request disconnect", exact: true })
    .click();
  await page
    .getByText(
      "Disconnect request pending. Authz has not confirmed heartbeat rejection yet.",
      { exact: true },
    )
    .waitFor();
  await page
    .getByRole("button", { name: "Retry disconnect request", exact: true })
    .click();
  await page.request.post(origin + "/test/disconnect-armed");
  await page
    .getByText(
      "Heartbeat rejection ready. Existing streams may continue; this is not a connection-closure receipt.",
      { exact: true },
    )
    .waitFor({ timeout: 8000 });
  assert.equal(
    await page
      .getByRole("button", { name: "Request disconnect", exact: true })
      .isDisabled(),
    true,
  );
  console.log(
    "Disconnect UI passed explicit pending retry and polled heartbeat-ready receipt without claiming closed streams.",
  );
  await page.screenshot({
    path: join(evidence, "revoked-device.png"),
    fullPage: true,
  });
  await backToDevices();
  await branchRow.getByText("Revoked", { exact: true }).waitFor();
  await page.screenshot({
    path: join(evidence, "revoked-inventory.png"),
    fullPage: true,
  });
  console.log(
    "Console revoke passed native confirmation, Cancel/Escape without mutation, retained error retry, disabled Open and cleared continuation after success.",
  );
  await page.request.post(origin + "/test/relay-alerts");
  const relayAlerts = page.getByRole("region", {
    name: "Relay alerts",
    exact: true,
  });
  await relayAlerts.waitFor({ timeout: 8000 });
  await relayAlerts
    .getByText("Unassigned relay proxy", { exact: true })
    .waitFor();
  await relayAlerts
    .getByText("Domain assignment mismatch", { exact: true })
    .waitFor();
  await relayAlerts
    .getByText("Revoked proxy still observed online", { exact: true })
    .waitFor();
  assert.equal(revocations, 2, "Alert polling must not issue a revocation");
  await page.screenshot({
    path: join(evidence, "relay-alerts-desktop.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await page.screenshot({
    path: join(evidence, "relay-alerts-mobile.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.request.post(origin + "/test/member");
  await page.reload();
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  const memberInventory = await page.request.get(
    origin + "/api/v1/console/devices",
  );
  assert.equal((await memberInventory.json()).relay_alerts, undefined);
  assert.equal(
    await page
      .getByRole("region", { name: "Relay alerts", exact: true })
      .count(),
    0,
  );
  await page.request.post(origin + "/test/admin");
  await page.reload();
  await relayAlerts.waitFor();
  console.log(
    "Relay alert UI passed polled admin-only summaries, member removal, mobile layout and no automatic revocation.",
  );
  await opener.click();
  await page.request.post(origin + "/test/expire");
  await page
    .getByRole("button", { name: "Generate token", exact: true })
    .click();
  await page.getByRole("heading", { name: "Sign in to NetHub" }).waitFor();
  assert.equal(await tokenField.count(), 0);
  await login();
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("heading", { name: "Sign in to NetHub" }).waitFor();
  await verifyUsers({ page, origin, evidence, login });
  await verifyInvitations({
    page,
    origin,
    evidence,
    login,
    serverLog: () => serverLog,
  });
  assert.deepEqual(violations, []);
  await verifyProviders({ page, origin, evidence, login });
  await verifySAMLProviders({ page, origin, evidence, login });
  await verifyTraffic({ page, origin, evidence, login });
  await verifyAudit({ page, origin, evidence, login });
  assert.deepEqual(violations, []);
  assert.deepEqual(failures, []);
  assert.deepEqual(external, []);
  assert.equal(opens, explicitOpens, "Polling must never renew access");
  assert.ok(!serverLog.includes(token) && !serverLog.includes(session.value));
  writeFileSync(
    join(evidence, "results.json"),
    JSON.stringify(
      {
        passed: true,
        cspViolations: violations.length,
        browserErrors: failures.length,
        externalRequests: external.length,
        checked: [
          "login",
          "reload",
          "empty inventory",
          "automatic inventory updates",
          "explicit Open and renewal",
          "certificate readiness gating",
          "router opener and credential isolation",
          "failed Open popup cleanup",
          "explicit permanent revocation confirmation and failure retry",
          "disconnect request pending and heartbeat-ready states",
          "admin-only relay alerts without automatic revocation",
          "non-overlapping inventory requests",
          "hidden inventory polling pause and resume",
          "enrollment",
          "copy",
          "modal focus",
          "Escape",
          "token clearing",
          "expiry",
          "search",
          "light/dark",
          "mobile",
          "401 redirect",
          "logout",
          "user management pagination, mutations and authority changes",
        ],
        backend:
          "isolated in-memory fixture using production authentication and HTTP handlers; PostgreSQL boundaries are tested separately",
      },
      null,
      2,
    ),
  );
  console.log(
    "Browser flows passed: zero CSP violations, browser errors, or external requests.",
  );
  console.log(
    "Automatic inventory refresh passed without reload, with non-overlapping requests and hidden-page pause/resume.",
  );
} finally {
  await browser?.close();
  if (child.exitCode === null) {
    const exited = new Promise((resolve) => child.once("exit", resolve));
    child.kill();
    await exited;
  }
  if (
    dirname(stage) === resolve(tmpdir()) &&
    basename(stage).startsWith("nethub-ui-") &&
    !evidence.startsWith(stage)
  )
    rmSync(stage, { recursive: true, force: true });
}
