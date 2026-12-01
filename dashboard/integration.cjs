// Invoked by the control-plane integration fixture with its temporary URL and signed identities.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { chromium } = require("playwright");

test("browser capture through the HTTP service, cancellation, TTL after disconnect and viewer isolation", async (t) => {
  const { ALD_E2E_URL: url, ALD_E2E_ADMIN: admin, ALD_E2E_VIEWER: viewer } = process.env;
  assert.ok(url && admin && viewer, "Run this test through the control-plane fixture.");
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const api = (path, token, options = {}) =>
    fetch(new URL("/api/v1" + path, url), {
      ...options,
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    });
  async function login(token) {
    await page.goto(url);
    await page.getByLabel("OIDC access token").fill(token);
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await page.locator("#availability").filter({ hasText: "Authorized · available" }).waitFor();
  }
  async function start(seconds) {
    await page.getByLabel("TTL (seconds)").fill(String(seconds));
    const response = page.waitForResponse(
      (r) => new URL(r.url()).pathname === "/api/v1/sessions" && r.request().method() === "POST",
    );
    await page.getByRole("button", { name: "Start capture" }).click();
    const res = await response;
    assert.equal(res.ok(), true);
    return (await res.json()).session_id;
  }
  await login(admin);
  await page.locator("#source code").first().waitFor();
  const app = await page.locator("#application").inputValue();
  const build = await (await api("/builds/" + encodeURIComponent(app), admin)).json();
  const field = build.fields[Number(await page.locator("#field").inputValue())];
  assert.equal((await api("/audit", viewer)).status, 403);
  assert.equal(
    (await api("/sessions", viewer, { method: "POST", body: JSON.stringify(field) })).status,
    403,
  );
  const first = await start(15);
  await page.locator("#report").filter({ hasText: "active" }).waitFor();
  assert.equal((await api("/sessions/" + first, viewer)).status, 403);
  await page.getByRole("button", { name: "Cancel capture" }).click();
  await page.locator("#report").filter({ hasText: "cancelled · detached" }).waitFor();
  const second = await start(2);
  await page.locator("#report").filter({ hasText: "expired" }).waitFor();
  await page.getByRole("cell", { name: "read_failed", exact: true }).first().waitFor();
  await page
    .getByRole("cell", { name: /\d+ dropped/ })
    .first()
    .waitFor();
  assert.equal(
    await page
      .getByRole("row")
      .filter({ hasText: "read_failed" })
      .first()
      .locator("td")
      .last()
      .textContent(),
    "—",
  );

  await page.getByRole("button", { name: "Request timeline" }).click();
  const wholeWorkload = Boolean(process.env.ALD_E2E_TRACE);
  const reference = wholeWorkload
    ? JSON.parse(require("node:fs").readFileSync(process.env.ALD_E2E_TRUTH, "utf8")).slow_receipt
    : { request_id: 5, query_fingerprint: "pg_sleep_length_v1" };
  if (wholeWorkload) {
    const next = page.getByRole("button", { name: "Next", exact: true });
    await next.waitFor();
    assert.equal(await page.locator("#spans tbody tr").count(), 100);
    await next.click();
    await page.locator("#spanRange").filter({ hasText: "101–200" }).waitFor();
  }
  const requestId = String(reference.request_id);
  await page.getByLabel("Filter by request ID").fill(requestId);
  const spanRows = page.locator("#spans tbody tr");
  const sql = spanRows
    .filter({ has: page.getByRole("cell", { name: reference.query_fingerprint, exact: true }) })
    .filter({ has: page.getByRole("cell", { name: "end", exact: true }) });
  await sql.first().waitFor();
  const fields = await sql.first().locator("td").allTextContents();
  assert.equal(fields[0], requestId);
  assert.ok(Number(fields[4]) >= (wholeWorkload ? 75000 : 50000));
  if (wholeWorkload) {
    const archive = require("node:fs").readFileSync(process.env.ALD_E2E_TRACE, "utf8");
    const recorded = archive.trimEnd().split("\n").map((line) => JSON.parse(line)).find(
      (event) => String(event.request_id) === requestId && event.operation === "sql" && event.phase === "end",
    );
    assert.ok(recorded);
    if (recorded.execution) {
      const thread = sql.first().getByText("執行緒 " + recorded.execution.thread_id, { exact: true });
      assert.equal(await thread.isVisible(), false);
      await sql.first().locator("summary").click();
      await thread.waitFor();
    } else {
      // Sealed archives from before execution metadata have no details to show.
      assert.equal(await sql.first().locator("details").count(), 0);
    }
    const http = spanRows
      .filter({ has: page.getByRole("cell", { name: "http", exact: true }) })
      .filter({ has: page.getByRole("cell", { name: "end", exact: true }) });
    assert.equal(await http.locator("td").nth(0).textContent(), requestId);
    assert.equal(await http.locator("td").nth(5).textContent(), String(reference.http_status));
    t.diagnostic("Matched client receipt " + requestId + " to captured HTTP and SQL at " + fields[4] + " µs");
  }
  await page.getByRole("button", { name: "Probe manager" }).click();
  await page
    .getByRole("row")
    .filter({ has: page.getByRole("cell", { name: String(second), exact: true }) })
    .getByRole("button", { name: "Inspect" })
    .click();
  await page.getByRole("button", { name: "Audit", exact: true }).click();
  await page.getByRole("cell", { name: app, exact: true }).first().waitFor();
  await page.getByRole("button", { name: "Capture", exact: true }).click();
  const disconnected = await start(2);
  await page.close();
  const deadline = Date.now() + 10000;
  for (;;) {
    const snap = await (await api("/sessions/" + disconnected, admin)).json();
    if (snap.status === "expired" && snap.probe_detached === true) break;
    assert.ok(Date.now() < deadline, "The API did not report confirmed detach after browser close.");
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.deepEqual(errors, []);
});
