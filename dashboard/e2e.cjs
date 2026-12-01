const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readFile } = require("node:fs/promises");
const { join } = require("node:path");
const { chromium } = require("playwright");

test("verified source, authorization, loss, precision, disconnect recovery and pending detach", async (t) => {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 540, height: 820 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const source = "fn observe(value: u64) {\n    observe_value(value);\n}\n";
  const digest = createHash("sha256").update(source).digest("hex");
  const field = {
    application_id: "orders",
    function: "observe",
    variable: "value",
    location: { kind: "source_line", line: 2 },
  };
  const app = { application_id: "orders", pid: 47, build_id: "b1" };
  const sess = { session_id: 12, status: "active", probe_detached: false, events: [], ...field };
  const calls = [];
  let sourceMismatch = false,
    stopped = false,
    expired = false,
    streamError = 0,
    role = "admin";
  await page.route("http://127.0.0.1:14743/**", async (route) => {
    const req = route.request(),
      url = new URL(req.url()),
      path = url.pathname;
    if (!path.startsWith("/api/v1/")) {
      const file = { "/": "index.html", "/app.js": "app.js", "/style.css": "style.css" }[path];
      if (!file) return route.fulfill({ status: 404, body: "" });
      return route.fulfill({
        contentType: { "index.html": "text/html", "app.js": "text/javascript", "style.css": "text/css" }[
          file
        ],
        body: await readFile(join(__dirname, file)),
      });
    }
    assert.equal(req.headers().authorization, "Bearer test-only");
    const resource = path.slice(7);
    calls.push([req.method(), resource]);
    let data;
    switch (resource) {
      case "/me":
        data = { actor: "operator", role };
        break;
      case "/applications":
        data = [app];
        break;
      case "/builds/orders":
        data = { ...app, fields: [field], source_sha256: digest, source_revision: "v1" };
        break;
      case "/source/orders":
        data = {
          source: sourceMismatch ? "unverified contents" : source,
          sha256: digest,
          source_revision: "v1",
        };
        break;
      case "/probes/resolve":
        assert.deepEqual(req.postDataJSON(), field);
        data = { status: "available", type: "u64" };
        break;
      case "/sessions":
        if (req.method() === "POST") {
          assert.deepEqual(req.postDataJSON(), { ...field, duration_seconds: 12, max_events: 100 });
          data = sess;
        } else
          data = [
            { ...sess, session_id: 13, status: "expired", probe_detached: true, reason: "no_hits" },
          ];
        break;
      case "/sessions/13/events":
        return route.fulfill({ status: streamError, json: {error:"stream_denied"} });
      case "/sessions/12/events": {
        const cursor = req.headers()["last-event-id"];
        const frame = (id, type, payload) =>
          "id: " + id + "\nevent: " + type + "\ndata: " + payload + "\n\n";
        let body = "";
        if (!cursor) {
          body += frame(
            1,
            "capture",
            '{"function":"observe","timestamp_ns":100,"result":{"status":"read_failed","value":0}}',
          );
          body += frame(2, "gap", '{"dropped":4}');
        } else if (cursor === "2") {
          body += frame(
            3,
            "capture",
            '{"function":"observe","timestamp_ns":101,"execution":{"thread_id":417},"result":{"status":"captured","value":18446744073709551615}}',
          );
        } else if (stopped)
          body += frame(
            4,
            "status",
            JSON.stringify({ ...sess, status: "cancelled", probe_detached: true }),
          );
        return route.fulfill({ contentType: "text/event-stream", body });
      }
      case "/sessions/13":
        data = { ...sess, session_id: 13, status: streamError ? "active" : "expired", probe_detached: !streamError, reason: "no_hits", retention_expired: expired };
        break;
      case "/sessions/12":
        assert.equal(req.method(), "DELETE");
        stopped = true;
        data = { ...sess, status: "stopping" };
        break;
      case "/timeline":
        data = [
          {
            request_id: 5,
            span_id: "db",
            execution: { thread_id: 417 },
            operation: "sql",
            query_fingerprint: "list_orders",
            elapsed_us: 35000,
          },
          { request_id: null, span_id: "unattributed", operation: "future", phase: "poll", execution: { thread_id: 417 } },
        ];
        if (url.searchParams.has("request_id"))
          data = data.filter((row) => String(row.request_id ?? "unknown") === url.searchParams.get("request_id"));
        break;
      case "/audit":
        data = [
          {
            actor: "operator",
            target: "orders",
            action: "create",
            at: 12,
            details: { approver: "supervisor" },
          },
        ];
        break;
      default:
        throw new Error("Unexpected route " + resource);
    }
    return route.fulfill({ json: data });
  });
  async function login() {
    await page.getByLabel("OIDC access token").fill("test-only");
    await page.getByRole("button", { name: "Connect", exact: true }).click();
  }
  await page.goto("http://127.0.0.1:14743");
  await login();
  await page.getByRole("button", { name: "Select line 2" }).click();
  await page.getByLabel("TTL (seconds)").fill("12");
  await page.getByRole("button", { name: "Start capture" }).click();
  await page.getByRole("cell", { name: "read_failed" }).waitFor();
  assert.equal(
    await page.getByRole("row").filter({ hasText: "read_failed" }).locator("td").last().textContent(),
    "—",
  );
  await page.getByRole("cell", { name: "4 dropped" }).waitFor();
  await page.getByRole("cell", { name: "18446744073709551615", exact: true }).waitFor();
  const capture = page.locator("#events");
  assert.equal(await capture.getByText("執行緒 417").isVisible(), false);
  await capture.getByLabel("Event details · 101").click();
  await capture.getByText("執行緒 417").waitFor();
  await page.getByRole("button", { name: "Cancel capture" }).click();
  await page.locator("#report").filter({ hasText: "stopping · detach unconfirmed" }).waitFor();
  await page.locator("#report").filter({ hasText: "cancelled · detached" }).waitFor();
  await page.getByRole("button", { name: "Request timeline" }).click();
  await page.getByRole("cell", { name: "list_orders" }).waitFor();
  const timeline = page.locator("#spans");
  assert.equal(await timeline.getByText("執行緒 417").first().isVisible(), false);
  const unknown = timeline.getByRole("row").filter({ has: page.getByRole("cell", { name: "unknown", exact: true }) });
  await unknown.getByLabel("Event details · unattributed").click();
  await unknown.getByText("執行緒 417").waitFor();
  assert.equal(await unknown.getByRole("cell").first().textContent(), "unknown");
  assert.equal(await timeline.locator("details[open]").count(), 1);
  await page.getByLabel("Filter by request ID").fill("unknown");
  await timeline.getByRole("cell", { name: "unknown", exact: true }).waitFor();
  assert.equal(await timeline.locator("tbody tr").count(), 1);
  await page.getByLabel("Filter by request ID").fill("123");
  await page.getByText("No matching spans.").waitFor();
  await page.getByRole("button", { name: "Probe manager" }).click();
  await page.getByRole("button", { name: "Inspect", exact: true }).click();
  await page.locator("#events").getByText("no_hits", { exact: true }).waitFor();
  expired = true;
  await page.getByRole("button", { name: "Inspect", exact: true }).click();
  await page.getByText("Capture retention expired").waitFor();
  expired = false;
  for (streamError of [400, 429]) {
    const before = calls.filter(([, path]) => path.endsWith("/13/events")).length;
    await page.getByRole("button", { name: "Inspect", exact: true }).click();
    await page.locator("#stream").filter({ hasText: "stream_denied" }).waitFor();
    await page.waitForTimeout(1250);
    assert.equal(calls.filter(([, path]) => path.endsWith("/13/events")).length, before + 1);
  }
  await page.getByRole("button", { name: "Audit", exact: true }).click();
  await page.getByText(/supervisor/).waitFor();
  await page.getByRole("button", { name: "Disconnect" }).click();
  assert.equal(await page.locator("#source").textContent(), "");
  role = "viewer";
  sourceMismatch = true;
  await login();
  await page.getByText("Source digest or revision mismatch.").waitFor();
  assert.equal(await page.getByText("unverified contents").count(), 0);
  assert.equal(await page.getByRole("button", { name: "Audit", exact: true }).count(), 0);
  assert.equal(await page.getByRole("button", { name: "Start capture" }).isDisabled(), true);
  assert.ok(calls.some(([method, path]) => method === "DELETE" && path === "/sessions/12"));
  assert.deepEqual(errors, []);
});
