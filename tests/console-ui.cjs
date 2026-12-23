// Run with playwright-core and Chromium (or BROWSER_CHANNEL=msedge). No server or credentials.
const { chromium } = require("playwright-core");
const fs = require("node:fs"),
  path = require("node:path"),
  assert = require("node:assert/strict");
const created_at = "2026-01-01T00:00:00Z";
const fixtures = {
  members: [
    {
      team_id: "one",
      user_id: "1",
      display_name: "林晓",
      identifier: "lin@example.org",
      role: "member",
      enabled: true,
      app_version: "0.8.30",
      device_platform: "windows",
      active_device_count: 2,
      last_seen_at: created_at,
    },
    {
      team_id: "one",
      user_id: "2",
      display_name: "周宁",
      identifier: "zhou@example.org",
      role: "member",
      enabled: true,
      app_version: null,
      active_device_count: 0,
    },
  ],
  features: { passkeys: false },
  session: { csrf: "mock", team_id: null },
  login: {},
  teams: [
    {
      id: "one",
      name: "示例组织",
      slug: "example",
      created_at,
      member_count: 3,
      speech_daily_minutes: 120,
      speech_monthly_minutes: 1800,
      icon_mode: "none",
    },
  ],
  skills: [null, "one"].map((team_id, i) => ({
    team_id,
    name: "示例插件 " + i,
    policy: "optional",
    versions: [],
    install_count: 15,
  })),
  "publisher-tokens": [{ id: "token", team_id: "one", note: "CI", created_at }],
  "audit-logs": [
    {
      created_at,
      username: "测试管理员",
      action: "read",
      target: { route: "/api/admin/teams" },
    },
  ],
  bills: [
    {
      period: "2026-01",
      requests: 123,
      model: "示例",
      billing_micro_cny: 1230000,
    },
  ],
};
fixtures.users = {
  users: [
    {
      ...fixtures.members[0],
      organizations: ["示例组织"],
      devices: [
        {
          name: "Studio",
          platform: "windows",
          app_version: "0.8.30",
          last_seen_at: created_at,
        },
        {
          name: "Air",
          platform: "macos",
          app_version: "0.8.27",
          last_seen_at: created_at,
        },
      ],
    },
    { ...fixtures.members[1], organizations: ["示例组织"], devices: [] },
    {
      user_id: "3",
      display_name: "孙悦",
      identifier: "sun@example.org",
      organizations: [],
      devices: [],
      app_version: null,
      status: "disabled",
    },
  ],
  version_summary: [
    { app_version: "0.8.30", count: 1 },
    { app_version: null, count: 2 },
  ],
};
function inspect() {
  const problems = [];
  const check = (ok, label) => {
    if (!ok) problems.push(label);
  };
  const lum = (c) =>
    c
      .slice(0, 3)
      .reduce(
        (s, v, i) =>
          s +
          [0.2126, 0.7152, 0.0722][i] *
            (v <= 10 ? v / 3294.6 : ((v / 255 + 0.055) / 1.055) ** 2.4),
        0.05,
      );
  const rgb = (s) => s.match(/[\d.]+/g).map(Number);
  const blend = (a, b) =>
    a.slice(0, 3).map((x, i) => b[i] + (x - b[i]) * (a[3] ?? 1));
  function bg(e) {
    if (!e) return [255, 255, 255];
    const c = rgb(getComputedStyle(e).backgroundColor);
    return c.length === 3 ? c : blend(c, bg(e.parentElement));
  }
  const contrast = (a, b) => Math.max(lum(a) / lum(b), lum(b) / lum(a));
  check(document.documentElement.scrollWidth <= innerWidth, "overflow");
  for (const e of document.body.querySelectorAll("*")) {
    if (
      !e.getClientRects().length ||
      !e.checkVisibility({ checkOpacity: true })
    )
      continue;
    const s = getComputedStyle(e),
      base = bg(e);
    if (
      e.matches(".input,.select,.preset-tile,.btn:not(.org-link)") &&
      parseFloat(s.borderWidth)
    )
      check(
        contrast(
          blend(rgb(s.borderColor), bg(e.parentElement)),
          bg(e.parentElement),
        ) >= 3,
        "border " + e.className,
      );
    if (
      ![...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())
    )
      continue;
    const ratio = contrast(blend(rgb(s.color), base), base);
    check(ratio >= 4.5, "contrast " + e.className + " " + ratio.toFixed(2));
    check(parseFloat(s.fontSize) >= 12, "font " + e.className);
    check(
      s.fontVariantNumeric.includes("tabular-nums"),
      "digits " + e.className,
    );
  }
  for (const badge of document.querySelectorAll(".card>.badge"))
    check(badge.offsetWidth < 120, "wide badge");
  for (const th of document.querySelectorAll("th")) {
    if (
      /^(语音分钟.*|账期|请求数|结算金额|安装设备|创建时间|时间|采购|结算|汇率|月份|预占|日期|限额|到期|已用.上限)$/.test(
        th.textContent,
      ) ||
      (th.textContent === "成员" &&
        th.parentElement.cells[0].textContent === "组织")
    )
      for (const r of th.closest("table").rows)
        check(
          getComputedStyle(r.cells[th.cellIndex]).textAlign === "right",
          "numeric " + th.textContent,
        );
  }
  return problems;
}
(async () => {
  const browser = await chromium.launch({
    channel:
      process.env.BROWSER_CHANNEL ||
      (process.platform === "win32" ? "msedge" : undefined),
  });
  const issues = new Set();
  try {
    for (const colorScheme of ["light", "dark"]) {
      const p = await browser.newPage({
        colorScheme,
        viewport: { width: 1440, height: 900 },
      });
      p.setDefaultTimeout(4000);
      let deleted = false,
        mode = "normal",
        posts = 0,
        previews = 0;
      const org = fixtures.teams[0];
      const holds = (prefix) =>
        ["settle", "release"].map((op) => ({
          id: prefix + "-" + op,
          team_id: org.id,
          model_id: prefix + "-" + op,
          usage_day: "2026-01-01",
          reserved_micro: 80000,
        }));
      let pending = holds("history");
      const writes = [];
      p.on("dialog", (d) => d.accept());
      const preview = () => ({
        id: org.id,
        name: org.name,
        slug: org.slug,
        archived_at: null,
        deleted_at: null,
        deleted_by: null,
        protected: mode === "protected",
        status: "active",
        member_count: posts >= 2 ? 4 : 3,
        viewer_count: 2,
        invite_count: 3,
        join_code_count: 1,
        publisher_count: 2,
        skill_count: 5,
        bundle_count: 6,
        pending_reconcile: 2,
      });
      p.on("pageerror", (e) => issues.add(e.message));
      p.on("console", (e) => {
        // Chromium reports deliberate HTTP error responses separately from application errors.
        if (
          e.type() === "error" &&
          !(
            e.text().startsWith("Failed to load resource") &&
            /teams\/one\/(delete|deletion-preview)$/.test(e.location().url) &&
            /404|409|422/.test(e.text())
          )
        )
          issues.add(e.text());
      });
      await p.route("**/*", (r) => {
        const u = new URL(r.request().url());
        if (u.origin !== "https://mock.invalid")
          throw Error("external request");
        if (mode === "viewer" && u.pathname === "/api/session")
          return r.fulfill({ json: { csrf: "viewer", team_id: "one" } });
        if (mode === "viewer") assert.ok(!u.pathname.startsWith("/api/admin/"));
        if (
          u.pathname.startsWith("/api/bills/") &&
          u.searchParams.has("format")
        ) {
          assert.equal(u.pathname, "/api/bills/one");
          const fmt = u.searchParams.get("format");
          return r.fulfill({
            headers: {
              "Content-Disposition": "attachment; filename=history." + fmt,
              "Content-Type": "application/octet-stream",
            },
            body: "mock export",
          });
        }
        if (u.pathname === "/api/admin/teams/one/deletion-preview") {
          previews++;
          return r.fulfill(
            mode === "old" ? { status: 404, body: "" } : { json: preview() },
          );
        }
        if (u.pathname === "/api/admin/teams/one/delete") {
          assert.equal(r.request().method(), "POST");
          assert.equal(r.request().headers()["x-console-csrf"], "mock");
          assert.deepEqual(r.request().postDataJSON(), {
            confirm_slug: "example",
            expected_preview: preview(),
          });
          posts++;
          if (posts < 3)
            return r.fulfill({ status: posts === 1 ? 422 : 409, body: "" });
          deleted = true;
          return r.fulfill({
            json: { id: org.id, slug: org.slug, deleted_at: created_at },
          });
        }
        if (u.pathname === "/api/admin/teams") {
          const history = u.searchParams.get("include_deleted") === "true";
          const archived = {
            ...org,
            id: "two",
            slug: "older",
            name: "已归档样例",
            archived_at: created_at,
          };
          return r.fulfill({
            json: history
              ? deleted
                ? [{ ...org, archived_at: created_at, deleted_at: created_at }]
                : []
              : [...(deleted ? [] : [org]), archived],
          });
        }
        if (u.pathname === "/api/admin/pending" && deleted) {
          const req = r.request();
          if (req.method() === "GET") return r.fulfill({ json: pending });
          assert.equal(req.method(), "PUT");
          assert.equal(req.headers()["x-console-csrf"], "mock");
          const data = req.postDataJSON();
          writes.push(data);
          pending = pending.filter((x) => x.id !== data.id);
          return r.fulfill({ json: {} });
        }
        if (u.pathname === "/api/admin/audit-logs" && deleted)
          return r.fulfill({
            json: [
              { created_at, action: "team.delete", target: { id: "one" } },
              { created_at, action: "other.org", target: { id: "two" } },
            ],
          });
        if (u.pathname.startsWith("/api/")) {
          if (u.pathname.endsWith("/codes"))
            return r.fulfill({
              json: [
                {
                  id: "sample",
                  code_prefix: "demo",
                  uses_count: 1,
                  max_uses: 3,
                },
              ],
            });
          const key = u.pathname
            .replace(/^\/api\/(admin\/)?/, "")
            .split("/")[0];
          return r.fulfill({ json: fixtures[key] ?? [] });
        }
        const file = u.pathname.slice(1) || "index.html";
        if (!["index.html", "style.css", "app.js"].includes(file))
          return r.fulfill({ status: 204 });
        return r.fulfill({
          path: path.join(__dirname, "../console", file),
          headers: {
            "Content-Security-Policy":
              "default-src 'self'; object-src 'none'; base-uri 'none'",
          },
        });
      });
      const check = (ok, msg) => {
        if (!ok) issues.add(msg);
      };
      async function snap(label) {
        await p
          .getByText("正在加载…", { exact: true })
          .waitFor({ state: "hidden" });
        await p.waitForLoadState("networkidle");
        // Measure resting colors, independent of the last click's hover transition.
        await p.mouse.move(0, 0);
        await p.evaluate(() =>
          Promise.allSettled(
            document
              .getAnimations()
              .filter((a) => a instanceof CSSTransition)
              .map((a) => a.finished),
          ),
        );
        for (const width of [1100, 1440]) {
          await p.setViewportSize({
            width,
            height: width === 1100 ? 800 : 900,
          });
          for (const err of await p.evaluate(inspect))
            issues.add(label + " " + err);
          if (process.env.SHOTS && width === 1440)
            await p.screenshot({
              path: path.join(
                process.env.SHOTS,
                colorScheme + "-" + label + ".png",
              ),
              fullPage: true,
            });
        }
      }
      await p.goto("https://mock.invalid");
      await p.locator("#login").waitFor();
      await snap("login");
      await p.keyboard.press("Tab");
      assert.ok(
        await p.evaluate(() => {
          const s = getComputedStyle(document.activeElement);
          return s.outlineStyle !== "none" && parseFloat(s.outlineWidth) >= 2;
        }),
      );
      check(
        (await p.evaluate(
          () => getComputedStyle(document.documentElement).colorScheme,
        )) === colorScheme,
        "system theme",
      );
      await p.fill("[name=username]", "test");
      await p.fill("[name=password]", "mock");
      await p.click("#login button[type=submit],#login .btn-primary");
      await p.locator(".org-link").waitFor();
      const nav = (i) => p.locator('.rail-nav-btn[data-page="' + i + '"]');
      for (let i = 0; i < 6; i++) {
        await nav(i).click();
        await snap("nav" + i);
        if ([1, 2].includes(i))
          check(
            await p.evaluate(
              () => document.querySelector(".empty-state")?.offsetHeight >= 84,
            ),
            "empty nav" + i,
          );
        if (i === 4) {
          assert.equal(
            await p
              .locator("table")
              .last()
              .locator("tbody td")
              .nth(4)
              .innerText(),
            "有效",
          );
          assert.equal(
            await p
              .locator("table")
              .last()
              .locator("tbody td")
              .nth(5)
              .innerText(),
            "吊销",
          );
        }
        if (i === 4)
          check(
            (await p.locator("thead").last().innerText()).includes("操作"),
            "token actions",
          );
        if (i === 5) check((await p.locator("td code").count()) > 0, "audit");
      }
      await p.getByText("用户与版本", { exact: true }).click();
      await snap("users");
      assert.ok(await nav(6).evaluate((b) => b.classList.contains("active")));
      const list = p.locator("tbody");
      for (const label of ["个人", "示例组织", "孙悦", "林晓", "禁用"])
        assert.ok((await list.innerText()).includes(label));
      assert.ok(
        await p
          .locator(".scroll")
          .evaluateAll((nodes) =>
            nodes.every((x) => x.scrollWidth <= x.clientWidth),
          ),
      );
      await p.getByRole("button", { name: /v0.8.30/ }).click();
      assert.equal(await list.locator("tr").count(), 1);
      assert.ok((await list.innerText()).includes("林晓"));
      await p.getByRole("button", { name: /全部/ }).click();
      await p.locator("input[type=search]").fill("air");
      assert.equal(await list.locator("tr").count(), 1);
      await p.locator(".rail-nav-btn").first().click();
      await p.click(".org-link");
      for (let i = 0; i < 6; i++) {
        await p.locator(".subtab-btn").nth(i).click();
        await snap("org" + i);
        if (i === 1) {
          const text = await p.locator("table").first().innerText();
          for (const value of ["客户端版本", "v0.8.30", "+1", "—"])
            assert.ok(text.includes(value), value);
          assert.ok(
            await p
              .locator(".scroll")
              .evaluateAll((nodes) =>
                nodes.every((x) => x.scrollWidth <= x.clientWidth),
              ),
          );
        }
        if (!i) check((await p.locator("dd").count()) >= 3, "quota");
        if (i === 2)
          check(
            (await p.locator(".empty-state button").count()) > 0,
            "route shortcut",
          );
      }
      await p.evaluate(() => {
        message("成功", "success");
        message("失败", "error");
      });
      check((await p.locator(".toast").count()) === 2, "stack");
      if (await p.locator(".toast button").count()) {
        assert.equal(
          await p
            .locator(".toast-close")
            .first()
            .evaluate((b) => b.offsetWidth),
          24,
        );
        await snap("toast");
        await p.locator(".toast button").first().click();
        assert.equal(await p.locator(".toast").count(), 1);
      }
      await p.locator(".toast").waitFor({ state: "detached", timeout: 6000 });
      await p.locator(".subtab-btn").first().click();
      await p.getByText("编辑组织", { exact: true }).click();
      await p.evaluate(() => message("检查输入", "error"));
      assert.equal(await p.locator("dialog output").innerText(), "检查输入");
      await snap("editor");
      await p.keyboard.press("Escape");
      const button = (name) => p.getByRole("button", { name, exact: true });
      const openDelete = button("删除组织");
      await openDelete.click();
      assert.ok(previews >= 2);
      const confirm = button("确认删除"),
        slug = p.locator("dialog[open] input");
      assert.equal(await slug.inputValue(), "");
      await slug.fill("Example");
      assert.ok(await confirm.isDisabled());
      await slug.fill("example ");
      assert.ok(await confirm.isDisabled());
      await slug.fill("example");
      assert.ok(await confirm.isEnabled());
      await snap("delete");
      await p.evaluate(() => {
        const original = window.fetch;
        window.fetch = async (...args) => {
          if (String(args[0]).endsWith("/delete")) {
            window.fetch = original;
            throw new TypeError("network");
          }
          return original(...args);
        };
      });
      await confirm.click();
      await p.getByText(/网络异常/).waitFor();
      assert.equal(await slug.inputValue(), "example");
      await confirm.click();
      await p
        .locator("dialog[open] output")
        .filter({ hasText: "不匹配" })
        .waitFor();
      assert.equal(await slug.inputValue(), "example");
      await confirm.click();
      await p.getByText(/组织状态刚有变动/).waitFor();
      assert.equal(await slug.inputValue(), "");
      assert.ok(await confirm.isDisabled());
      await p
        .locator("dialog[open] dd")
        .getByText("4", { exact: true })
        .waitFor();
      await slug.fill("example");
      await confirm.evaluate((b) => {
        b.click();
        b.click();
      });
      await p.locator(".toast-success").waitFor();
      assert.equal(posts, 3);
      const filter = p.locator("main select").first();
      await filter.waitFor();
      assert.equal(await p.locator(".org-link").count(), 0);
      await filter.selectOption({ label: "含已归档" });
      assert.equal(await p.getByText(org.name, { exact: true }).count(), 0);
      await filter.selectOption({ label: "已删除" });
      await button("查看历史").waitFor();
      assert.equal(await button("新建组织").count(), 0);
      assert.equal(await button("管理").count(), 0);
      await snap("deleted");
      await button("查看历史").click();
      await p.getByText("team.delete").waitFor();
      await button("导出 CSV").waitFor();
      await button("导出 XLSX").waitFor();
      assert.equal(await p.getByText("other.org").count(), 0);
      assert.deepEqual(await p.locator("main button").allTextContents(), [
        "‹ 已删除组织",
        "导出 XLSX",
        "导出 CSV",
        "核销",
        "释放",
        "核销",
        "释放",
      ]);
      await snap("history");
      async function reconcile(prefix) {
        const row = (op) =>
          p.locator("tbody tr").filter({ hasText: prefix + "-" + op });
        await row("settle").getByRole("button", { name: "核销" }).click();
        await p.locator("dialog[open] input").first().fill("42");
        await button("保存").evaluate((b) => {
          b.click();
          b.click();
        });
        await p.locator("dialog[open]").waitFor({ state: "hidden" });
        await row("settle").waitFor({ state: "detached" });
        await row("release")
          .getByRole("button", { name: "释放" })
          .evaluate((b) => {
            b.click();
            b.click();
          });
        await row("release").waitFor({ state: "detached" });
        await button("导出 CSV").waitFor();
        assert.deepEqual(writes.splice(0), [
          { id: prefix + "-settle", input: 42, read: 0, write: 0, output: 0 },
          { id: prefix + "-release", release: true },
        ]);
      }
      await reconcile("history");
      await button("‹ 已删除组织").waitFor();
      for (const fmt of ["csv", "xlsx"]) {
        const [download] = await Promise.all([
          p.waitForEvent("download"),
          button("导出 " + fmt.toUpperCase()).click(),
        ]);
        assert.equal(download.suggestedFilename(), "history." + fmt);
        assert.equal(await download.failure(), null);
      }
      pending = holds("global");
      await nav(3).click();
      await button("导出 CSV").waitFor();
      assert.equal(
        await p.locator(".bill-tools select").first().locator("option").count(),
        0,
      );
      const hold = p.locator("tbody tr").filter({ hasText: "global-settle" });
      assert.match(await hold.innerText(), /示例组织/);
      assert.match(await hold.innerText(), /已删除/);
      assert.doesNotMatch(await hold.innerText(), /平台/);
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      await snap("global-pending");
      await reconcile("global");
      await button("设置汇率").waitFor();
      assert.equal(await button("核销").count(), 0);
      pending = [{ ...holds("unknown")[0], team_id: "12345678-abcd-9876" }];
      await nav(3).click();
      const unknown = p
        .locator("tbody tr")
        .filter({ hasText: "unknown-settle" });
      assert.equal(await unknown.locator("td").first().innerText(), "12345678");
      for (const [index, name] of [
        [4, "签发令牌"],
        [5, "创建只读账号"],
      ]) {
        await nav(index).click();
        await button(name).click();
        const options = await p
          .locator("dialog[open] select option")
          .allTextContents();
        assert.deepEqual(options, index === 4 ? ["仅公开发布"] : []);
        await p.keyboard.press("Escape");
      }
      deleted = false;
      for (mode of ["protected", "old"]) {
        await p.reload();
        await p.click(".org-link");
        if (mode === "protected") await p.getByText(/受保护/).waitFor();
        await p.waitForLoadState("networkidle");
        assert.equal(await openDelete.count(), 0);
      }
      const toggle = p.locator(".theme-toggle");
      if (await toggle.count()) {
        await toggle.click();
        check(
          (await p.evaluate(
            () => getComputedStyle(document.documentElement).colorScheme,
          )) !== colorScheme,
          "manual theme",
        );
      } else issues.add("manual theme missing");
      await p.locator(".subtab-btn").nth(2).click();
      await p.getByText("前往上游渠道与路由", { exact: true }).click();
      await p.getByText("新建渠道", { exact: true }).waitFor();
      mode = "viewer";
      await p.reload();
      await p.getByText("机构账单", { exact: true }).waitFor();
      assert.equal(await p.getByText("用户与版本").count(), 0);
      assert.equal(await openDelete.count(), 0);
      assert.equal(await p.locator(".rail-nav-btn").count(), 0);
      await p.close();
    }
    console.log("Console UI violations:", [...issues]);
    assert.equal(issues.size, 0);
  } finally {
    await browser.close();
  }
})();
