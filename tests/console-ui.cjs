// Run with playwright-core and Chromium (or BROWSER_CHANNEL=msedge). No server or credentials.
const { chromium } = require("playwright-core");
const fs = require("node:fs"),
  path = require("node:path"),
  assert = require("node:assert/strict");
const created_at = "2026-01-01T00:00:00Z";
const fixtures = {
  features: { passkeys: false },
  session: { csrf: "mock" },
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
      p.on("pageerror", (e) => issues.add(e.message));
      p.on("console", (e) => {
        if (e.type() === "error") issues.add(e.text());
      });
      await p.route("**/*", (r) => {
        const u = new URL(r.request().url());
        if (u.origin !== "https://mock.invalid")
          throw Error("external request");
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
      for (let i = 0; i < 6; i++) {
        await p.locator(".rail-nav-btn").nth(i).click();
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
      await p.locator(".rail-nav-btn").first().click();
      await p.click(".org-link");
      for (let i = 0; i < 6; i++) {
        await p.locator(".subtab-btn").nth(i).click();
        await snap("org" + i);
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
      await p.close();
    }
    console.log("Console UI violations:", [...issues]);
    assert.equal(issues.size, 0);
  } finally {
    await browser.close();
  }
})();
