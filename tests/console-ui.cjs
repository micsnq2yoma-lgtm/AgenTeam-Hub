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
      icon_mode: "preset",
      icon_preset: "agenteam",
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
      await p.addInitScript(() => {
        Object.defineProperty(navigator, "clipboard", {
          configurable: true,
          value: {
            writeText: async (value) => {
              window.__copied = String(value);
            },
          },
        });
      });
      let deleted = false,
        mode = "normal",
        posts = 0,
        previews = 0;
      let codes = [
        {
          id: "sample",
          code_prefix: "demo",
          uses_count: 1,
          max_uses: 3,
        },
      ];
      const invitePosts = [];
      let picker = false,
        catalogHits = 0,
        orCatalogHits = 0,
        sfCatalogHits = 0,
        sfCatalogRouteIds = [],
        sfCatalogMode = "live",
        fxRefreshes = 0,
        fxSyncs = 0;
      let teamPolicy = {
        team_id: "one",
        hide_reasoning_effort: false,
        allowed_reasoning_efforts: null,
        default_reasoning_effort: null,
        hybrid_failover_mode: "strict_single",
      };
      const policyWrites = [];
      const applyHybridCalls = [];
      let hybridTemplate = {
        overseas_route_id: "route-z",
        overseas_backup_route_id: null,
        domestic_route_id: "route-sf",
        failover_mode: "strict_single",
        overseas_model_ids: [],
        domestic_model_ids: ["deepseek-v3.2"],
        updated_at: created_at,
      };
      const templateWrites = [];
      let registry = [
        {
          id: "reg-existing",
          public_model_id: "openai/gpt-5",
          upstream_model_id: "openai/gpt-5",
          display_name: "GPT-5",
          supports_thinking: false,
          group_key: "overseas_premium",
          context_window: 400000,
          max_output_tokens: 128000,
          cost_version: 1,
          billing_version: 1,
          currency: "USD",
          cost_rates: [1250000, 0, 0, 10000000],
          billing_rates: [8904320, 0, 0, 71234560],
          enabled: true,
        },
        {
          id: "reg-sf",
          public_model_id: "deepseek-v3.2",
          upstream_model_id: "deepseek-ai/DeepSeek-V3.2",
          display_name: "DeepSeek V3.2",
          supports_thinking: true,
          group_key: "siliconflow",
          context_window: 163840,
          max_output_tokens: 8192,
          cost_version: 1,
          billing_version: 1,
          currency: "CNY",
          cost_rates: [4000000, 400000, 0, 6000000],
          billing_rates: [4000000, 400000, 0, 6000000],
          enabled: true,
        },
        {
          id: "reg-or",
          public_model_id: "anthropic/claude-opus-4.6",
          upstream_model_id: "anthropic/claude-opus-4.6",
          display_name: "Claude Opus 4.6",
          supports_thinking: true,
          group_key: "openrouter",
          context_window: 200000,
          max_output_tokens: 64000,
          cost_version: 1,
          billing_version: 1,
          currency: "USD",
          cost_rates: [15000000, 1500000, 18750000, 75000000],
          billing_rates: [106851840, 10685184, 133564800, 534259200],
          enabled: true,
        },
      ];
      let registryBindings = [
        {
          team_id: "one",
          route_id: "route-z",
          model: "reg-existing",
          group_key: "overseas_premium",
          enabled: true,
        },
      ];
      const pickerWrites = [];
      const pickerPosts = [];
      const channelWrites = [];
      const probeCalls = [];
      let channelSeq = 0;
      let pickerGrants = [
        {
          team_id: "one",
          route_id: "route-z",
          is_exclusive_override: false,
          enabled: true,
        },
      ];
      const pickerRoutes = [
        {
          id: "route-z",
          endpoint_id: "ep-z",
          credential_id: "cred-z",
          group_key: "overseas_premium",
          enabled: true,
        },
        {
          id: "route-dom",
          endpoint_id: "ep-other",
          credential_id: "cred-o",
          group_key: "domestic_default",
          enabled: true,
        },
        {
          id: "route-other",
          endpoint_id: "ep-z",
          credential_id: "cred-z",
          group_key: "overseas_premium",
          enabled: true,
        },
        {
          id: "route-sf",
          endpoint_id: "ep-sf",
          credential_id: "cred-sf",
          group_key: "siliconflow",
          enabled: true,
        },
        {
          id: "route-sf-2",
          endpoint_id: "ep-sf",
          credential_id: "cred-sf-2",
          group_key: "siliconflow",
          enabled: true,
        },
        {
          id: "route-or",
          endpoint_id: "ep-or",
          credential_id: "cred-or",
          group_key: "openrouter",
          enabled: true,
        },
      ];
      const pickerEndpoints = [
        {
          id: "ep-z",
          vendor: "zenmux",
          base_url: "https://zenmux.ai/api/anthropic",
          region: "global",
          compliance: "approved",
          enabled: true,
        },
        {
          id: "ep-other",
          vendor: "anthropic",
          base_url: "https://api.anthropic.com",
          region: "global",
          compliance: "approved",
          enabled: true,
        },
        {
          id: "ep-sf",
          vendor: "siliconflow",
          base_url: "https://api.siliconflow.cn",
          region: "domestic",
          compliance: "approved",
          enabled: true,
        },
        {
          id: "ep-or",
          vendor: "openrouter",
          base_url: "https://openrouter.ai/api",
          region: "global",
          compliance: "approved",
          enabled: true,
        },
      ];
      const pickerCredentials = [
        {
          id: "cred-z",
          endpoint_id: "ep-z",
          key_hint: "sk-…abcd",
          enabled: true,
        },
        {
          id: "cred-o",
          endpoint_id: "ep-other",
          key_hint: "sk-…wxyz",
          enabled: true,
        },
        {
          id: "cred-sf",
          endpoint_id: "ep-sf",
          key_hint: "sk-…sf01",
          enabled: true,
        },
        {
          id: "cred-sf-2",
          endpoint_id: "ep-sf",
          key_hint: "sk-…sf02",
          enabled: true,
        },
        {
          id: "cred-or",
          endpoint_id: "ep-or",
          key_hint: "sk-…or01",
          enabled: true,
        },
      ];
      const org = fixtures.teams[0];
      const freshOrg = (id, name) => ({ ...org, id, slug: id, name });
      const freshA = freshOrg("new-a", "新建组织 A"),
        freshB = freshOrg("new-b", "新建组织 B"),
        freshC = freshOrg("new-c", "新建组织 C");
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
            /(teams\/one\/(delete|deletion-preview)|admin\/credentials)$/.test(
              e.location().url,
            ) &&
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
              : picker
                ? [org, freshA, freshB, freshC, archived]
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
        if (u.pathname === "/api/admin/catalog/zenmux") {
          if (u.searchParams.get("refresh") === "1") catalogHits++;
          return r.fulfill({
            json: {
              fetched_at: created_at,
              stale: false,
              models: [
                {
                  id: "anthropic/claude-sonnet-4.5",
                  name: "Claude Sonnet 4.5",
                  vendor: "anthropic",
                  supports_thinking: true,
                  context_window: 200000,
                  max_output_tokens: 64000,
                  cost_usd_per_1m: [3000000, 300000, 3750000, 15000000],
                },
                {
                  id: "openai/gpt-5",
                  name: "GPT-5",
                  vendor: "openai",
                  supports_thinking: false,
                  context_window: 400000,
                  max_output_tokens: 128000,
                  cost_usd_per_1m: [1250000, 0, 0, 10000000],
                },
                {
                  id: "acme/rocket-1",
                  name: "Rocket 1",
                  vendor: "acme",
                  supports_thinking: false,
                  context_window: 32000,
                  max_output_tokens: 4096,
                  cost_usd_per_1m: [500000, 0, 0, 1000000],
                },
              ],
            },
          });
        }
        if (u.pathname === "/api/admin/catalog/openrouter") {
          if (u.searchParams.get("refresh") === "1") orCatalogHits++;
          return r.fulfill({
            json: {
              fetched_at: created_at,
              stale: false,
              fx_cny_micro_per_unit: 7123456,
              fx_rate: 7.123456,
              models: [
                {
                  id: "anthropic/claude-opus-4.6",
                  name: "Claude Opus 4.6",
                  vendor: "anthropic",
                  supports_thinking: true,
                  supports_vision: true,
                  context_window: 200000,
                  max_output_tokens: 64000,
                  cost_usd_per_1m: [15000000, 1500000, 18750000, 75000000],
                  cost_cny_per_1m: [106851840, 10685184, 133564800, 534259200],
                },
                {
                  id: "openai/gpt-5.2",
                  name: "GPT-5.2",
                  vendor: "openai",
                  supports_thinking: false,
                  supports_vision: true,
                  context_window: 400000,
                  max_output_tokens: 128000,
                  cost_usd_per_1m: [1250000, 0, 0, 10000000],
                  cost_cny_per_1m: [8904320, 0, 0, 71234560],
                },
                {
                  id: "google/gemini-3-pro",
                  name: "Gemini 3 Pro",
                  vendor: "google",
                  supports_thinking: true,
                  supports_vision: true,
                  context_window: 1000000,
                  max_output_tokens: 65536,
                  cost_usd_per_1m: [2000000, 0, 0, 12000000],
                  cost_cny_per_1m: [14246912, 0, 0, 85481472],
                },
                {
                  id: "meta-llama/llama-4-maverick",
                  name: "Llama 4 Maverick",
                  vendor: "meta-llama",
                  supports_thinking: false,
                  supports_vision: false,
                  context_window: 1048576,
                  max_output_tokens: 16384,
                  cost_usd_per_1m: [1000000, 0, 0, 5000000],
                  cost_cny_per_1m: [7123456, 0, 0, 35617280],
                },
                {
                  id: "deepseek/deepseek-v3.2",
                  name: "DeepSeek V3.2",
                  vendor: "deepseek",
                  supports_thinking: true,
                  supports_vision: false,
                  context_window: 128000,
                  max_output_tokens: 64000,
                  cost_usd_per_1m: [280000, 0, 0, 420000],
                  cost_cny_per_1m: [1994568, 0, 0, 2991852],
                },
              ],
            },
          });
        }
        if (u.pathname === "/api/admin/fx/live")
          return r.fulfill({
            json: {
              currency: "USD",
              cny_micro_per_unit: 7123456,
              rate: 7.123456,
              fx_date: "2026-01-01",
              source: "127.0.0.1",
              fetched_at: created_at,
              stale: false,
              origin: "daily",
            },
          });
        if (u.pathname === "/api/admin/fx/refresh") {
          assert.equal(r.request().method(), "POST");
          assert.equal(r.request().headers()["x-console-csrf"], "mock");
          fxRefreshes++;
          return r.fulfill({
            json: {
              currency: "USD",
              cny_micro_per_unit: 7000000,
              rate: 7,
              fx_date: "2026-01-01",
              source: "127.0.0.1",
              fetched_at: created_at,
              stale: false,
              origin: "daily",
            },
          });
        }
        if (u.pathname === "/api/admin/fx/sync-models") {
          assert.equal(r.request().method(), "POST");
          assert.equal(r.request().headers()["x-console-csrf"], "mock");
          fxSyncs++;
          return r.fulfill({
            json: {
              currency: "USD",
              cny_micro_per_unit: 7000000,
              rate: 7,
              updated: 2,
              fx_date: "2026-01-01",
              source: "127.0.0.1",
              fetched_at: created_at,
            },
          });
        }
        if (u.pathname.match(/^\/api\/admin\/teams\/[^/]+\/llm-policy$/)) {
          const req = r.request();
          const teamId = u.pathname.split("/")[4];
          if (req.method() === "PUT") {
            assert.equal(req.headers()["x-console-csrf"], "mock");
            const body = req.postDataJSON();
            policyWrites.push(body);
            teamPolicy = { ...teamPolicy, ...body, team_id: teamId };
            return r.fulfill({ json: teamPolicy });
          }
          return r.fulfill({ json: { ...teamPolicy, team_id: teamId } });
        }
        if (u.pathname.match(/^\/api\/admin\/teams\/[^/]+\/apply-hybrid-routing$/)) {
          const req = r.request();
          assert.equal(req.method(), "POST");
          assert.equal(req.headers()["x-console-csrf"], "mock");
          const teamId = u.pathname.split("/")[4];
          const body = req.postDataJSON();
          applyHybridCalls.push({ team: teamId, body });
          const mode = body.failover_mode || hybridTemplate.failover_mode;
          teamPolicy = { ...teamPolicy, hybrid_failover_mode: mode };
          return r.fulfill({
            json: {
              team_id: teamId,
              overseas_route_id: hybridTemplate.overseas_route_id,
              domestic_route_id: hybridTemplate.domestic_route_id,
              failover_mode: mode,
              overseas_bound_count: 1,
              domestic_bound_count: 1,
              backup_bound_count: mode === "failover_to_backup" ? 1 : 0,
              overseas_backup_route_id: hybridTemplate.overseas_backup_route_id,
              overseas_backup_bound_count:
                mode === "failover_to_backup" ? 1 : 0,
              cleaned_backup_bindings: 0,
            },
          });
        }
        if (u.pathname === "/api/admin/hybrid-routing-template") {
          const req = r.request();
          if (req.method() === "PUT") {
            assert.equal(req.headers()["x-console-csrf"], "mock");
            const body = req.postDataJSON();
            templateWrites.push(body);
            hybridTemplate = { ...hybridTemplate, ...body, updated_at: created_at };
            return r.fulfill({ json: hybridTemplate });
          }
          return r.fulfill({ json: hybridTemplate });
        }
        if (u.pathname === "/api/admin/catalog/siliconflow") {
          sfCatalogHits++;
          sfCatalogRouteIds.push(u.searchParams.get("route_id") || "");
          const common = {
            currency: "CNY",
            is_pro: false,
            pricing_known: true,
            max_output_tokens: 8192,
            supports_thinking: true,
          };
          const liveModels = [
            {
              ...common,
              public_model_id: "pro-deepseek-v3.2",
              upstream_model_id: "Pro/deepseek-ai/DeepSeek-V3.2",
              display_name: "DeepSeek V3.2",
              family: "deepseek",
              is_pro: true,
              context_window: 163840,
              cost_cny_per_1m: [4000000, 400000, 0, 6000000],
            },
            {
              ...common,
              public_model_id: "deepseek-v3.2",
              upstream_model_id: "deepseek-ai/DeepSeek-V3.2",
              display_name: "DeepSeek V3.2",
              family: "deepseek",
              context_window: 163840,
              cost_cny_per_1m: [4000000, 400000, 0, 6000000],
            },
            {
              ...common,
              public_model_id: "qwen3-235b-a22b-instruct-2507",
              upstream_model_id: "Qwen/Qwen3-235B-A22B-Instruct-2507",
              display_name: "Qwen3 235B A22B",
              family: "qwen",
              context_window: 262144,
              cost_cny_per_1m: [2500000, 0, 0, 10000000],
            },
            {
              ...common,
              public_model_id: "glm-4.6",
              upstream_model_id: "zai-org/GLM-4.6",
              display_name: "GLM-4.6",
              family: "glm",
              context_window: 200000,
              cost_cny_per_1m: [1000000, 0, 0, 4000000],
            },
            {
              ...common,
              public_model_id: "kimi-k2-instruct",
              upstream_model_id: "moonshotai/Kimi-K2-Instruct",
              display_name: "Kimi K2 Instruct",
              family: "kimi",
              supports_thinking: false,
              context_window: 131072,
              cost_cny_per_1m: [1000000, 0, 0, 4000000],
            },
            {
              ...common,
              public_model_id: "future-mystery-9b",
              upstream_model_id: "acme/Future-Mystery-9B",
              display_name: "Future Mystery 9B",
              family: "other",
              supports_thinking: false,
              pricing_known: false,
              context_window: 0,
              max_output_tokens: 0,
              cost_cny_per_1m: [0, 0, 0, 0],
            },
            {
              ...common,
              public_model_id: "free-community-7b",
              upstream_model_id: "acme/Free-Community-7B",
              display_name: "Free Community 7B",
              family: "other",
              supports_thinking: false,
              pricing_known: false,
              context_window: 0,
              max_output_tokens: 0,
              cost_cny_per_1m: [0, 0, 0, 0],
            },
          ];
          if (sfCatalogMode === "fallback")
            return r.fulfill({
              json: {
                source: "fallback",
                fetched_at: created_at,
                currency: "CNY",
                default_currency: "CNY",
                group_key: "siliconflow",
                endpoint_hint: "https://api.siliconflow.cn",
                error:
                  "硅基流动官方目录（https://api.siliconflow.cn）返回 HTTP 401（请检查 API Key 是否有效），当前显示内置兜底目录",
                models: [liveModels[0], liveModels[1]],
              },
            });
          return r.fulfill({
            json: {
              source: "live",
              fetched_at: created_at,
              currency: "CNY",
              default_currency: "CNY",
              group_key: "siliconflow",
              endpoint_hint: "https://api.siliconflow.cn",
              error: null,
              models: liveModels,
            },
          });
        }
        if (u.pathname.match(/^\/api\/admin\/teams\/[^/]+\/bind-route$/)) {
          const req = r.request();
          assert.equal(req.method(), "POST");
          assert.equal(req.headers()["x-console-csrf"], "mock");
          const teamId = u.pathname.split("/")[4];
          const body = req.postDataJSON();
          pickerPosts.push({ team: teamId, body });
          const route = pickerRoutes.find((x) => x.id === body.route_id);
          assert.ok(route, "unknown route " + body.route_id);
          const prev = pickerGrants.find(
            (g) => g.team_id === teamId && g.route_id === route.id,
          );
          pickerGrants = [
            ...pickerGrants.filter(
              (g) => !(g.team_id === teamId && g.route_id === route.id),
            ),
            {
              team_id: teamId,
              route_id: route.id,
              is_exclusive_override:
                body.is_exclusive_override ?? prev?.is_exclusive_override ?? false,
              enabled: true,
            },
          ];
          const selected =
            Array.isArray(body.model_ids) &&
            body.bind_all_enabled_models !== true
              ? body.model_ids
              : registry
                  .filter(
                    (m) =>
                      m.enabled === true && m.group_key === route.group_key,
                  )
                  .map((m) => m.id);
          for (const id of selected)
            registryBindings = [
              ...registryBindings.filter(
                (x) =>
                  !(
                    x.team_id === teamId &&
                    x.route_id === route.id &&
                    x.model === id
                  ),
              ),
              {
                team_id: teamId,
                route_id: route.id,
                model: id,
                group_key: route.group_key,
                enabled: true,
              },
            ];
          return r.fulfill({
            json: {
              team_id: teamId,
              route_id: route.id,
              group_key: route.group_key,
              grant_enabled: true,
              bound_models_count: selected.length,
            },
          });
        }
        if (picker) {
          if (u.pathname.match(/^\/api\/admin\/credentials\/[^/]+\/test$/)) {
            const req = r.request();
            assert.equal(req.method(), "POST");
            assert.equal(req.headers()["x-console-csrf"], "mock");
            const id = u.pathname.split("/")[4];
            probeCalls.push(id);
            if (id === "cred-sf")
              return new Promise((resolve) =>
                setTimeout(
                  () =>
                    resolve(
                      r.fulfill({
                        json: {
                          ok: true,
                          status: 200,
                          latencyMs: 240,
                          models: 42,
                          error: null,
                        },
                      }),
                    ),
                  120,
                ),
              );
            return r.fulfill({
              json: {
                ok: false,
                status: 401,
                latencyMs: 87,
                models: null,
                error: "密钥无效或未通过认证（HTTP 401）",
              },
            });
          }
          const resource = u.pathname.replace(/^\/api\/admin\//, "");
          if (resource === "models" && r.request().method() === "DELETE") {
            assert.equal(r.request().headers()["x-console-csrf"], "mock");
            const body = r.request().postDataJSON();
            pickerWrites.push({ resource, method: "DELETE", body });
            registry = registry.filter((x) => x.id !== body.id);
            return r.fulfill({ status: 204, body: "" });
          }
          if (resource === "models" || resource === "bindings") {
            if (r.request().method() === "PUT") {
              assert.equal(r.request().headers()["x-console-csrf"], "mock");
              const body = r.request().postDataJSON();
              pickerWrites.push({ resource, body });
              if (resource === "models") {
                const id =
                  body.id ||
                  "reg-" +
                    (registry.filter((x) => /^reg-\d+$/.test(x.id)).length + 1);
                registry = [
                  ...registry.filter((x) => x.id !== id),
                  { ...body, id },
                ];
                return r.fulfill({ json: { id, enabled: body.enabled } });
              }
              registryBindings = [
                ...registryBindings.filter(
                  (x) =>
                    !(
                      x.team_id === body.team_id &&
                      x.route_id === body.route_id &&
                      x.model === body.model
                    ),
                ),
                body,
              ];
              return r.fulfill({
                json: {
                  team_id: body.team_id,
                  route_id: body.route_id,
                  model: body.model,
                  enabled: body.enabled,
                },
              });
            }
            return r.fulfill({
              json: resource === "models" ? registry : registryBindings,
            });
          }
          if (["routes", "endpoints", "credentials"].includes(resource)) {
            if (r.request().method() === "PUT") {
              assert.equal(r.request().headers()["x-console-csrf"], "mock");
              const body = r.request().postDataJSON();
              channelWrites.push({ resource, body });
              channelSeq++;
              const id =
                (resource === "routes"
                  ? "route-new-"
                  : resource === "endpoints"
                    ? "ep-new-"
                    : "cred-new-") + channelSeq;
              if (resource === "routes") pickerRoutes.push({ ...body, id });
              else if (resource === "endpoints")
                pickerEndpoints.push({ ...body, id });
              else {
                const rawKey = String(body.key || "").trim();
                const hintPrefix = /^pk-/i.test(rawKey)
                  ? "pk-…"
                  : /^sk-/i.test(rawKey)
                    ? "sk-…"
                    : "…";
                pickerCredentials.push({
                  id,
                  endpoint_id: body.endpoint_id,
                  key_hint: hintPrefix + rawKey.slice(-4),
                  enabled: body.enabled,
                });
              }
              return r.fulfill({ json: { id } });
            }
            if (r.request().method() === "DELETE") {
              assert.equal(r.request().headers()["x-console-csrf"], "mock");
              const body = r.request().postDataJSON();
              if (resource === "credentials" && body.id === "cred-sf")
                return r.fulfill({
                  status: 409,
                  json: { error: "credential_in_use", routes: 1 },
                });
              if (resource === "credentials") {
                const i = pickerCredentials.findIndex((x) => x.id === body.id);
                if (i >= 0) pickerCredentials.splice(i, 1);
              }
              return r.fulfill({ status: 204, body: "" });
            }
            return r.fulfill({
              json:
                resource === "routes"
                  ? pickerRoutes
                  : resource === "endpoints"
                    ? pickerEndpoints
                    : pickerCredentials,
            });
          }
          if (resource === "grants")
            return r.fulfill({ json: pickerGrants });
        }
        if (u.pathname.match(/^\/api\/admin\/teams\/[^/]+\/codes$/)) {
          const req = r.request();
          if (req.method() === "POST") {
            assert.equal(req.headers()["x-console-csrf"], "mock");
            const body = req.postDataJSON();
            invitePosts.push(body);
            const seq = invitePosts.length;
            const code = "AGT-" + String(seq).padStart(4, "0");
            const row = {
              id: "issued-" + seq,
              team_id: u.pathname.split("/")[4],
              code_prefix: "mock" + seq,
              uses_count: 0,
              max_uses: body.max_uses ?? null,
              expires_at:
                body.expires_at ??
                (body.expires_in_hours != null
                  ? new Date(
                      Date.now() + body.expires_in_hours * 3600e3,
                    ).toISOString()
                  : null),
              note: body.note ?? "",
              revoked_at: null,
            };
            codes = [row, ...codes];
            return r.fulfill({ json: { ...row, code } });
          }
          return r.fulfill({ json: codes });
        }
        if (u.pathname === "/api/admin/publisher-tokens") {
          const req = r.request();
          if (req.method() === "POST") {
            assert.equal(req.headers()["x-console-csrf"], "mock");
            return r.fulfill({ json: { token: "pub_secret_token_123" } });
          }
        }
        if (u.pathname.startsWith("/api/")) {
          const key = u.pathname
            .replace(/^\/api\/(admin\/)?/, "")
            .split("/")[0];
          return r.fulfill({ json: fixtures[key] ?? [] });
        }
        const file = u.pathname.slice(1) || "index.html";
        if (!["index.html", "style.css", "app.js", "favicon.svg"].includes(file))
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
      // Official AgenTeam brand mark and favicon replace the old "A" square.
      assert.equal(
        await p.locator('link[rel="icon"]').getAttribute("href"),
        "/favicon.svg",
      );
      const faviconText = await p.evaluate(() =>
        fetch("/favicon.svg").then((r) => (r.ok ? r.text() : "")),
      );
      assert.ok(faviconText.includes('viewBox="0 0 32 32"'));
      assert.ok(faviconText.includes("#E3876A"));
      assert.ok(faviconText.includes("prefers-color-scheme: dark"));
      const loginMark = p.locator(".login-brand .brand-mark");
      assert.equal((await loginMark.innerText()).trim(), "");
      assert.equal(await loginMark.locator("svg.brand-mark-svg").count(), 1);
      assert.equal(
        await loginMark.locator("svg rect").first().getAttribute("fill"),
        "#E3876A",
      );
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
      const sidebarMark = p.locator(".rail-brand .brand-mark");
      assert.equal((await sidebarMark.innerText()).trim(), "");
      assert.equal(
        await sidebarMark.locator('svg[data-icon="AgenTeam"]').count(),
        1,
      );
      assert.equal(
        await sidebarMark.locator("svg rect").first().getAttribute("fill"),
        "#E3876A",
      );
      assert.equal(await sidebarMark.locator("rect.brand-eye").count(), 4);
      assert.equal(
        await sidebarMark
          .locator("rect.brand-eye")
          .first()
          .evaluate((e) => getComputedStyle(e).fill),
        colorScheme === "dark" ? "rgb(21, 24, 28)" : "rgb(255, 255, 255)",
      );
      const sidebarSvgBox = await sidebarMark.locator("svg").boundingBox();
      assert.ok(
        sidebarSvgBox.width >= 28 && sidebarSvgBox.height >= 28,
        "sidebar logo is not cropped or collapsed",
      );
      const brandEmblem = p.locator(".org-link .org-emblem.agenteam");
      assert.equal(await brandEmblem.count(), 1);
      assert.equal(
        await brandEmblem.locator('svg[data-icon="AgenTeam"] rect').first().getAttribute("fill"),
        "#E3876A",
      );
      const brandStyle = await brandEmblem.evaluate((e) => {
        const s = getComputedStyle(e);
        return {
          bg: s.backgroundColor,
          border: s.borderTopColor,
          shadow: s.boxShadow,
        };
      });
      assert.equal(brandStyle.bg, "rgba(0, 0, 0, 0)");
      assert.equal(brandStyle.border, "rgba(0, 0, 0, 0)");
      assert.equal(brandStyle.shadow, "none");
      await p.getByRole("button", { name: "新建组织", exact: true }).click();
      await p.locator("dialog[open]").waitFor();
      const presetTiles = p.locator("dialog[open] .preset-tile");
      assert.equal(await presetTiles.count(), 11);
      assert.equal(await presetTiles.first().getAttribute("title"), "AgenTeam");
      assert.equal(
        await presetTiles.first().locator("input").getAttribute("aria-label"),
        "AgenTeam",
      );
      assert.equal(await presetTiles.first().locator("input").isChecked(), true);
      assert.equal(
        await presetTiles.first().locator('svg[data-icon="AgenTeam"]').count(),
        1,
      );
      await p.keyboard.press("Escape");
      await p.locator("dialog[open]").waitFor({ state: "detached" });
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
      // Toasts are anchored to the bottom edge so they never cover tab labels.
      const toastStackBox = await p.locator(".toast-stack").boundingBox();
      const vpSize = p.viewportSize();
      check(
        toastStackBox.y > vpSize.height / 2,
        "toast stack anchored near bottom",
      );
      check(
        vpSize.height - (toastStackBox.y + toastStackBox.height) <= 40,
        "toast stack bottom inset",
      );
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
      picker = true;
      catalogHits = 0;
      pickerWrites.length = 0;
      await nav(7).click();
      await snap("nav7");
      assert.deepEqual(
        await p.locator(".picker-tabs .subtab-btn").allTextContents(),
        ["ZenMux", "OpenRouter", "硅基流动", "全局混合路由模板"],
      );
      assert.equal(await p.locator(".zx-vendor").count(), 3);
      const summaries = await p.locator(".zx-vendor-head").allInnerTexts();
      for (const vendor of ["Anthropic", "OpenAI", "其他"]) {
        assert.ok(
          summaries.some((x) => x.includes(vendor)),
          "vendor " + vendor,
        );
      }
      assert.equal(await p.locator(".zx-row").count(), 3);
      assert.ok(
        (await p.locator(".zx-status").innerText()).includes(
          "1 USD = 7.1235 CNY",
        ),
      );
      const routeSelect = p.locator(".zx-filters select").nth(1);
      assert.equal(await routeSelect.locator("option").count(), 2);
      assert.ok(
        (await routeSelect.locator("option").first().innerText()).includes(
          "zenmux",
        ),
      );
      const claude = p
        .locator(".zx-row")
        .filter({ hasText: "Claude Sonnet 4.5" });
      const claudeText = await claude.innerText();
      for (const part of ["$3 / $15", "≈ ¥21.37 / ¥106.85", "推理"])
        assert.ok(claudeText.includes(part), part);
      const search = p.locator(".zx-filters input[type=search]");
      await search.fill("rocket");
      assert.equal(await p.locator(".zx-row").count(), 1);
      assert.ok((await p.locator(".zx-vendor").first().innerText()).includes("Rocket 1"));
      await search.fill("deepseek");
      assert.equal(await p.locator(".zx-row").count(), 0);
      await search.fill("");
      assert.equal(await p.locator(".zx-row").count(), 3);
      await p.locator(".zx-only input").check();
      assert.equal(await p.locator(".zx-row").count(), 1);
      assert.ok((await p.locator(".zx-row").first().innerText()).includes("GPT-5"));
      await p.locator(".zx-only input").uncheck();
      assert.equal(await p.locator(".zx-row").count(), 3);
      const anthropicGroup = p
        .locator(".zx-vendor")
        .filter({ hasText: "Anthropic" });
      await anthropicGroup.locator("summary").click();
      assert.equal(await anthropicGroup.evaluate((d) => d.open), false);
      await anthropicGroup.locator("summary").click();
      assert.equal(await anthropicGroup.evaluate((d) => d.open), true);
      await claude.locator("input[type=checkbox]").check();
      await p.waitForFunction(
        () => !document.querySelector(".zx-row input:disabled"),
      );
      assert.equal(pickerWrites.length, 2);
      assert.deepEqual(pickerWrites[0], {
        resource: "models",
        body: {
          public_model_id: "anthropic/claude-sonnet-4.5",
          upstream_model_id: "anthropic/claude-sonnet-4.5",
          display_name: "Claude Sonnet 4.5",
          supports_thinking: true,
          group_key: "overseas_premium",
          context_window: 200000,
          max_output_tokens: 64000,
          cost_version: 1,
          billing_version: 1,
          currency: "USD",
          cost_rates: [3000000, 300000, 3750000, 15000000],
          billing_rates: [21370368, 2137037, 26712960, 106851840],
          enabled: true,
        },
      });
      assert.deepEqual(pickerWrites[1], {
        resource: "bindings",
        body: {
          team_id: "one",
          route_id: "route-z",
          model: "reg-1",
          group_key: "overseas_premium",
          enabled: true,
        },
      });
      assert.ok(await claude.locator("input[type=checkbox]").isChecked());
      const gpt = p.locator(".zx-row").filter({ hasText: "GPT-5" });
      await gpt.locator("input[type=checkbox]").uncheck();
      await p.waitForFunction(
        () => !document.querySelector(".zx-row input:disabled"),
      );
      assert.deepEqual(pickerWrites[2], {
        resource: "bindings",
        body: {
          team_id: "one",
          route_id: "route-z",
          model: "reg-existing",
          group_key: "overseas_premium",
          enabled: false,
        },
      });
      assert.ok(
        registry.some((m) => m.id === "reg-existing" && m.enabled === true),
      );
      assert.ok(!(await gpt.locator("input[type=checkbox]").isChecked()));
      await gpt.locator("input[type=checkbox]").check();
      await p.waitForFunction(
        () => !document.querySelector(".zx-row input:disabled"),
      );
      assert.equal(pickerWrites.length, 4);
      assert.equal(pickerWrites[3].resource, "bindings");
      assert.equal(pickerWrites[3].body.enabled, true);
      assert.equal(pickerWrites[3].body.model, "reg-existing");
      await button("刷新目录").click();
      await p.getByText("模型目录已刷新", { exact: true }).waitFor();
      assert.equal(catalogHits, 1);
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      // New org without a route grant: banner explains the state, and a
      // single model check opens the grant + binding atomically.
      const orgSel = p.locator(".zx-filters select").first();
      await orgSel.selectOption({ label: "新建组织 A" });
      await p.locator(".zx-section").getByText("该组织尚未接入此线路", { exact: true }).waitFor();
      await snap("neworg");
      await gpt.locator("input[type=checkbox]").check();
      await p.waitForFunction(
        () => !document.querySelector(".zx-row input:disabled"),
      );
      assert.equal(pickerWrites.length, 4);
      assert.equal(pickerPosts.length, 1);
      assert.deepEqual(pickerPosts[0], {
        team: "new-a",
        body: {
          route_id: "route-z",
          model_ids: ["reg-existing"],
          bind_all_enabled_models: false,
        },
      });
      assert.ok(await gpt.locator("input[type=checkbox]").isChecked());
      await p
        .locator(".zx-section")
        .getByText("该组织尚未接入此线路", { exact: true })
        .waitFor({ state: "hidden" });
      // Banner button on another fresh org binds every enabled model at once.
      await orgSel.selectOption({ label: "新建组织 B" });
      await p.locator(".zx-section").getByText("该组织尚未接入此线路", { exact: true }).waitFor();
      await p
        .locator(".zx-section")
        .getByRole("button", { name: "一键接入并绑定全部已启用模型" })
        .click();
      await p
        .getByText("已接入线路并绑定 2 个模型", { exact: true })
        .waitFor();
      assert.equal(pickerPosts.length, 2);
      assert.deepEqual(pickerPosts[1], {
        team: "new-b",
        body: { route_id: "route-z", bind_all_enabled_models: true },
      });
      assert.equal(
        await p.locator(".zx-section").getByText("该组织尚未接入此线路", { exact: true }).count(),
        0,
      );
      assert.ok(await gpt.locator("input[type=checkbox]").isChecked());
      assert.ok(await claude.locator("input[type=checkbox]").isChecked());
      assert.equal(await p.locator(".zx-row input:checked").count(), 2);
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      // Teams table entry: one-click upstream dialog with subset selection.
      await nav(0).click();
      const orgFilterSel = p.locator("main select").first();
      await orgFilterSel.selectOption("0");
      const freshCRow = p.locator("tbody tr").filter({ hasText: "新建组织 C" });
      await freshCRow.waitFor();
      await freshCRow.getByRole("button", { name: "一键接入上游" }).click();
      const bindDlg = p.locator("dialog[open]");
      await bindDlg.waitFor();
      assert.ok(
        (await bindDlg.locator("select option").first().innerText()).includes(
          "zenmux · overseas_premium · 2 个模型",
        ),
      );
      const bindAllBox = bindDlg
        .locator("label")
        .filter({ hasText: "绑定该线路全部已启用模型" })
        .locator("input");
      assert.ok(await bindAllBox.isChecked());
      assert.match(await bindDlg.innerText(), /将绑定 2 个已启用模型/);
      await snap("bind-dialog");
      await bindAllBox.uncheck();
      const claudePick = bindDlg
        .locator("label")
        .filter({ hasText: "Claude Sonnet 4.5" });
      await claudePick.locator("input").check();
      await bindDlg.getByRole("button", { name: "确认绑定" }).click();
      await bindDlg.waitFor({ state: "hidden" });
      await p
        .getByText("已接入 zenmux · overseas_premium，绑定 1 个模型", {
          exact: true,
        })
        .waitFor();
      assert.equal(pickerPosts.length, 3);
      assert.deepEqual(pickerPosts[2], {
        team: "new-c",
        body: {
          route_id: "route-z",
          model_ids: ["reg-1"],
          bind_all_enabled_models: false,
        },
      });
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      // Global hybrid routing template card.
      await nav(7).click();
      await p
        .getByRole("tab", { name: "全局混合路由模板", exact: true })
        .click();
      await snap("nav7-hybrid");
      const ht = p.locator(".ht-section");
      await ht.getByText("全局混合路由模板", { exact: true }).waitFor();
      assert.equal(await ht.locator("select").count(), 4);
      assert.equal(await ht.locator("select").nth(0).inputValue(), "route-z");
      assert.equal(await ht.locator("select").nth(1).inputValue(), "");
      assert.equal(await ht.locator("select").nth(2).inputValue(), "route-sf");
      assert.equal(await ht.locator("select").nth(3).inputValue(), "strict_single");
      const primaryOpts = await ht
        .locator("select")
        .nth(0)
        .locator("option")
        .allTextContents();
      assert.equal(primaryOpts.length, 4);
      assert.ok(primaryOpts.some((x) => x.includes("openrouter")));
      // Two independent pool columns, checkbox aligned with its label text,
      // and the footer note has breathing room below the pools.
      const poolEls = ht.locator(".ht-pool");
      assert.equal(await poolEls.count(), 2);
      assert.deepEqual(
        await poolEls.locator("strong").allTextContents(),
        ["海外模型池", "国内模型池"],
      );
      const overseasPoolBox = await poolEls.nth(0).boundingBox();
      const domesticPoolBox = await poolEls.nth(1).boundingBox();
      assert.ok(
        domesticPoolBox.x >= overseasPoolBox.x + overseasPoolBox.width,
        "overseas and domestic pools sit side by side",
      );
      assert.ok(
        Math.abs(domesticPoolBox.y - overseasPoolBox.y) < 2,
        "pool columns share a top edge",
      );
      const domesticPool = poolEls.nth(1);
      const domesticDeepSeek = domesticPool
        .locator("label")
        .filter({ hasText: "DeepSeek V3.2" });
      await domesticDeepSeek.waitFor();
      assert.ok(await domesticDeepSeek.locator("input").isChecked());
      const checkAlign = await domesticDeepSeek.evaluate((l) => {
        const cb = l.querySelector("input").getBoundingClientRect();
        const textNode = [...l.childNodes].find(
          (n) => n.nodeType === 3 && n.textContent.trim(),
        );
        const range = document.createRange();
        range.selectNodeContents(textNode);
        const t = range.getBoundingClientRect();
        const r = l.getBoundingClientRect();
        return {
          cb: { l: cb.left, t: cb.top, r: cb.right, b: cb.bottom, w: cb.width },
          t: { l: t.left, t: t.top, r: t.right, b: t.bottom },
          l: { l: r.left, t: r.top, r: r.right, b: r.bottom },
        };
      });
      assert.ok(checkAlign.cb.w >= 14, "checkbox hit area");
      assert.ok(
        checkAlign.cb.l >= checkAlign.l.l &&
          checkAlign.cb.t >= checkAlign.l.t &&
          checkAlign.cb.b <= checkAlign.l.b,
        "checkbox stays inside its row",
      );
      assert.ok(
        checkAlign.t.l >= checkAlign.cb.r,
        "label text sits beside the checkbox",
      );
      assert.ok(
        Math.abs(checkAlign.t.t - checkAlign.cb.t) <= 8,
        "checkbox top aligns with text",
      );
      assert.ok(
        checkAlign.t.r <= checkAlign.l.r && checkAlign.t.b <= checkAlign.l.b,
        "label text stays inside its row",
      );
      assert.ok(
        !(await domesticPool.innerText()).includes("¥0.00"),
        "domestic pool has no fake zero prices",
      );
      // Toggling the domestic pool checkbox updates the saved template state.
      await domesticDeepSeek.locator("input").uncheck();
      assert.equal(await domesticDeepSeek.locator("input").isChecked(), false);
      await domesticDeepSeek.locator("input").check();
      assert.equal(await domesticDeepSeek.locator("input").isChecked(), true);
      await ht.locator("select").nth(1).selectOption("route-or");
      await ht
        .locator(".ht-pool")
        .nth(0)
        .locator("label")
        .filter({ hasText: "Claude Opus 4.6" })
        .waitFor();
      assert.ok(await domesticDeepSeek.locator("input").isChecked());
      const overseasClaude = ht
        .locator(".ht-pool")
        .nth(0)
        .locator("label")
        .filter({ hasText: "Claude Opus 4.6" });
      await overseasClaude.locator("input").check();
      assert.ok(await overseasClaude.locator("input").isChecked());
      const overseasLabels = ht.locator(".ht-pool").nth(0).locator("label");
      assert.equal(await overseasLabels.count(), 3);
      const overseasBoxes = [];
      for (let i = 0; i < 3; i++)
        overseasBoxes.push(await overseasLabels.nth(i).boundingBox());
      for (let i = 0; i < overseasBoxes.length; i++)
        for (let j = i + 1; j < overseasBoxes.length; j++) {
          const a = overseasBoxes[i],
            b = overseasBoxes[j];
          assert.ok(
            !(
              a.x < b.x + b.width - 1 &&
              b.x < a.x + a.width - 1 &&
              a.y < b.y + b.height - 1 &&
              b.y < a.y + a.height - 1
            ),
            "overseas pool rows do not overlap",
          );
        }
      for (const box of overseasBoxes) {
        assert.ok(
          box.x >= overseasPoolBox.x - 1 &&
            box.x + box.width <=
              overseasPoolBox.x + overseasPoolBox.width + 1,
          "overseas pool rows stay inside the left column",
        );
      }
      const htNote = ht.locator(".ht-note");
      assert.equal(
        await htNote.innerText(),
        "保存后可在组织详情或新建组织时一键应用",
      );
      const poolsBox = await ht.locator(".ht-pools").boundingBox();
      const noteBox = await htNote.boundingBox();
      assert.ok(
        noteBox.y >= poolsBox.y + poolsBox.height + 8,
        "template note has breathing room below the pools",
      );
      assert.ok(
        noteBox.x >= poolsBox.x - 1 &&
          noteBox.x + noteBox.width <= poolsBox.x + poolsBox.width + 1,
        "template note stays inside the card",
      );
      await ht.locator("select").nth(3).selectOption("failover_to_backup");
      await button("保存全局模板").click();
      await p.getByText("全局混合路由模板已保存", { exact: true }).waitFor();
      assert.deepEqual(templateWrites.at(-1), {
        overseas_route_id: "route-z",
        overseas_backup_route_id: "route-or",
        domestic_route_id: "route-sf",
        failover_mode: "failover_to_backup",
        overseas_model_ids: ["anthropic/claude-opus-4.6"],
        domestic_model_ids: ["deepseek-v3.2"],
      });
      // Saved pools come back from GET after sub-tab and full page switches.
      const assertTemplateRestored = async (label) => {
        const cur = p.locator(".ht-section");
        await cur.locator(".ht-pools").waitFor();
        const selects = cur.locator("select");
        assert.equal(await selects.nth(0).inputValue(), "route-z", label + " overseas");
        assert.equal(await selects.nth(1).inputValue(), "route-or", label + " backup");
        assert.equal(await selects.nth(2).inputValue(), "route-sf", label + " domestic");
        assert.equal(
          await selects.nth(3).inputValue(),
          "failover_to_backup",
          label + " mode",
        );
        const checkedOverseas = await cur
          .locator(".ht-pool")
          .nth(0)
          .locator("label")
          .evaluateAll((els) =>
            els
              .filter((l) => l.querySelector("input").checked)
              .map((l) => l.textContent),
          );
        assert.equal(checkedOverseas.length, 1, label + " overseas checked count");
        assert.ok(
          checkedOverseas[0].includes("Claude Opus 4.6"),
          label + " overseas model restored",
        );
        const checkedDomestic = await cur
          .locator(".ht-pool")
          .nth(1)
          .locator("label")
          .evaluateAll((els) =>
            els
              .filter((l) => l.querySelector("input").checked)
              .map((l) => l.textContent),
          );
        assert.equal(checkedDomestic.length, 1, label + " domestic checked count");
        assert.ok(
          checkedDomestic[0].includes("DeepSeek V3.2"),
          label + " domestic model restored",
        );
      };
      await p.getByRole("tab", { name: "ZenMux", exact: true }).click();
      await p.getByRole("tab", { name: "全局混合路由模板", exact: true }).click();
      await assertTemplateRestored("subtab");
      await snap("nav7-hybrid-restored");
      await nav(0).click();
      await p.locator(".org-link").first().waitFor();
      await nav(7).click();
      await p.getByRole("tab", { name: "全局混合路由模板", exact: true }).click();
      await assertTemplateRestored("page");
      // SiliconFlow official catalog picker with CNY one-click import,
      // inline pricing drawer, custom model addition, and route-scoped refresh.
      await p
        .getByRole("tab", { name: "硅基流动", exact: true })
        .click();
      await snap("nav7-siliconflow");
      const sf = p.locator(".sf-section");
      await sf.getByText("硅基流动官方模型目录", { exact: true }).waitFor();
      const sfStatusText = await sf.locator(".sf-status").innerText();
      assert.ok(sfStatusText.includes("实时目录（共 7 个模型）"), sfStatusText);
      assert.ok(sfStatusText.includes("https://api.siliconflow.cn"), sfStatusText);
      assert.equal(sfCatalogRouteIds.at(-1), "route-sf");
      // P1-1: non-SiliconFlow routes (e.g. route-dom on anthropic) must NOT appear in the SF route selector.
      const sfRouteOptionValues = await sf
        .locator(".sf-route option")
        .evaluateAll((opts) => opts.map((o) => o.value));
      assert.deepEqual(sfRouteOptionValues, ["route-sf", "route-sf-2"]);
      assert.equal(await sf.locator(".sf-vendor").count(), 5);
      assert.equal(await sf.locator(".sf-row").count(), 7);
      // Non-chat models (OCR, embeddings, rerankers, speech, image/video) are
      // filtered out of the chat catalog.
      assert.equal(
        await sf.locator(".sf-row").filter({ hasText: /ocr/i }).count(),
        0,
      );
      const allSfText = (await sf.locator(".sf-row").allInnerTexts()).join(
        "\n",
      );
      assert.ok(!allSfText.includes("¥0.00"), "no fake zero price");
      assert.ok(!/上下文 0\b/.test(allSfText), "no fake zero context");
      assert.ok(!/输出 0\b/.test(allSfText), "no fake zero output");
      // Pro and standard DeepSeek-V3.2 are distinct rows, ids, and badges.
      const proDs = sf
        .locator(".sf-row")
        .filter({ hasText: "上游 Pro/deepseek-ai/DeepSeek-V3.2" });
      const stdDs = sf
        .locator(".sf-row")
        .filter({ hasText: "上游 deepseek-ai/DeepSeek-V3.2" });
      assert.equal(await proDs.count(), 1);
      assert.equal(await stdDs.count(), 1);
      assert.equal(await proDs.locator(".sf-pro").innerText(), "Pro");
      assert.equal(await stdDs.locator(".sf-pro").count(), 0);
      assert.equal(await proDs.locator(".sf-id").innerText(), "pro-deepseek-v3.2");
      assert.equal(await stdDs.locator(".sf-id").innerText(), "deepseek-v3.2");
      for (const row of [proDs, stdDs]) {
        const text = await row.innerText();
        for (const part of ["¥4.00 / ¥6.00", "CNY · 百万 Token"])
          assert.ok(text.includes(part), part);
      }
      // 1) Unknown-pricing model: clicking opens inline pricing drawer instead of hard-failing.
      const unknownRow = sf
        .locator(".sf-row.sf-row-unknown")
        .filter({ hasText: "Future Mystery 9B" });
      assert.equal(await unknownRow.count(), 1);
      const unknownText = await unknownRow.innerText();
      for (const part of [
        "Future Mystery 9B",
        "future-mystery-9b",
        "待填定价",
        "勾选就地填价",
        "上下文 —",
        "输出 —",
      ])
        assert.ok(unknownText.includes(part), part);
      const writesBeforeUnknown = pickerWrites.length;
      await unknownRow.locator("input").click();
      const drawerEl = p.locator("dialog[open]");
      await drawerEl.getByRole("heading", { name: "填价并启用模型" }).waitFor();
      await snap("nav7-sf-inline-price-drawer");
      // Submitting all-zero without checking "确认免费模型 ¥0" is blocked inside drawer output.
      await drawerEl.getByRole("button", { name: "填价并启用" }).click();
      await drawerEl
        .locator("output")
        .getByText("请填写至少一项单价，或勾选「确认免费模型 ¥0」")
        .waitFor();
      assert.equal(pickerWrites.length, writesBeforeUnknown);
      // Fill real CNY rates and confirm -> registers, binds, and immediately shows real price.
      const priceInputs = drawerEl.locator(".price-grid-4 input");
      await priceInputs.nth(0).fill("2.5");
      await priceInputs.nth(3).fill("10");
      await drawerEl.getByRole("button", { name: "填价并启用" }).click();
      await drawerEl.waitFor({ state: "detached" });
      const mysteryRowAfter = sf
        .locator(".sf-row")
        .filter({ hasText: "Future Mystery 9B" });
      await mysteryRowAfter.locator("input:checked").waitFor();
      const mysteryAfterText = await mysteryRowAfter.innerText();
      assert.ok(mysteryAfterText.includes("¥2.50 / ¥10.00"), mysteryAfterText);
      assert.ok(!mysteryAfterText.includes("待填定价"), mysteryAfterText);
      // 2) Unknown-pricing free model: explicit "确认免费模型 ¥0" enables with zero rates.
      const freeRow = sf
        .locator(".sf-row.sf-row-unknown")
        .filter({ hasText: "Free Community 7B" });
      await freeRow.locator("input").click();
      await drawerEl.getByRole("heading", { name: "填价并启用模型" }).waitFor();
      await drawerEl.getByLabel("确认免费模型 ¥0").check();
      await drawerEl.getByRole("button", { name: "填价并启用" }).click();
      await drawerEl.waitFor({ state: "detached" });
      const freeRowAfter = sf
        .locator(".sf-row")
        .filter({ hasText: "Free Community 7B" });
      await freeRowAfter.locator("input:checked").waitFor();
      assert.ok((await freeRowAfter.innerText()).includes("免费"));
      const freeReg = registry.find((x) => x.public_model_id === "free-community-7b");
      assert.ok(freeReg);
      assert.deepEqual(freeReg.cost_rates, [0, 0, 0, 0]);
      // 3) "+ 手动添加模型" custom model drawer -> auto-derives ids, saves, binds, and shows in 模型目录与定价.
      await sf.getByRole("button", { name: "手动添加模型" }).click();
      await drawerEl.getByRole("heading", { name: "手动添加硅基流动模型" }).waitFor();
      await drawerEl.getByLabel("上游模型 ID").fill("Pro/deepseek-ai/DeepSeek-V4-Custom");
      assert.equal(
        await drawerEl.getByLabel("公开模型 ID").inputValue(),
        "pro-deepseek-v4-custom",
      );
      assert.equal(
        await drawerEl.getByLabel("显示名称").inputValue(),
        "DeepSeek-V4-Custom",
      );
      assert.equal(await drawerEl.getByLabel("支持推理").isChecked(), true);
      const customPriceInputs = drawerEl.locator(".price-grid-4 input");
      await customPriceInputs.nth(0).fill("8");
      await customPriceInputs.nth(3).fill("24");
      await snap("nav7-sf-custom-add-drawer");
      await drawerEl.getByRole("button", { name: "添加并启用" }).click();
      await drawerEl.waitFor({ state: "detached" });
      const customRow = sf
        .locator(".sf-row")
        .filter({ hasText: "pro-deepseek-v4-custom" });
      await customRow.locator("input:checked").waitFor();
      assert.ok((await customRow.innerText()).includes("¥8.00 / ¥24.00"));
      // Verify custom model appears immediately under 模型目录与定价 -> siliconflow and preset drawer shows clear context.
      await nav(2).click();
      const sfCatalogCard = p
        .locator(".upstream-card")
        .filter({ hasText: "siliconflow" })
        .first();
      await sfCatalogCard.getByText("pro-deepseek-v4-custom").waitFor();
      await snap("nav2-models-sf-added");
      await sfCatalogCard.getByRole("button", { name: "在此上游新增模型" }).click();
      await drawerEl.getByText(/目标上游：siliconflow/).waitFor();
      await drawerEl.getByRole("button", { name: "关闭" }).click();
      await drawerEl.waitFor({ state: "detached" });
      await nav(7).click();
      await p.getByRole("tab", { name: "硅基流动", exact: true }).click();
      await sf.getByText("硅基流动官方模型目录", { exact: true }).waitFor();
      // P1-2: manually added custom model MUST remain visible & enabled after leaving and returning to the tab.
      const customAfterReturn = sf
        .locator(".sf-row")
        .filter({ hasText: "pro-deepseek-v4-custom" });
      await customAfterReturn.locator("input:checked").waitFor();
      assert.ok((await customAfterReturn.innerText()).includes("¥8.00 / ¥24.00"));
      assert.ok(
        (await sf.locator(".sf-status").innerText()).includes("实时目录（共 8 个模型）"),
      );
      const qwen = sf.locator(".sf-row").filter({ hasText: "Qwen3 235B A22B" });
      const qwenText = await qwen.innerText();
      for (const part of [
        "qwen3-235b-a22b-instruct-2507",
        "上游 Qwen/Qwen3-235B-A22B-Instruct-2507",
        "¥2.50 / ¥10.00",
        "CNY · 百万 Token",
      ])
        assert.ok(qwenText.includes(part), part);
      assert.ok(!qwenText.includes("上下文 0"));
      assert.equal(await sf.locator(".sf-vendor").nth(1).locator("summary").innerText().then((x) => x.includes("通义千问 Qwen")), true);
      await qwen.locator("input").check();
      await p.waitForFunction(() => !document.querySelector(".sf-row input:disabled"));
      const qwenModelWrite = pickerWrites.findLast((w) => w.resource === "models");
      assert.deepEqual(qwenModelWrite, {
        resource: "models",
        body: {
          public_model_id: "qwen3-235b-a22b-instruct-2507",
          upstream_model_id: "Qwen/Qwen3-235B-A22B-Instruct-2507",
          display_name: "Qwen3 235B A22B",
          supports_thinking: true,
          group_key: "siliconflow",
          context_window: 262144,
          max_output_tokens: 8192,
          cost_version: 1,
          billing_version: 1,
          currency: "CNY",
          cost_rates: [2500000, 0, 0, 10000000],
          billing_rates: [2500000, 0, 0, 10000000],
          enabled: true,
        },
      });
      assert.ok(await qwen.locator("input").isChecked());
      const postsAfterQwen = pickerPosts.length;
      // Enabling the Pro and standard variants registers separate models and
      // binds each without overwriting the other.
      await proDs.locator("input").check();
      await p.waitForFunction(() => !document.querySelector(".sf-row input:disabled"));
      const proReg = registry.find((m) => m.public_model_id === "pro-deepseek-v3.2");
      assert.ok(proReg);
      assert.equal(proReg.upstream_model_id, "Pro/deepseek-ai/DeepSeek-V3.2");
      assert.equal(proReg.display_name, "DeepSeek V3.2 · Pro");
      assert.deepEqual(pickerWrites.at(-1), {
        resource: "bindings",
        body: {
          team_id: "one",
          route_id: "route-sf",
          model: proReg.id,
          group_key: "siliconflow",
          enabled: true,
        },
      });
      assert.equal(pickerPosts.length, postsAfterQwen);
      const postsAfterPro = pickerPosts.length;
      await stdDs.locator("input").check();
      await p.waitForFunction(() => !document.querySelector(".sf-row input:disabled"));
      assert.deepEqual(pickerWrites.at(-1), {
        resource: "bindings",
        body: {
          team_id: "one",
          route_id: "route-sf",
          model: "reg-sf",
          group_key: "siliconflow",
          enabled: true,
        },
      });
      assert.ok(await proDs.locator("input").isChecked());
      assert.ok(await stdDs.locator("input").isChecked());
      assert.equal(pickerPosts.length, postsAfterPro);
      assert.notEqual(proReg.public_model_id, "deepseek-v3.2");
      await sf.locator(".sf-filters input[type=search]").fill("qwen");
      assert.equal(await sf.locator(".sf-row").count(), 1);
      await sf.locator(".sf-filters input[type=search]").fill("");
      await sf.locator(".sf-only input").check();
      assert.equal(await sf.locator(".sf-row").count(), 6);
      await sf.locator(".sf-only input").uncheck();
      assert.equal(await sf.locator(".sf-row").count(), 8);
      // 4) Switching between SiliconFlow routes triggers route-scoped live refresh (`?route_id=...`)
      // and keeps manually added custom models visible after switching back.
      const hitsBeforeRouteSwitch = sfCatalogHits;
      await sf.locator(".sf-route").selectOption("route-sf-2");
      await p.waitForFunction(() => !document.querySelector(".sf-status .tag")?.textContent?.includes("加载中"));
      assert.ok(sfCatalogHits > hitsBeforeRouteSwitch);
      assert.equal(sfCatalogRouteIds.at(-1), "route-sf-2");
      await sf.locator(".sf-route").selectOption("route-sf");
      await p.waitForFunction(() => !document.querySelector(".sf-status .tag")?.textContent?.includes("加载中"));
      assert.equal(sfCatalogRouteIds.at(-1), "route-sf");
      assert.equal(
        await sf.locator(".sf-row").filter({ hasText: "pro-deepseek-v4-custom" }).locator("input:checked").count(),
        1,
      );
      // Refreshing the live directory and the built-in fallback keep real
      // prices, preserve custom models, and expose clear diagnostics without leaking secrets.
      const hitsBeforeRefresh = sfCatalogHits;
      await button("刷新硅基流动目录").click();
      const refreshToast = p.locator(".toast-success", {
        hasText: "硅基流动目录已刷新（共 8 个模型）",
      });
      await refreshToast.waitFor();
      assert.ok(sfCatalogHits > hitsBeforeRefresh);
      assert.equal(
        await sf.locator(".sf-row").filter({ hasText: "pro-deepseek-v4-custom" }).locator("input:checked").count(),
        1,
      );
      const refreshTabsBox = await p.locator(".picker-tabs").boundingBox();
      const refreshToastBox = await refreshToast.boundingBox();
      assert.ok(
        refreshToastBox.y >= refreshTabsBox.y + refreshTabsBox.height,
        "refresh toast does not cover picker tabs",
      );
      await refreshToast.locator(".toast-close").click();
      await refreshToast.waitFor({ state: "detached" });
      sfCatalogMode = "fallback";
      await button("刷新硅基流动目录").click();
      await sf
        .locator(".sf-status")
        .getByText("兜底目录（共 6 个模型）", { exact: true })
        .waitFor();
      assert.equal(await sf.locator(".sf-row").count(), 6);
      assert.equal(
        await sf.locator(".sf-row").filter({ hasText: "pro-deepseek-v4-custom" }).locator("input:checked").count(),
        1,
      );
      const fallbackRowsText = (
        await sf.locator(".sf-row").allInnerTexts()
      ).join("\n");
      assert.ok(!fallbackRowsText.includes("¥0.00"));
      assert.ok(fallbackRowsText.includes("¥4.00 / ¥6.00"));
      await sf
        .getByText(/HTTP 401.*当前显示内置兜底目录/)
        .waitFor();
      assert.ok(!(await sf.locator(".sf-status").innerText()).includes("sk-"));
      await snap("nav7-sf-fallback-diagnostic");
      await p.locator(".toast").first().waitFor({ state: "hidden", timeout: 6000 });
      sfCatalogMode = "live";
      // OpenRouter official catalog picker with USD + live CNY one-click import.
      await p
        .getByRole("tab", { name: "OpenRouter", exact: true })
        .click();
      await snap("nav7-openrouter");
      const or = p.locator(".or-section");
      await or.getByText("OpenRouter 官方模型目录", { exact: true }).waitFor();
      assert.ok((await or.locator(".or-status").innerText()).includes("1 USD = 7.1235 CNY"));
      assert.equal(await or.locator(".or-vendor").count(), 5);
      assert.equal(await or.locator(".or-row").count(), 5);
      const opus = or.locator(".or-row").filter({ hasText: "Claude Opus 4.6" });
      const opusText = await opus.innerText();
      for (const part of [
        "anthropic/claude-opus-4.6",
        "$15 / $75",
        "≈ ¥106.85 / ¥534.26",
        "推理",
        "视觉",
      ])
        assert.ok(opusText.includes(part), part);
      const orSearch = or.locator(".or-filters input[type=search]");
      await orSearch.fill("llama");
      assert.equal(await or.locator(".or-row").count(), 1);
      await orSearch.fill("");
      assert.equal(await or.locator(".or-row").count(), 5);
      await or.locator(".or-only input").check();
      assert.equal(await or.locator(".or-row").count(), 0);
      await or.locator(".or-only input").uncheck();
      assert.equal(await or.locator(".or-row").count(), 5);
      const llama = or.locator(".or-row").filter({ hasText: "Llama 4 Maverick" });
      await llama.locator("input[type=checkbox]").check();
      await p.waitForFunction(
        () => !document.querySelector(".or-row input:disabled"),
      );
      assert.deepEqual(pickerWrites.at(-1), {
        resource: "models",
        body: {
          public_model_id: "meta-llama/llama-4-maverick",
          upstream_model_id: "meta-llama/llama-4-maverick",
          display_name: "Llama 4 Maverick",
          supports_thinking: false,
          group_key: "openrouter",
          context_window: 1048576,
          max_output_tokens: 16384,
          cost_version: 1,
          billing_version: 1,
          currency: "USD",
          cost_rates: [1000000, 0, 0, 5000000],
          billing_rates: [7123456, 0, 0, 35617280],
          enabled: true,
        },
      });
      const llamaReg = registry.find(
        (m) => m.public_model_id === "meta-llama/llama-4-maverick",
      );
      assert.ok(llamaReg);
      assert.deepEqual(pickerPosts.at(-1), {
        team: "one",
        body: {
          route_id: "route-or",
          model_ids: [llamaReg.id],
          bind_all_enabled_models: false,
        },
      });
      assert.ok(await llama.locator("input[type=checkbox]").isChecked());
      await llama.locator("input[type=checkbox]").uncheck();
      await p.waitForFunction(
        () => !document.querySelector(".or-row input:disabled"),
      );
      assert.deepEqual(pickerWrites.at(-1), {
        resource: "bindings",
        body: {
          team_id: "one",
          route_id: "route-or",
          model: llamaReg.id,
          group_key: "openrouter",
          enabled: false,
        },
      });
      await button("刷新 OpenRouter 目录").click();
      await p.getByText("OpenRouter 模型目录已刷新", { exact: true }).waitFor();
      assert.equal(orCatalogHits, 1);
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      // Organization reasoning-effort policy and one-click hybrid apply.
      await nav(0).click();
      await p.locator(".org-link").first().click();
      const policyTitle = p.getByText("思考强度管控", { exact: true });
      await policyTitle.waitFor();
      await snap("org-policy");
      const allowedLabels = ["Low", "Medium", "High", "XHigh", "Max"];
      const policyCard = () =>
        p.locator(".card").filter({ hasText: "思考强度管控" });
      const policyBox = (level) =>
        policyCard()
          .locator(".effort-pills > label")
          .nth(allowedLabels.indexOf(level))
          .locator("input");
      const policyBadge = policyCard().locator(".badge-warn");
      const discardBtn = policyCard().getByRole("button", {
        name: "放弃更改",
        exact: true,
      });
      const hideBox = policyCard()
        .locator("label")
        .filter({ hasText: "对组织内用户隐藏思考强度" })
        .locator("input");
      assert.equal(await hideBox.isChecked(), false);
      const pills = policyCard().locator(".effort-pills > label");
      assert.equal(await pills.count(), 5);
      assert.deepEqual(await pills.allTextContents(), allowedLabels);
      // Compact flex-wrap pill row: five levels on one line, tightly packed,
      // with clear vertical spacing above the fields.
      const pillLayout = await policyCard()
        .locator(".effort-pills")
        .evaluate((row) => {
          const s = getComputedStyle(row);
          return {
            display: s.display,
            wrap: s.flexWrap,
            labels: [...row.children].map((l) => {
              const r = l.getBoundingClientRect();
              return { x: r.x, y: r.y, right: r.right, width: r.width };
            }),
          };
        });
      assert.equal(pillLayout.display, "flex");
      assert.equal(pillLayout.wrap, "wrap");
      for (const box of pillLayout.labels) {
        assert.ok(
          Math.abs(box.y - pillLayout.labels[0].y) <= 1,
          "effort pills share one row",
        );
        assert.ok(box.width <= 104, "effort pill stays compact: " + box.width);
      }
      for (let i = 1; i < pillLayout.labels.length; i++) {
        const a = pillLayout.labels[i - 1],
          b = pillLayout.labels[i];
        assert.ok(
          b.x >= a.right + 4 && b.x - a.right <= 14,
          "tight even pill gap",
        );
      }
      const pillsBox = await policyCard().locator(".effort-pills").boundingBox();
      const firstPolicyField = await policyCard()
        .locator(".policy-fields .form-field")
        .first()
        .boundingBox();
      assert.ok(
        firstPolicyField.y - (pillsBox.y + pillsBox.height) >= 28,
        "effort pills have clear vertical spacing above the fields",
      );
      for (const level of allowedLabels)
        assert.equal(await policyBox(level).count(), 1, level);
      const defaultSel = policyCard().locator("select").first();
      assert.deepEqual(await defaultSel.locator("option").allTextContents(), [
        "跟随模型默认",
        ...allowedLabels,
      ]);
      const seg = policyCard().locator(".seg-control button");
      assert.deepEqual(await seg.allTextContents(), [
        "严格单线隔离（不切换备用）",
        "主备自动切换（主线路故障切备用）",
      ]);
      assert.equal(await policyBadge.isVisible(), false);
      assert.equal(await discardBtn.isVisible(), false);
      // Unsaved selections are flagged immediately and survive tab switches.
      await policyBox("Low").check();
      await policyBox("Medium").check();
      await policyBadge.waitFor();
      assert.equal(await policyBadge.innerText(), "有未保存更改");
      assert.equal(await discardBtn.isVisible(), true);
      assert.equal(policyWrites.length, 0, "no implicit save");
      await snap("org-policy-unsaved");
      await p
        .locator(".subtab-btn")
        .filter({ hasText: "路由与模型授权" })
        .click();
      await policyTitle.waitFor({ state: "detached" });
      await p.locator(".subtab-btn").filter({ hasText: "概览与图标" }).click();
      await policyTitle.waitFor();
      assert.equal(await policyBox("Low").isChecked(), true);
      assert.equal(await policyBox("Medium").isChecked(), true);
      assert.equal(await policyBadge.isVisible(), true);
      assert.equal(await discardBtn.isVisible(), true);
      assert.equal(policyWrites.length, 0);
      // Discarding clears the draft back to the server state.
      await discardBtn.click();
      await p.waitForFunction(() => {
        const card = [...document.querySelectorAll(".card")].find((c) =>
          c.textContent.includes("思考强度管控"),
        );
        const low =
          card &&
          [...card.querySelectorAll(".effort-pills label")].find(
            (l) => l.textContent.trim() === "Low",
          );
        const badge = card && card.querySelector(".badge-warn");
        return (
          low && !low.querySelector("input").checked && badge && badge.hidden
        );
      });
      assert.equal(await policyBox("Low").isChecked(), false);
      assert.equal(await policyBox("Medium").isChecked(), false);
      assert.equal(await policyBadge.isVisible(), false);
      await hideBox.check();
      await policyBox("Low").check();
      await policyBox("Medium").check();
      await defaultSel.selectOption("medium");
      await seg.nth(1).click();
      assert.equal(await policyBadge.isVisible(), true);
      await button("保存策略").click();
      await p.getByText("思考强度与切换策略已保存", { exact: true }).waitFor();
      assert.deepEqual(policyWrites.at(-1), {
        hide_reasoning_effort: true,
        allowed_reasoning_efforts: ["low", "medium"],
        default_reasoning_effort: "medium",
        hybrid_failover_mode: "failover_to_backup",
      });
      assert.equal(await policyBadge.isVisible(), false);
      assert.equal(await discardBtn.isVisible(), false);
      const assertPolicyRestored = async (label) => {
        assert.equal(await hideBox.isChecked(), true, label + " hide");
        assert.equal(await policyBox("Low").isChecked(), true, label + " low");
        assert.equal(
          await policyBox("Medium").isChecked(),
          true,
          label + " medium",
        );
        for (const off of ["High", "XHigh", "Max"])
          assert.equal(
            await policyBox(off).isChecked(),
            false,
            label + " " + off,
          );
        assert.equal(
          await policyCard().locator("select").first().inputValue(),
          "medium",
          label + " default",
        );
        assert.equal(
          await policyCard().locator(".seg-control button.active").innerText(),
          "主备自动切换（主线路故障切备用）",
          label + " mode",
        );
        assert.equal(await policyBadge.isVisible(), false, label + " clean");
      };
      // Saved policy survives sub-tab and full page switches via GET.
      await p.locator(".subtab-btn").filter({ hasText: "成员与邀请码" }).click();
      await p.getByText("林晓", { exact: true }).waitFor();
      await p.locator(".subtab-btn").filter({ hasText: "概览与图标" }).click();
      await policyTitle.waitFor();
      await assertPolicyRestored("tab");
      await snap("org-policy-restored");
      await nav(1).click();
      await button("新建渠道").waitFor();
      await nav(0).click();
      await p.locator(".org-link").first().click();
      await policyTitle.waitFor();
      await assertPolicyRestored("page");
      await button("一键应用混合路由（按全局模板）").click();
      await p.getByText(/已应用混合路由/).waitFor();
      assert.deepEqual(applyHybridCalls.at(-1), { team: "one", body: {} });
      await p.waitForFunction(() => {
        const b = document.querySelector(".seg-control button.active");
        return b && b.textContent.includes("主备自动切换");
      });
      await assertPolicyRestored("after-apply");
      await snap("org-policy-saved");
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      // New channel presets: one click fills the exact upstream contract,
      // then pasting an API key completes onboarding.
      await nav(1).click();
      await button("新建渠道").click();
      const channelDlg = p.locator("dialog[open]");
      await channelDlg.waitFor();
      const presetBtns = channelDlg.locator(".channel-presets button");
      assert.deepEqual(await presetBtns.allTextContents(), [
        "ZenMux",
        "OpenRouter",
        "硅基流动",
        "自定义",
      ]);
      const fieldInputs = channelDlg.locator("input");
      const groupSel = channelDlg.locator("select").first();
      const form = async () => ({
        vendor: await fieldInputs.nth(0).inputValue(),
        url: await fieldInputs.nth(1).inputValue(),
        region: await fieldInputs.nth(2).inputValue(),
        compliance: await fieldInputs.nth(3).inputValue(),
        group: await groupSel.inputValue(),
      });
      await presetBtns.nth(0).click();
      assert.deepEqual(await form(), {
        vendor: "zenmux",
        url: "https://zenmux.ai/api/anthropic",
        region: "global",
        compliance: "approved",
        group: "overseas_premium",
      });
      await presetBtns.nth(1).click();
      assert.deepEqual(await form(), {
        vendor: "openrouter",
        url: "https://openrouter.ai/api",
        region: "global",
        compliance: "approved",
        group: "openrouter",
      });
      await presetBtns.nth(2).click();
      assert.deepEqual(await form(), {
        vendor: "siliconflow",
        url: "https://api.siliconflow.cn",
        region: "cn",
        compliance: "approved",
        group: "siliconflow",
      });
      await presetBtns.nth(3).click();
      assert.deepEqual(await form(), {
        vendor: "",
        url: "",
        region: "cn",
        compliance: "",
        group: "domestic_default",
      });
      await presetBtns.nth(1).click();
      await fieldInputs.nth(4).fill("sk-or-test");
      await channelDlg.getByRole("button", { name: "创建渠道" }).click();
      await channelDlg.waitFor({ state: "hidden" });
      assert.deepEqual(channelWrites, [
        {
          resource: "endpoints",
          body: {
            vendor: "openrouter",
            base_url: "https://openrouter.ai/api",
            region: "global",
            compliance: "approved",
            protocol: "anthropic_messages",
            enabled: true,
          },
        },
        {
          resource: "credentials",
          body: { endpoint_id: "ep-new-1", key: "sk-or-test", enabled: true },
        },
        {
          resource: "routes",
          body: {
            endpoint_id: "ep-new-1",
            credential_id: "cred-new-2",
            group_key: "openrouter",
            enabled: true,
          },
        },
      ]);
      await p.waitForFunction(
        () =>
          [...document.querySelectorAll("h2.card-title")].filter(
            (h) => h.textContent === "openrouter",
          ).length === 2,
      );
      assert.ok(
        (await p.locator(".card").filter({ hasText: "https://openrouter.ai/api" }).count()) >= 2,
      );
      assert.deepEqual(pickerEndpoints.at(-1), {
        vendor: "openrouter",
        base_url: "https://openrouter.ai/api",
        region: "global",
        compliance: "approved",
        protocol: "anthropic_messages",
        enabled: true,
        id: "ep-new-1",
      });
      // SiliconFlow channel with a pk- key: the non-reversible hint keeps the
      // prefix and the plaintext key never reaches the DOM.
      await button("新建渠道").click();
      const sfChannelDlg = p.locator("dialog[open]");
      await sfChannelDlg.waitFor();
      await sfChannelDlg.locator(".channel-presets button").nth(2).click();
      const sfPlainKey = "pk-sf-live-secret-9f2a";
      await sfChannelDlg.locator("input").nth(4).fill(sfPlainKey);
      await sfChannelDlg.getByRole("button", { name: "创建渠道" }).click();
      await sfChannelDlg.waitFor({ state: "hidden" });
      assert.deepEqual(channelWrites.slice(-3), [
        {
          resource: "endpoints",
          body: {
            vendor: "siliconflow",
            base_url: "https://api.siliconflow.cn",
            region: "cn",
            compliance: "approved",
            protocol: "anthropic_messages",
            enabled: true,
          },
        },
        {
          resource: "credentials",
          body: { endpoint_id: "ep-new-4", key: sfPlainKey, enabled: true },
        },
        {
          resource: "routes",
          body: {
            endpoint_id: "ep-new-4",
            credential_id: "cred-new-5",
            group_key: "siliconflow",
            enabled: true,
          },
        },
      ]);
      const pkCard = p
        .locator(".card")
        .filter({ hasText: "https://api.siliconflow.cn" })
        .filter({ hasText: "pk-…9f2a" });
      assert.equal(await pkCard.count(), 1);
      await pkCard.locator("summary").click();
      await pkCard
        .locator("table")
        .first()
        .locator("tr")
        .filter({ hasText: "pk-…9f2a" })
        .waitFor();
      assert.ok(
        !(await p.locator("body").innerText()).includes(sfPlainKey),
        "plaintext key leaked into the UI",
      );
      assert.ok(
        !(await p.locator("body").innerHTML()).includes(sfPlainKey),
        "plaintext key leaked into the DOM",
      );
      // Credential connectivity probe: loading state, inline success/failure,
      // and an explicit conflict when deleting a route-referenced key.
      const sfCard = p
        .locator(".card")
        .filter({ hasText: "https://api.siliconflow.cn" })
        .filter({ hasText: "sk-…sf01" });
      await sfCard.locator("summary").click();
      const sfRow = sfCard
        .locator("table")
        .first()
        .locator("tr")
        .filter({ hasText: "sk-…sf01" });
      await sfRow.getByRole("button", { name: "测试连通", exact: true }).click();
      await sfRow.locator(".probe-result.is-loading").waitFor();
      await sfRow
        .getByText("连通正常 · 240ms · 42 个模型", { exact: true })
        .waitFor();
      const orCard = p
        .locator(".card")
        .filter({ hasText: "https://openrouter.ai/api" })
        .filter({ hasText: "sk-…or01" });
      await orCard.locator("summary").click();
      const orRow = orCard
        .locator("table")
        .first()
        .locator("tr")
        .filter({ hasText: "sk-…or01" });
      await orRow.getByRole("button", { name: "测试连通", exact: true }).click();
      await orRow
        .getByText("密钥无效或未通过认证（HTTP 401）", { exact: true })
        .waitFor();
      assert.deepEqual(probeCalls, ["cred-sf", "cred-or"]);
      await sfRow.getByRole("button", { name: "删除", exact: true }).click();
      const conflictToast = p.locator(".toast-error", {
        hasText: "该密钥仍被 1 条路由引用，请先切换或删除关联路由后再删除",
      });
      await conflictToast.waitFor();
      await conflictToast.locator(".toast-close").click();
      await conflictToast.waitFor({ state: "detached" });
      // Model directory & pricing grouped by upstream channel with filter bar.
      registry.push({
        id: "reg-unbound",
        public_model_id: "custom/legacy-1",
        upstream_model_id: "custom/legacy-1",
        display_name: "Legacy Unbound",
        supports_thinking: false,
        group_key: "domestic_unmapped",
        context_window: 64000,
        max_output_tokens: 4096,
        cost_version: 1,
        billing_version: 1,
        currency: "CNY",
        cost_rates: [1000000, 0, 0, 2000000],
        billing_rates: [1500000, 0, 0, 3000000],
        enabled: true,
      });
      const savedSfRoutes = pickerRoutes.filter((r) => r.group_key === "siliconflow");
      for (const sr of savedSfRoutes)
        pickerRoutes.splice(pickerRoutes.indexOf(sr), 1);
      await nav(2).click();
      await p.locator(".upstream-filter-bar").waitFor();
      assert.ok(
        (await p.locator(".upstream-card h2.card-title").allTextContents()).includes(
          "siliconflow（未配置路由）",
        ),
      );
      pickerRoutes.push(...savedSfRoutes);
      pickerRoutes.push({
        id: "route-shared-anth",
        endpoint_id: "ep-other",
        credential_id: "cred-o",
        group_key: "overseas_premium",
        enabled: true,
      });
      await nav(2).click();
      await snap("models-grouped");
      const filterBtns = p.locator(".upstream-filter-bar .upstream-filter");
      assert.deepEqual(await filterBtns.allTextContents(), [
        "全部上游 (11)",
        "anthropic (2)",
        "openrouter (2)",
        "siliconflow (6)",
        "zenmux (2)",
        "未绑定上游 (1)",
      ]);
      assert.equal(await filterBtns.first().getAttribute("aria-pressed"), "true");
      const sectionTitles = await p
        .locator(".upstream-card h2.card-title")
        .allTextContents();
      assert.deepEqual(sectionTitles, [
        "anthropic",
        "openrouter",
        "siliconflow",
        "zenmux",
        "未绑定上游",
      ]);
      const zenmuxCard = p
        .locator(".upstream-card")
        .filter({ hasText: "https://zenmux.ai/api/anthropic" });
      assert.equal(await zenmuxCard.count(), 1);
      assert.match(await zenmuxCard.innerText(), /共享上游 · anthropic \/ zenmux/);
      await zenmuxCard
        .getByRole("button", { name: "在此上游新增模型", exact: true })
        .click();
      await p.locator("dialog[open]").waitFor();
      assert.equal(
        await p.locator("dialog[open] select").first().inputValue(),
        "overseas_premium",
      );
      await p.keyboard.press("Escape");
      await p.locator("dialog[open]").waitFor({ state: "hidden" });
      // Filter to a single upstream and verify shortcut prefill.
      await p
        .locator(".upstream-filter-bar")
        .getByRole("button", { name: "siliconflow (6)", exact: true })
        .click();
      assert.equal(await p.locator(".upstream-card").count(), 1);
      assert.equal(
        await p.locator(".upstream-card h2.card-title").innerText(),
        "siliconflow",
      );
      const sfSectionText = await p.locator(".upstream-card").innerText();
      assert.ok(sfSectionText.includes("https://api.siliconflow.cn"));
      // Models enabled from the SiliconFlow picker are synced into the model
      // directory with their real CNY prices and Pro/standard rows intact.
      for (const part of [
        "Qwen3 235B A22B",
        "qwen3-235b-a22b-instruct-2507",
        "2.5 / 0 / 0 / 10",
        "DeepSeek V3.2 · Pro",
        "pro-deepseek-v3.2",
        "DeepSeek V3.2",
        "Future Mystery 9B",
        "Free Community 7B",
        "0 / 0 / 0 / 0（免费）",
        "DeepSeek-V4-Custom",
        "pro-deepseek-v4-custom",
        "8 / 0 / 0 / 24",
        "6 个模型",
      ])
        assert.ok(sfSectionText.includes(part), part);
      assert.ok(sfSectionText.includes("4 / 0.4 / 0 / 6"));
      assert.ok(!sfSectionText.includes("待填定价"));
      await p
        .locator(".upstream-card")
        .getByRole("button", { name: "在此上游新增模型", exact: true })
        .click();
      await p.locator("dialog[open]").waitFor();
      assert.equal(
        await p.locator("dialog[open] select").first().inputValue(),
        "siliconflow",
      );
      await p.keyboard.press("Escape");
      await p.locator("dialog[open]").waitFor({ state: "hidden" });
      // Filter state persists across toggle refresh, and falls back to all when emptied.
      await p
        .locator(".upstream-filter-bar")
        .getByRole("button", { name: "未绑定上游 (1)", exact: true })
        .click();
      assert.equal(await p.locator(".upstream-card").count(), 1);
      await p
        .locator(".upstream-card")
        .getByRole("button", { name: "停用", exact: true })
        .click();
      await p
        .locator(".upstream-card")
        .getByRole("button", { name: "启用", exact: true })
        .waitFor();
      assert.equal(await p.locator(".upstream-card").count(), 1);
      assert.equal(
        await p
          .locator(".upstream-filter-bar")
          .getByRole("button", { name: "未绑定上游 (1)", exact: true })
          .getAttribute("aria-pressed"),
        "true",
      );
      await p
        .locator(".upstream-card")
        .getByRole("button", { name: "删除", exact: true })
        .click();
      await p
        .locator(".upstream-filter-bar")
        .getByRole("button", { name: "全部上游 (10)", exact: true })
        .waitFor();
      assert.equal(
        await p
          .locator(".upstream-filter-bar")
          .getByRole("button", { name: "全部上游 (10)", exact: true })
          .getAttribute("aria-pressed"),
        "true",
      );
      assert.equal(await p.locator(".upstream-card").count(), 4);
      // Enabled upstreams with zero models stay visible; disabled empty ones stay hidden.
      pickerEndpoints.push(
        {
          id: "ep-empty-noroute",
          vendor: "bailian",
          base_url: "https://dashscope.aliyuncs.com/api/v1",
          region: "domestic",
          compliance: "approved",
          enabled: true,
        },
        {
          id: "ep-empty-routed",
          vendor: "deepseek",
          base_url: "https://api.deepseek.com/anthropic",
          region: "domestic",
          compliance: "approved",
          enabled: true,
        },
        {
          id: "ep-disabled-empty",
          vendor: "moonshot",
          base_url: "https://api.moonshot.cn/anthropic",
          region: "domestic",
          compliance: "approved",
          enabled: false,
        },
      );
      pickerRoutes.push({
        id: "route-deepseek-empty",
        endpoint_id: "ep-empty-routed",
        credential_id: "cred-sf",
        group_key: "domestic_default",
        enabled: true,
      });
      await nav(2).click();
      await p.locator(".upstream-filter-bar").waitFor();
      assert.deepEqual(await filterBtns.allTextContents(), [
        "全部上游 (10)",
        "anthropic (2)",
        "bailian (0)",
        "deepseek (0)",
        "openrouter (2)",
        "siliconflow (6)",
        "zenmux (2)",
      ]);
      assert.deepEqual(
        await p.locator(".upstream-card h2.card-title").allTextContents(),
        ["anthropic", "bailian", "deepseek", "openrouter", "siliconflow", "zenmux"],
      );
      assert.ok(
        !(await p.locator(".upstream-card").allTextContents())
          .join("\n")
          .includes("moonshot"),
      );
      await snap("models-empty-upstreams");
      // Enabled upstream with no routes and no models: guidance plus jump shortcuts.
      await p
        .locator(".upstream-filter-bar")
        .getByRole("button", { name: "bailian (0)", exact: true })
        .click();
      assert.equal(await p.locator(".upstream-card").count(), 1);
      const bailianCard = p.locator(".upstream-card");
      const bailianText = await bailianCard.innerText();
      assert.ok(bailianText.includes("bailian"));
      assert.ok(bailianText.includes("0 个模型"));
      assert.ok(bailianText.includes("https://dashscope.aliyuncs.com/api/v1"));
      assert.ok(bailianText.includes("当前上游尚未配置路由"));
      assert.equal(
        await bailianCard
          .getByRole("button", { name: "前往上游渠道与路由", exact: true })
          .count(),
        1,
      );
      assert.equal(
        await bailianCard
          .getByRole("button", { name: "前往模型选配与路由", exact: true })
          .count(),
        1,
      );
      await bailianCard
        .getByRole("button", { name: "在此上游新增模型", exact: true })
        .click();
      await p.locator("dialog[open]").waitFor();
      assert.equal(
        await p.locator("dialog[open] select").first().inputValue(),
        "domestic_default",
      );
      await p.keyboard.press("Escape");
      await p.locator("dialog[open]").waitFor({ state: "hidden" });
      await bailianCard
        .getByRole("button", { name: "前往上游渠道与路由", exact: true })
        .click();
      await p
        .getByRole("button", { name: "新建渠道", exact: true })
        .waitFor();
      assert.ok(await nav(1).evaluate((b) => b.classList.contains("active")));
      await nav(2).click();
      await p.locator(".upstream-filter-bar").waitFor();
      // Enabled upstream with a route but no models: hint and model picker shortcut.
      await p
        .locator(".upstream-filter-bar")
        .getByRole("button", { name: "deepseek (0)", exact: true })
        .click();
      assert.equal(await p.locator(".upstream-card").count(), 1);
      const deepseekCard = p.locator(".upstream-card");
      const deepseekText = await deepseekCard.innerText();
      assert.ok(deepseekText.includes("deepseek"));
      assert.ok(deepseekText.includes("0 个模型"));
      assert.ok(deepseekText.includes("https://api.deepseek.com/anthropic"));
      assert.ok(deepseekText.includes("当前上游已有 1 条路由但暂无模型"));
      await snap("models-empty-routed-upstream");
      await deepseekCard
        .getByRole("button", { name: "在此上游新增模型", exact: true })
        .click();
      await p.locator("dialog[open]").waitFor();
      assert.equal(
        await p.locator("dialog[open] select").first().inputValue(),
        "domestic_default",
      );
      await p.keyboard.press("Escape");
      await p.locator("dialog[open]").waitFor({ state: "hidden" });
      await deepseekCard
        .getByRole("button", { name: "前往模型选配与路由", exact: true })
        .click();
      await nav(7).waitFor();
      assert.ok(await nav(7).evaluate((b) => b.classList.contains("active")));
      await nav(2).click();
      await p.locator(".upstream-filter-bar").waitFor();
      // Enabled upstream with zero models overall must not fall back to "暂无记录".
      const keptRegistry = registry.slice(),
        keptEndpoints = pickerEndpoints.slice(),
        keptRoutes = pickerRoutes.slice();
      registry.length = 0;
      pickerRoutes.length = 0;
      pickerEndpoints.splice(0, pickerEndpoints.length, {
        id: "ep-solo-sf",
        vendor: "siliconflow",
        base_url: "https://api.siliconflow.cn",
        region: "domestic",
        compliance: "approved",
        enabled: true,
      });
      await nav(2).click();
      await p.locator(".upstream-filter-bar").waitFor();
      assert.deepEqual(await filterBtns.allTextContents(), [
        "全部上游 (0)",
        "siliconflow (0)",
      ]);
      assert.equal(
        await p.locator(".upstream-card h2.card-title").innerText(),
        "siliconflow",
      );
      const soloCard = p.locator(".upstream-card");
      const soloText = await soloCard.innerText();
      assert.ok(soloText.includes("0 个模型"));
      assert.ok(soloText.includes("https://api.siliconflow.cn"));
      assert.ok(soloText.includes("当前上游尚未配置路由"));
      assert.equal(await soloCard.getByText("暂无记录", { exact: true }).count(), 0);
      await snap("models-empty-solo-upstream");
      registry.splice(0, registry.length, ...keptRegistry);
      pickerEndpoints.splice(0, pickerEndpoints.length, ...keptEndpoints);
      pickerRoutes.splice(0, pickerRoutes.length, ...keptRoutes);
      pickerRoutes.splice(
        pickerRoutes.findIndex((r) => r.id === "route-shared-anth"),
        1,
      );
      picker = false;
      await nav(3).click();
      await p
        .getByText("1 USD = 7.1235 CNY", { exact: true })
        .waitFor();
      await snap("livefx");
      await button("立即刷新汇率").click();
      await p.getByText("1 USD = 7.0000 CNY", { exact: true }).waitFor();
      assert.equal(fxRefreshes, 1);
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      await button("按实时汇率更新 USD 模型结算价").click();
      await p.getByText("已更新 2 个 USD 模型", { exact: true }).waitFor();
      assert.equal(fxSyncs, 1);
      await p
        .locator(".toast")
        .first()
        .waitFor({ state: "hidden", timeout: 6000 });
      deleted = false;
      for (mode of ["protected", "old"]) {
        await p.reload();
        await p.click(".org-link");
        if (mode === "protected") await p.getByText(/受保护/).waitFor();
        await p.waitForLoadState("networkidle");
        assert.equal(await openDelete.count(), 0);
      }
      await p
        .locator(".subtab-btn")
        .filter({ hasText: "成员与邀请码" })
        .click();
      const fmtLocal = (iso) => {
        const d = new Date(iso),
          z = (v) => String(v).padStart(2, "0");
        return (
          d.getFullYear() +
          "/" +
          z(d.getMonth() + 1) +
          "/" +
          z(d.getDate()) +
          " " +
          z(d.getHours()) +
          ":" +
          z(d.getMinutes())
        );
      };
      await button("签发邀请码").click();
      const dlg = p.locator("dialog[open]");
      await dlg.getByRole("heading", { name: "签发邀请码" }).waitFor();
      const expiryEl = dlg.locator(".expiry-preview");
      const pill = (name) =>
        dlg.getByRole("button", { name, exact: true });
      const expiryPreview = async () => (await expiryEl.innerText()).trim();
      const checkDelta = (label, text, hours) => {
        const m = text.match(
          /^有效期至 (\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2})$/,
        );
        assert.ok(m, label + " " + text);
        const at = new Date(
          +m[1],
          +m[2] - 1,
          +m[3],
          +m[4],
          +m[5],
        ).getTime();
        assert.ok(
          Math.abs(at - (Date.now() + hours * 3600e3)) < 120000,
          label + " " + text,
        );
      };
      for (const label of [
        "1 小时",
        "24 小时",
        "7 天",
        "30 天",
        "90 天",
        "永久有效",
        "自定义",
      ])
        assert.equal(await pill(label).count(), 1, label);
      assert.equal(await pill("7 天").getAttribute("aria-pressed"), "true");
      checkDelta("default", await expiryPreview(), 168);
      assert.equal(await dlg.locator(".expiry-custom").isHidden(), true);
      await snap("invite-drawer");
      for (const [label, hours] of [
        ["1 小时", 1],
        ["24 小时", 24],
        ["7 天", 168],
        ["30 天", 720],
        ["90 天", 2160],
      ]) {
        await pill(label).click();
        assert.equal(await pill(label).getAttribute("aria-pressed"), "true");
        checkDelta(label, await expiryPreview(), hours);
      }
      await pill("永久有效").click();
      assert.equal(await expiryPreview(), "长期有效");
      assert.equal(await dlg.locator(".expiry-custom").isHidden(), true);
      await pill("7 天").click();
      const usesInput = dlg.locator('[aria-label="使用上限"]');
      assert.equal(await usesInput.inputValue(), "1");
      const unlimited = dlg.getByText("不限次数", { exact: true });
      await unlimited.click();
      assert.equal(await usesInput.isDisabled(), true);
      await unlimited.click();
      assert.equal(await usesInput.isDisabled(), false);
      await pill("自定义").click();
      assert.equal(await dlg.locator(".expiry-custom").isVisible(), true);
      const durationInput = dlg.locator('[aria-label="自定义时长"]');
      const unitSelect = dlg.locator('[aria-label="时长单位"]');
      assert.equal(await durationInput.inputValue(), "7");
      assert.equal(await unitSelect.inputValue(), "24");
      checkDelta("custom default", await expiryPreview(), 168);
      await durationInput.fill("2");
      await unitSelect.selectOption("168");
      checkDelta("custom weeks", await expiryPreview(), 336);
      await durationInput.fill("1");
      await unitSelect.selectOption("720");
      checkDelta("custom months", await expiryPreview(), 720);
      await durationInput.fill("3");
      await unitSelect.selectOption("24");
      checkDelta("custom days", await expiryPreview(), 72);
      await dlg.locator('input[type="text"]').fill("自定义三天");
      await snap("invite-custom");
      await dlg.locator(".drawer-foot .btn-primary").click();
      await dlg.getByRole("heading", { name: "邀请码已签发" }).waitFor();
      assert.equal(await dlg.locator(".secret-code").innerText(), "AGT-0001");
      assert.deepEqual(invitePosts[0], {
        max_uses: 1,
        note: "自定义三天",
        rotate: false,
        expires_in_hours: 72,
      });
      const msg = dlg.locator(".invite-message");
      const issuedText = await msg.inputValue();
      assert.ok(issuedText.includes("示例组织"), issuedText);
      assert.ok(issuedText.includes("邀请码：AGT-0001"), issuedText);
      assert.ok(
        issuedText.includes("有效期至 " + fmtLocal(codes[0].expires_at)),
        issuedText,
      );
      assert.ok(issuedText.includes("使用上限：限用 1 次"), issuedText);
      assert.ok(
        issuedText.includes("https://download.agenteamhub.com"),
        issuedText,
      );
      assert.ok(issuedText.includes("左下角「账号」"), issuedText);
      assert.ok(issuedText.includes("输入邀请码，加入组织"), issuedText);
      assert.ok(!issuedText.includes("自定义三天"), issuedText);
      await dlg
        .getByText("关闭后无法再次查看明文邀请码", { exact: true })
        .waitFor();
      await snap("invite-issued");
      await dlg.getByRole("button", { name: "复制邀请码", exact: true }).click();
      await dlg.getByText("已复制", { exact: true }).waitFor();
      assert.equal(await p.evaluate(() => window.__copied), "AGT-0001");
      await dlg
        .getByRole("button", { name: "复制邀请码", exact: true })
        .waitFor({ timeout: 4000 });
      const edited = issuedText + "\n请尽快加入。";
      await msg.fill(edited);
      await dlg.locator(".drawer-foot .btn-primary").click();
      await p.waitForFunction(
        () =>
          document.querySelector("dialog[open] .drawer-foot .btn-primary")
            ?.textContent === "已复制",
      );
      assert.equal(await p.evaluate(() => window.__copied), edited);
      await msg.fill(edited + "！");
      assert.equal(
        await dlg.locator(".drawer-foot .btn-primary").innerText(),
        "复制邀请消息",
      );
      await dlg.getByRole("button", { name: "关闭", exact: true }).click();
      await dlg.waitFor({ state: "hidden" });
      let tableText = await p.locator("table").last().innerText();
      assert.ok(tableText.includes("mock1"), tableText);
      assert.ok(tableText.includes("0 / 1"), tableText);
      assert.ok(tableText.includes(fmtLocal(codes[0].expires_at)), tableText);
      assert.ok(tableText.includes("自定义三天"), tableText);
      await button("签发邀请码").click();
      const dlg2 = p.locator("dialog[open]");
      await dlg2.getByRole("heading", { name: "签发邀请码" }).waitFor();
      await dlg2
        .getByRole("button", { name: "永久有效", exact: true })
        .click();
      assert.equal(
        (await dlg2.locator(".expiry-preview").innerText()).trim(),
        "长期有效",
      );
      await dlg2.getByText("不限次数", { exact: true }).click();
      await dlg2.locator('input[type="text"]').fill("永久不限");
      await dlg2.locator(".drawer-foot .btn-primary").click();
      await dlg2.getByRole("heading", { name: "邀请码已签发" }).waitFor();
      assert.equal(await dlg2.locator(".secret-code").innerText(), "AGT-0002");
      assert.deepEqual(invitePosts[1], {
        max_uses: null,
        note: "永久不限",
        rotate: false,
      });
      const msg2 = await dlg2.locator(".invite-message").inputValue();
      assert.ok(msg2.includes("邀请码：AGT-0002"), msg2);
      assert.ok(msg2.includes("有效期：长期有效"), msg2);
      assert.ok(msg2.includes("使用上限：不限次数"), msg2);
      assert.ok(!msg2.includes("永久不限"), msg2);
      await dlg2.getByRole("button", { name: "关闭", exact: true }).click();
      await dlg2.waitFor({ state: "hidden" });
      tableText = await p.locator("table").last().innerText();
      assert.ok(tableText.includes("mock2"), tableText);
      assert.ok(tableText.includes("0 / 不限"), tableText);
      assert.ok(tableText.includes("长期有效"), tableText);
      await button("签发邀请码").click();
      const dlg3 = p.locator("dialog[open]");
      await dlg3.getByRole("heading", { name: "签发邀请码" }).waitFor();
      await dlg3.getByRole("button", { name: "自定义", exact: true }).click();
      await dlg3
        .getByRole("button", { name: "指定截止时间", exact: true })
        .click();
      const cutoff = dlg3.locator('[aria-label="截止日期时间"]');
      assert.ok(await cutoff.inputValue(), "default cutoff");
      await cutoff.fill("2020-01-01T00:00");
      assert.equal(
        (await dlg3.locator(".expiry-preview").innerText()).trim(),
        "截止时间必须晚于当前时间",
      );
      assert.equal(
        await dlg3
          .locator(".expiry-preview")
          .evaluate((e) => e.classList.contains("invalid")),
        true,
      );
      await dlg3.locator(".drawer-foot .btn-primary").click();
      await p.waitForFunction(
        () =>
          document.querySelector("dialog[open] output")?.textContent ===
          "截止时间必须晚于当前时间",
      );
      assert.equal(invitePosts.length, 2);
      const future = new Date(Date.now() + 10 * 86400e3);
      future.setSeconds(0, 0);
      const z = (v) => String(v).padStart(2, "0");
      const futureLocal =
        future.getFullYear() +
        "-" +
        z(future.getMonth() + 1) +
        "-" +
        z(future.getDate()) +
        "T" +
        z(future.getHours()) +
        ":" +
        z(future.getMinutes());
      const futureText = fmtLocal(future.toISOString());
      await cutoff.fill(futureLocal);
      assert.equal(
        (await dlg3.locator(".expiry-preview").innerText()).trim(),
        "有效期至 " + futureText,
      );
      await dlg3.locator('[aria-label="使用上限"]').fill("5");
      await dlg3.locator(".drawer-foot .btn-primary").click();
      await dlg3.getByRole("heading", { name: "邀请码已签发" }).waitFor();
      assert.equal(await dlg3.locator(".secret-code").innerText(), "AGT-0003");
      assert.deepEqual(invitePosts[2], {
        max_uses: 5,
        note: "",
        rotate: false,
        expires_at: future.toISOString(),
      });
      const msg3 = await dlg3.locator(".invite-message").inputValue();
      assert.ok(msg3.includes("邀请码：AGT-0003"), msg3);
      assert.ok(msg3.includes("有效期至 " + futureText), msg3);
      assert.ok(msg3.includes("使用上限：限用 5 次"), msg3);
      await dlg3.getByRole("button", { name: "关闭", exact: true }).click();
      await dlg3.waitFor({ state: "hidden" });
      tableText = await p.locator("table").last().innerText();
      assert.ok(tableText.includes("mock3"), tableText);
      assert.ok(tableText.includes("0 / 5"), tableText);
      assert.ok(tableText.includes(futureText), tableText);
      // Invalid hidden custom-duration input must not block submission via native validation.
      await button("签发邀请码").click();
      const dlg4 = p.locator("dialog[open]");
      await dlg4.getByRole("heading", { name: "签发邀请码" }).waitFor();
      const d4Duration = dlg4.locator('[aria-label="自定义时长"]');
      const d4Cutoff = dlg4.locator('[aria-label="截止日期时间"]');
      assert.equal(await d4Duration.isDisabled(), true);
      assert.equal(await d4Cutoff.isDisabled(), true);
      await dlg4.getByRole("button", { name: "自定义", exact: true }).click();
      assert.equal(await d4Duration.isDisabled(), false);
      assert.equal(await d4Cutoff.isDisabled(), true);
      await d4Duration.fill("0");
      await dlg4.getByRole("button", { name: "7 天", exact: true }).click();
      assert.equal(await d4Duration.isDisabled(), true);
      await dlg4.locator(".drawer-foot .btn-primary").click();
      await dlg4.getByRole("heading", { name: "邀请码已签发" }).waitFor();
      assert.equal(await dlg4.locator(".secret-code").innerText(), "AGT-0004");
      assert.deepEqual(invitePosts[3], {
        max_uses: 1,
        note: "",
        rotate: false,
        expires_in_hours: 168,
      });
      await dlg4.getByRole("button", { name: "关闭", exact: true }).click();
      await dlg4.waitFor({ state: "hidden" });
      // Empty custom duration switched to an exact cutoff must also submit cleanly.
      await button("签发邀请码").click();
      const dlg5 = p.locator("dialog[open]");
      await dlg5.getByRole("heading", { name: "签发邀请码" }).waitFor();
      const d5Duration = dlg5.locator('[aria-label="自定义时长"]');
      const d5Cutoff = dlg5.locator('[aria-label="截止日期时间"]');
      await dlg5.getByRole("button", { name: "自定义", exact: true }).click();
      await d5Duration.fill("");
      await dlg5
        .getByRole("button", { name: "指定截止时间", exact: true })
        .click();
      assert.equal(await d5Duration.isDisabled(), true);
      assert.equal(await d5Cutoff.isDisabled(), false);
      assert.ok(await d5Cutoff.inputValue(), "default cutoff");
      await dlg5.locator(".drawer-foot .btn-primary").click();
      await dlg5.getByRole("heading", { name: "邀请码已签发" }).waitFor();
      assert.equal(await dlg5.locator(".secret-code").innerText(), "AGT-0005");
      assert.deepEqual(Object.keys(invitePosts[4]).sort(), [
        "expires_at",
        "max_uses",
        "note",
        "rotate",
      ]);
      assert.equal(invitePosts[4].max_uses, 1);
      await dlg5.getByRole("button", { name: "关闭", exact: true }).click();
      await dlg5.waitFor({ state: "hidden" });
      // Publisher tokens still use the generic one-time secret dialog, never the invite message.
      await nav(4).click();
      await button("签发令牌").click();
      const tokDlg = p.locator("dialog[open]");
      await tokDlg.getByRole("heading", { name: "签发发布令牌" }).waitFor();
      await tokDlg.locator('input[type="text"]').fill("CI 发布");
      await tokDlg.locator(".drawer-foot .btn-primary").click();
      await tokDlg.getByRole("heading", { name: "仅显示一次" }).waitFor();
      assert.equal(
        await tokDlg.locator(".secret-code").innerText(),
        "pub_secret_token_123",
      );
      assert.equal(await tokDlg.locator(".invite-message").count(), 0);
      assert.equal(await tokDlg.getByText("邀请码已签发").count(), 0);
      assert.equal(await tokDlg.getByText("邀请消息（可直接转发）").count(), 0);
      assert.equal(
        await tokDlg.getByRole("button", { name: "复制邀请消息" }).count(),
        0,
      );
      await tokDlg.getByRole("button", { name: "复制", exact: true }).click();
      await p.waitForFunction(
        () =>
          document.querySelector("dialog[open] output")?.textContent === "已复制",
      );
      assert.equal(
        await p.evaluate(() => window.__copied),
        "pub_secret_token_123",
      );
      await tokDlg.getByRole("button", { name: "关闭", exact: true }).click();
      await tokDlg.waitFor({ state: "hidden" });
      await nav(0).click();
      await p.click(".org-link");
      await p.locator(".subtab-btn").first().waitFor();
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
