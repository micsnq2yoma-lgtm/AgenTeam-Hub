"use strict";
const $ = (s) => document.querySelector(s),
  main = $(".pane-inner"),
  dialog = $("dialog"),
  editor = $("#editor"),
  login = $("#login");
let session,
  keys,
  seq = 0,
  cache = {},
  page = 0,
  team = "",
  tab = 0,
  orgFilter = "0",
  modelUpstreamFilter = "all";
const policyDrafts = new Map();
function n(tag, cls, ...children) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...children.flat().filter((c) => c != null));
  return e;
}
const icon = (k) =>
  $("#icons")
    .content.querySelector('[data-icon="' + k + '"]')
    .cloneNode(true);
const box = (cls, ...c) => n("div", cls, ...c),
  row = (...c) => box("row", ...c),
  stack = (...c) => box("stack", ...c),
  muted = (t) => n("small", "muted", t);
function btn(t, fn, c = "btn btn-sm", i) {
  const b = n("button", c, i ? icon(i) : null, t);
  b.type = "button";
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      await fn();
    } finally {
      b.disabled = false;
    }
  });
  return b;
}
const add = (t, f) => btn(t, f, "btn btn-primary", "Plus");
const scheme = window.matchMedia("(prefers-color-scheme: dark)");
const themeButton = btn(
  "",
  () => {
    const current = document.documentElement.dataset.colorScheme;
    // First click switches away from the system palette, then cycle back.
    const modes = scheme.matches
      ? ["system", "light", "dark"]
      : ["system", "dark", "light"];
    const next = modes[(modes.indexOf(current) + 1) % modes.length];
    setTheme(next);
    try {
      localStorage.setItem("console-theme", next);
    } catch {
      /* storage disabled */
    }
  },
  "btn btn-sm theme-toggle",
);
function setTheme(value) {
  const labels = { system: "跟随系统", light: "浅色", dark: "深色" };
  const mode = Object.hasOwn(labels, value) ? value : "system";
  document.documentElement.dataset.colorScheme = mode;
  themeButton.textContent = "主题 · " + labels[mode];
  themeButton.title = "切换浅色、深色或跟随系统";
}
setTheme("system");
try {
  setTheme(localStorage.getItem("console-theme"));
} catch {
  /* system default */
}
login.append(themeButton);

function message(t, kind = "success") {
  if (dialog.open) {
    editor.querySelector("output").textContent = t;
    return;
  }
  const glyph = {
    success: "Check",
    warning: "AlertTriangle",
    error: "X",
    info: "Eye",
  };
  const close = btn(icon("X"), dismiss, "toast-close");
  close.setAttribute("aria-label", "关闭提示");
  const item = box(
    "toast toast-" + kind,
    icon(glyph[kind]),
    n("span", "", t),
    close,
  );
  const timer = setTimeout(dismiss, kind === "error" ? 5000 : 3000);
  function dismiss() {
    clearTimeout(timer);
    item.remove();
  }
  $(".toast-stack").append(item);
}
window.addEventListener("unhandledrejection", (e) => {
  e.preventDefault();
  message(e.reason?.message || "操作失败", "error");
});
const strength = "密码须为 16–256 位，含字母、数字和符号，不能包含账号名";
async function api(path, method = "GET", data) {
  const file = data instanceof File;
  const r = await fetch("/api/" + path, {
    method,
    cache: "no-store",
    headers: {
      "X-Console-CSRF": session?.csrf || "login",
      "Content-Type": file ? data.type : "application/json",
    },
    body: file ? data : JSON.stringify(data),
  });
  if (!r.ok) {
    if (r.status === 401 && session) {
      sessionStorage.removeItem("signed");
      location.reload();
    }
    const err = await r.text();
    if (r.status === 409 && path.endsWith("/members"))
      throw Error("预邀请已被占用，或该成员是最后一名所有者");
    let failure = null;
    try {
      failure = JSON.parse(err);
    } catch {
      /* plain-text error body */
    }
    if (
      r.status === 409 &&
      path === "admin/credentials" &&
      failure?.error === "credential_in_use"
    ) {
      const n = failure.routes;
      throw Error(
        n
          ? "该密钥仍被 " + n + " 条路由引用，请先切换或删除关联路由后再删除"
          : "该密钥仍被路由引用，请先切换或删除关联路由后再删除",
      );
    }
    if (r.status === 409 && failure?.error === "resource_in_use")
      throw Error("该记录仍被其他配置引用，请先解除引用后再删除");
    if (err.includes("strong_password_required")) throw Error(strength);
    if (err.includes("team_code_pepper_unavailable"))
      throw Error("服务尚未配置邀请码密钥");
    throw Object.assign(
      Error(
        {
          400: file
            ? "请检查图片格式和尺寸（最大 2048 × 2048）"
            : "请检查输入格式与关联配置",
          401: "账号或密码错误，请重新登录",
          403: "没有操作权限，请检查登录状态",
          404: "记录不存在或组织已归档",
          409: path.includes("/members")
            ? "不能移除或降级最后一名所有者，请检查成员状态"
            : path === "admin/teams"
              ? "组织标识已占用"
              : "记录冲突或仍被引用",
          413: "图片过大，请压缩后重试",
          415: "仅支持 PNG、JPEG、WebP",
          429: "尝试过多，请稍后再试",
          502: "上游服务暂不可用，请稍后重试",
          503: "服务暂不可用，请稍后重试",
        }[r.status] || "请求失败，请稍后重试",
      ),
      { status: r.status },
    );
  }
  return r.status === 204 ? null : r.json();
}
const admin = (k, ...args) => api("admin/" + k, ...args),
  put = (k, v) => admin(k, "PUT", v);
async function enter(passkey) {
  const data = Object.fromEntries(new FormData(login));
  if (passkey) {
    const start = await api("passkey/start", "POST", {
      username: data.username,
    });
    data.assertion = (
      await navigator.credentials.get({
        publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(
          start.publicKey,
        ),
      })
    ).toJSON();
    data.password = "";
  }
  await api("login", "POST", data);
  sessionStorage.setItem("signed", "1");
  location.reload();
}
login.addEventListener("submit", (e) => {
  e.preventDefault();
  enter(false);
});
$("#pass").addEventListener("click", () => enter(true));
async function enroll() {
  const start = await api("passkey/register", "POST", null);
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
    start.publicKey,
  );
  await api(
    "passkey/register",
    "POST",
    (await navigator.credentials.create({ publicKey })).toJSON(),
  );
  message("已添加通行密钥");
}
const pages = [
  "组织管理",
  "上游渠道与路由",
  "模型目录与定价",
  "全平台账单与对账",
  "平台插件与令牌",
  "控制台账号与安全",
  "用户与版本",
  "模型选配与路由",
];
const tabs = [
  "概览与图标",
  "成员与邀请码",
  "路由与模型授权",
  "预算与限额",
  "账单与对账",
  "只读账号与插件",
];
const brand = () =>
  box(
    "rail-brand",
    box("brand-mark", icon("AgenTeam")),
    stack(
      box("rail-brand-title", "AgenTeam"),
      box("rail-brand-host", "机构管理平台"),
    ),
  );
const bindKey = () =>
  keys ? btn("绑定通行密钥", enroll, "btn", "KeyRound") : null;
async function init() {
  keys =
    (await api("features")).passkeys &&
    window.PublicKeyCredential?.parseRequestOptionsFromJSON &&
    window.PublicKeyCredential?.parseCreationOptionsFromJSON;
  $("#pass").hidden = !keys;
  if (sessionStorage.getItem("signed"))
    try {
      session = await api("session");
    } catch {
      sessionStorage.removeItem("signed");
    }
  if (!session) {
    $(".login-screen").hidden = false;
    return;
  }
  const exit = btn(
    "退出",
    async () => {
      await api("session", "DELETE");
      sessionStorage.removeItem("signed");
      location.reload();
    },
    "btn btn-sm",
    "LogOut",
  );
  $(".console-shell").hidden = false;
  if (session.team_id != null) {
    main.append(
      box("viewer-topbar", brand(), row(themeButton, bindKey(), exit)),
      head("机构账单"),
      bills(session.team_id),
    );
    return;
  }
  const rail = n("nav", "left-rail", brand());
  for (const [title, ids] of [
    ["组织工作台", [0, 6]],
    ["模型网关", [1, 2, 7]],
    ["财务与平台", [3, 4, 5]],
  ]) {
    rail.append(
      box(
        "rail-group",
        box("rail-group-label", title),
        ids.map((i) => {
          const button = btn(
            row(
              icon(
                [
                  "Building2",
                  "Route",
                  "Layers",
                  "Wallet",
                  "Package",
                  "ShieldCheck",
                  "Users",
                  "Sliders",
                ][i],
              ),
              pages[i],
            ),
            () => go(i),
            "rail-nav-btn",
          );
          button.dataset.page = String(i);
          return button;
        }),
      ),
    );
  }
  rail.append(
    box("rail-footer", themeButton, row(box("actor-chip", "总控管理员"), exit)),
  );
  $(".console-shell").prepend(rail);
  await render();
}
const head = (t, ...b) => box("page-head", n("h1", "page-title", t), row(...b));
const panel = (t, b, ...c) =>
  box(
    "card card-pad stack",
    box("card-head", n("h2", "card-title", t), b),
    ...c,
  );
const badge = (v, t = "已启用", f = "已停用") =>
  n("span", "badge " + (v ? "badge-ok" : "badge-neutral"), v ? t : f);
const emptyState = (title, action) => box("empty-state", muted(title), action);
function table(h, rows, right = []) {
  if (!rows.length) return emptyState("暂无记录");
  const headings = h.split(" ");
  const tr = (cells, tag) =>
    n(
      "tr",
      "",
      cells.map((x, i) =>
        n(
          tag,
          right.includes(i) ||
            (headings[i] === "操作" && i === headings.length - 1)
            ? "right"
            : "",
          x ?? "—",
        ),
      ),
    );
  return box(
    "scroll",
    n(
      "table",
      "data-table",
      n("thead", "", tr(headings, "th")),
      n(
        "tbody",
        "",
        rows.map((r) => tr(r, "td")),
      ),
    ),
  );
}
function input(type = "text", value = "", required = true) {
  const x = n("input", "input");
  x.type = type;
  x.value = value ?? "";
  x.required = required;
  if (type === "number") {
    x.min = 0;
    x.step = 1;
  }
  return x;
}
const num = (v) => input("number", v);
function amount(v) {
  const x = num(v == null ? "" : v / 1e6);
  x.step = "0.000001";
  x.max = 9007199254;
  return x;
}
function micro(x) {
  const v = Math.round(Number(x.value) * 1e6);
  if (!Number.isSafeInteger(v)) throw Error("金额过大");
  return v;
}
const money = (v) =>
  "¥ " +
  (v / 1e6).toLocaleString("zh-CN", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 6,
  });
const field = (t, x) => n("label", "form-field", t, x);
const pair = (...a) => box("two-col-grid", ...a);
function select(opts, v) {
  const s = n("select", "select");
  for (const [k, t] of opts) s.add(new Option(t, k));
  if (v != null) s.value = v;
  return s;
}
function check(t, v = false) {
  const x = input("checkbox", "", false);
  x.className = "";
  x.checked = v;
  return n("label", "row", x, t);
}
const checked = (l) => l.firstChild.checked;
const date = (s) => (s ? new Date(s).toLocaleString("zh-CN") : "—");
const pad2 = (v) => String(v).padStart(2, "0");
const fmtDateTime = (d) =>
  d.getFullYear() +
  "/" +
  pad2(d.getMonth() + 1) +
  "/" +
  pad2(d.getDate()) +
  " " +
  pad2(d.getHours()) +
  ":" +
  pad2(d.getMinutes());
const toLocalInput = (d) =>
  d.getFullYear() +
  "-" +
  pad2(d.getMonth() + 1) +
  "-" +
  pad2(d.getDate()) +
  "T" +
  pad2(d.getHours()) +
  ":" +
  pad2(d.getMinutes());
const teamName = (id) => cache.teams.find((t) => t.id === id)?.name || "平台";
const member = (m) =>
  m.member_note || m.display_name || m.identifier || "未备注成员";
const scoped = (k, id = team) =>
  cache[k].filter((x) => !id || x.team_id === id);
const teamSelect = () =>
  select(
    cache.teams
      .filter((t) => !t.archived_at && !t.deleted_at)
      .map((t) => [t.id, t.name]),
  );
const details = (title, ...c) =>
  n("details", "", n("summary", "", title), stack(...c));
function drawer(title, body, save, label = "保存", afterSave = render) {
  const submit = n("button", "btn btn-primary", label),
    close = btn("关闭", () => dialog.close());
  editor.replaceChildren(
    box("drawer-head", n("h2", "drawer-title", title), close),
    box("drawer-body", body),
    box("drawer-foot", n("output", "output"), save ? submit : null),
  );
  editor.onsubmit = async (e) => {
    e.preventDefault();
    if (!save || submit.disabled) return;
    submit.disabled = close.disabled = true;
    dialog.oncancel = (e) => e.preventDefault();
    try {
      const result = await save();
      if (result === false) return;
      dialog.close();
      if (result?.secret) {
        if (result.invite) revealInvite(result.secret, result.invite);
        else reveal(result.secret);
      }
      await afterSave();
    } finally {
      submit.disabled = close.disabled = false;
      dialog.oncancel = null;
    }
  };
  if (!dialog.open) dialog.showModal();
}
dialog.addEventListener("close", () => {
  if (!dialog.open) {
    editor.replaceChildren();
    editor.onsubmit = null;
  }
});
function inviteText(code, info = {}) {
  const org = info.orgName || teamName(team);
  const expiry = info.expires_at
    ? "有效期至 " + fmtDateTime(new Date(info.expires_at))
    : "有效期：长期有效";
  const uses =
    info.max_uses == null ? "不限次数" : "限用 " + info.max_uses + " 次";
  return [
    "你已被邀请加入「" + org + "」。",
    "",
    "邀请码：" + code,
    expiry,
    "使用上限：" + uses,
    "",
    "加入方式：",
    "1. 下载或打开 AgenTeam 客户端：https://download.agenteamhub.com",
    "2. 点击左下角「账号」并登录",
    "3. 在客户端输入邀请码，加入组织",
  ].join("\n");
}
function reveal(s) {
  drawer(
    "仅显示一次",
    box(
      "secret-reveal stack",
      box("secret-code", s),
      btn(
        "复制",
        async () => {
          await navigator.clipboard.writeText(s);
          message("已复制");
        },
        "btn",
        "Copy",
      ),
    ),
  );
}
function revealInvite(code, info) {
  const text = n("textarea", "input invite-message");
  text.rows = 10;
  text.value = inviteText(code, info);
  text.setAttribute("aria-label", "邀请消息");
  const copiedCode = n("span", "", "复制邀请码");
  const copyCode = n("button", "btn", icon("Copy"), copiedCode);
  copyCode.type = "button";
  let codeTimer;
  copyCode.addEventListener("click", async () => {
    await navigator.clipboard.writeText(code);
    copiedCode.textContent = "已复制";
    clearTimeout(codeTimer);
    codeTimer = setTimeout(() => (copiedCode.textContent = "复制邀请码"), 2000);
  });
  const copyMessage = "复制邀请消息";
  let messageTimer;
  text.addEventListener("input", () => {
    clearTimeout(messageTimer);
    const primary = editor.querySelector(".drawer-foot .btn-primary");
    if (primary) primary.textContent = copyMessage;
  });
  drawer(
    "邀请码已签发",
    stack(
      box(
        "form-field",
        n("span", "field-label", "邀请码明文（仅展示一次）"),
        box("secret-reveal", n("span", "secret-code", code), copyCode),
      ),
      box(
        "form-field",
        n("span", "field-label", "邀请消息（可直接转发）"),
        text,
        muted("关闭后无法再次查看明文邀请码"),
      ),
    ),
    async () => {
      await navigator.clipboard.writeText(text.value);
      const primary = editor.querySelector(".drawer-foot .btn-primary");
      if (primary) {
        primary.textContent = "已复制";
        clearTimeout(messageTimer);
        messageTimer = setTimeout(
          () => (primary.textContent = copyMessage),
          2000,
        );
      }
      return false;
    },
    copyMessage,
  );
}
function action(t, k, v, method = "PATCH", question) {
  return btn(t, async () => {
    if (question && !confirm(question)) return;
    await admin(k, method, v);
    await render();
  });
}
function go(i, id = "", index = 0) {
  page = i;
  team = id;
  tab = index;
  return render();
}
async function render() {
  const ticket = ++seq;
  main.replaceChildren(muted("正在加载…"));
  document
    .querySelectorAll(".rail-nav-btn")
    .forEach((b) =>
      b.classList.toggle("active", b.dataset.page === String(page)),
    );
  const path = "teams/" + team;
  const list = team
    ? [
        [],
        ["members", "invites", "codes"],
        ["endpoints", "credentials", "routes", "models", "grants", "bindings"],
        ["budgets", "models", "members", "routes"],
        ["pending"],
        ["console-accounts", "skills", "publisher-tokens"],
      ][tab]
    : [
        ["routes", "endpoints", "credentials", "models"],
        ["endpoints", "credentials", "routes"],
        ["models", "routes", "endpoints"],
        ["pending", "fx"],
        ["skills", "publisher-tokens"],
        ["console-accounts", "audit-logs"],
        ["users"],
        ["models", "routes", "endpoints", "credentials", "grants", "bindings"],
      ][page];
  const history =
    !team && page === 0 && orgFilter === "2" && session.team_id === null;
  const entries = await Promise.all(
    ["teams", ...list].map(async (k) => [
      k,
      await admin(
        k === "teams"
          ? history
            ? "teams?include_deleted=true"
            : "teams?include_archived=true"
          : k === "codes"
            ? path + "/codes"
            : k,
      ),
    ]),
  );
  if (ticket !== seq) return;
  const next = Object.fromEntries(entries);
  next.teams = next.teams.filter((t) => Boolean(t.deleted_at) === history);
  // Reconciliation may outlive membership. Keep historical labels out of team selectors.
  if (!team && page === 3) {
    const labels = new Map(next.teams.map((t) => [t.id, t]));
    if (next.pending.some((r) => !labels.has(r.team_id))) {
      const removed = await admin("teams?include_deleted=true");
      if (ticket !== seq) return;
      for (const t of removed) if (t.deleted_at) labels.set(t.id, t);
    }
    next.pendingLabels = labels;
  }
  cache = next;
  main.replaceChildren();
  if (team) {
    const t = cache.teams.find((x) => x.id === team);
    if (!t) return go(0);
    main.append(
      btn("‹ 组织管理", () => go(0), "bc-back"),
      box(
        "org-hero",
        row(
          emblem(t),
          n("h1", "page-title", t.name),
          n("span", "org-slug-pill", t.slug),
          badge(!t.archived_at, "活跃", "已归档"),
        ),
      ),
      box(
        "subtabs",
        tabs.map((x, i) =>
          btn(
            x,
            () => go(0, t.id, i),
            "subtab-btn" + (i === tab ? " active" : ""),
          ),
        ),
      ),
    );
    [overview, members, grants, budgets, finance, security][tab](t);
  } else
    [
      organizations,
      channels,
      models,
      finance,
      plugins,
      security,
      users,
      zenmux,
    ][page]();
}

const presets = {
  agenteam: "AgenTeam",
  building: "Building2",
  hospital: "Hospital",
  flask: "FlaskConical",
  graduation: "GraduationCap",
  briefcase: "Briefcase",
  shield: "Shield",
  globe: "Globe",
  cpu: "Cpu",
  stethoscope: "Stethoscope",
  sparkles: "Sparkles",
};
const presetTitles = {
  agenteam: "AgenTeam",
  building: "楼宇",
  hospital: "医院",
  flask: "实验室",
  graduation: "学校",
  briefcase: "公文包",
  shield: "盾牌",
  globe: "地球",
  cpu: "芯片",
  stethoscope: "听诊器",
  sparkles: "星光",
};
function emblem(t) {
  const img = n("img");
  if (t.icon_mode === "uploaded") img.src = "/api/admin/icons/" + t.id;
  const brand = t.icon_mode === "preset" && t.icon_preset === "agenteam";
  return box(
    "org-emblem" + (brand ? " agenteam" : ""),
    img.src ? img : icon(presets[t.icon_preset] || "Building2"),
  );
}
function organizations() {
  const search = input("search", "", false);
  search.placeholder = "搜索组织或标识";
  const filter = select(
    [
      ["0", "活跃组织"],
      ["1", "含已归档"],
      ...(session.team_id === null ? [["2", "已删除"]] : []),
    ],
    orgFilter,
  );
  const list = box("card");
  function update() {
    if (orgFilter === "2") {
      list.replaceChildren(
        table(
          "组织 标识 状态 删除时间 操作",
          cache.teams
            .filter(
              (t) =>
                t.deleted_at &&
                (t.name + " " + t.slug)
                  .toLowerCase()
                  .includes(search.value.trim().toLowerCase()),
            )
            .map((t) => [
              t.name,
              t.slug,
              badge(false, "", "已删除"),
              date(t.deleted_at),
              btn("查看历史", () => deletedHistory(t)),
            ]),
          [3],
        ),
      );
      return;
    }
    list.replaceChildren(
      table(
        "组织 成员 语音分钟（日/月） 状态 操作",
        cache.teams
          .filter(
            (t) =>
              (orgFilter === "1" || !t.archived_at) &&
              (t.name + " " + t.slug)
                .toLowerCase()
                .includes(search.value.trim().toLowerCase()),
          )
          .map((t) => {
            const open = () => go(0, t.id);
            return [
              btn(
                row(emblem(t), stack(n("strong", "", t.name), muted(t.slug))),
                open,
                "btn org-link",
              ),
              t.member_count,
              t.speech_daily_minutes + " / " + t.speech_monthly_minutes,
              badge(!t.archived_at, "活跃", "已归档"),
              row(
                btn(
                  "一键接入上游",
                  () => bindRouteDialog(t),
                  "btn btn-sm",
                  "Route",
                ),
                btn("管理", open),
              ),
            ];
          }),
        [1, 2],
      ),
    );
  }
  filter.onchange = () => {
    const reload = orgFilter === "2" || filter.value === "2";
    orgFilter = filter.value;
    if (reload) return render();
    update();
  };
  search.oninput = update;
  update();
  main.append(
    head(pages[0], orgFilter === "2" ? null : add("新建组织", () => editOrg())),
    row(search, filter),
    list,
  );
}
async function bindRouteDialog(t) {
  let routes, endpoints, models;
  try {
    [routes, endpoints, models] = await Promise.all([
      admin("routes"),
      admin("endpoints"),
      admin("models"),
    ]);
  } catch (e) {
    message(e.message || "加载上游线路失败", "error");
    return;
  }
  const enabled = (Array.isArray(routes) ? routes : []).filter(
    (r) => r && r.enabled,
  );
  if (!enabled.length) {
    message("暂无已启用的上游线路", "warning");
    return;
  }
  const vendorOf = (r) =>
    (Array.isArray(endpoints) ? endpoints : []).find(
      (e) => e.id === r.endpoint_id,
    )?.vendor || "上游";
  const enabledModels = (r) =>
    (Array.isArray(models) ? models : []).filter(
      (m) => m && m.enabled && m.group_key === r.group_key,
    );
  const routeSel = select(
    enabled.map((r) => [
      r.id,
      vendorOf(r) +
        " · " +
        r.group_key +
        " · " +
        enabledModels(r).length +
        " 个模型",
    ]),
    enabled[0].id,
  );
  const all = check("绑定该线路全部已启用模型", true);
  const subset = box("stack");
  let picks = new Map();
  function drawModels() {
    const r = enabled.find((x) => x.id === routeSel.value);
    const list = r ? enabledModels(r) : [];
    picks = new Map();
    if (checked(all)) {
      subset.replaceChildren(muted("将绑定 " + list.length + " 个已启用模型"));
      return;
    }
    subset.replaceChildren(
      ...(list.length
        ? list.map((m) => {
            const l = check(m.display_name + " · " + m.public_model_id);
            picks.set(m.id, l);
            return l;
          })
        : [muted("该线路暂无已启用模型")]),
    );
  }
  routeSel.onchange = drawModels;
  all.addEventListener("change", drawModels);
  drawModels();
  let notice = "";
  drawer(
    "一键接入上游",
    stack(field("上游线路", routeSel), all, subset),
    async () => {
      const r = enabled.find((x) => x.id === routeSel.value);
      if (!r) throw Error("请选择上游线路");
      const body = { route_id: r.id };
      if (checked(all)) body.bind_all_enabled_models = true;
      else {
        const ids = [...picks.entries()]
          .filter(([, l]) => checked(l))
          .map(([id]) => id);
        if (!ids.length) throw Error("请至少勾选一个模型");
        body.model_ids = ids;
        body.bind_all_enabled_models = false;
      }
      const res = await admin("teams/" + t.id + "/bind-route", "POST", body);
      notice =
        "已接入 " +
        vendorOf(r) +
        " · " +
        r.group_key +
        "，绑定 " +
        (res?.bound_models_count ?? 0) +
        " 个模型";
    },
    "确认绑定",
    async () => {
      await render();
      message(notice, "success");
    },
  );
}

function overview(t) {
  const policyZone = box("stack");
  main.append(
    panel(
      "概览与图标",
      btn("编辑组织", () => editOrg(t)),
      row(emblem(t), t.name, muted(t.slug)),
      n(
        "dl",
        "org-facts",
        [
          [
            "语音日额度",
            t.speech_daily_minutes.toLocaleString("zh-CN") + " 分钟 / 日",
          ],
          [
            "语音月额度",
            t.speech_monthly_minutes.toLocaleString("zh-CN") + " 分钟 / 月",
          ],
          ["创建时间", date(t.created_at)],
        ].map(([key, value]) => box("", n("dt", "", key), n("dd", "", value))),
      ),
    ),
    panel(
      "组织状态",
      action(
        t.archived_at ? "恢复组织" : "归档组织",
        "teams/" + t.id,
        { archived: !t.archived_at },
        "PATCH",
        t.archived_at ? "确认恢复组织？" : "确认归档组织并注销只读账号会话？",
      ),
      badge(!t.archived_at, "活跃", "已归档"),
    ),
    policyZone,
  );
  const ticket = seq;
  loadOrgPolicy(t, ticket, policyZone);
  dangerZone(t, seq);
}
async function loadOrgPolicy(t, ticket, zone) {
  try {
    const policy = await admin("teams/" + t.id + "/llm-policy");
    if (ticket !== seq || !zone.isConnected) return;
    drawOrgPolicy(t, ticket, zone, policy && !Array.isArray(policy) ? policy : {});
  } catch (e) {
    if (ticket !== seq || !zone.isConnected) return;
    zone.replaceChildren(
      panel(
        "思考强度管控",
        btn("重试", () => loadOrgPolicy(t, ticket, zone), "btn btn-sm", "RotateCw"),
        muted("策略加载失败，请稍后重试"),
      ),
    );
  }
}
function policySnapshot(src) {
  const allowed = Array.isArray(src.allowed_reasoning_efforts)
    ? src.allowed_reasoning_efforts.map((x) => String(x).toLowerCase())
    : [];
  return {
    hide_reasoning_effort: !!src.hide_reasoning_effort,
    allowed_reasoning_efforts: effortLevels
      .map(([key]) => key)
      .filter((key) => allowed.includes(key)),
    default_reasoning_effort: effortLevels.some(
      ([key]) => key === src.default_reasoning_effort,
    )
      ? src.default_reasoning_effort
      : "",
    hybrid_failover_mode: failoverModes.some(
      ([key]) => key === src.hybrid_failover_mode,
    )
      ? src.hybrid_failover_mode
      : "strict_single",
  };
}
function samePolicy(a, b) {
  return (
    a.hide_reasoning_effort === b.hide_reasoning_effort &&
    a.default_reasoning_effort === b.default_reasoning_effort &&
    a.hybrid_failover_mode === b.hybrid_failover_mode &&
    a.allowed_reasoning_efforts.length ===
      b.allowed_reasoning_efforts.length &&
    a.allowed_reasoning_efforts.every(
      (x, i) => x === b.allowed_reasoning_efforts[i],
    )
  );
}
window.addEventListener("beforeunload", (e) => {
  if (!policyDrafts.size) return;
  e.preventDefault();
  e.returnValue = "";
});
function drawOrgPolicy(t, ticket, zone, policy) {
  const saved = policySnapshot(policy);
  let draft = policyDrafts.get(t.id);
  if (draft && samePolicy(policySnapshot(draft), saved)) {
    policyDrafts.delete(t.id);
    draft = null;
  }
  const initial = policySnapshot(draft || saved);
  const hide = check(
    "对组织内用户隐藏思考强度",
    initial.hide_reasoning_effort,
  );
  const allowedInputs = effortLevels.map(([key, label]) => [
    key,
    check(label, initial.allowed_reasoning_efforts.includes(key)),
  ]);
  const defaultSel = select(
    [["", "跟随模型默认"], ...effortLevels],
    initial.default_reasoning_effort,
  );
  let mode = initial.hybrid_failover_mode;
  const modeBox = box("seg-control");
  const modeButtons = failoverModes.map(([key, label]) => {
    const b = n("button", key === mode ? "active" : "", label);
    b.type = "button";
    b.setAttribute("aria-pressed", String(key === mode));
    b.addEventListener("click", () => {
      mode = key;
      for (const [k, x] of modeButtons)
        x.classList.toggle("active", k === mode);
      for (const [k, x] of modeButtons)
        x.setAttribute("aria-pressed", String(k === mode));
      syncDirty();
    });
    return [key, b];
  });
  modeBox.append(...modeButtons.map(([, b]) => b));
  const dirtyBadge = n("span", "badge badge-warn", "有未保存更改");
  dirtyBadge.setAttribute("role", "status");
  const draftOfForm = () =>
    policySnapshot({
      hide_reasoning_effort: checked(hide),
      allowed_reasoning_efforts: allowedInputs
        .filter(([, l]) => checked(l))
        .map(([key]) => key),
      default_reasoning_effort: defaultSel.value,
      hybrid_failover_mode: mode,
    });
  const applyHybrid = btn(
    "一键应用混合路由（按全局模板）",
    async () => {
      if (!confirm("将按全局混合路由模板覆盖本组织线路授权与模型绑定，确认应用？"))
        return;
      const res = await admin("teams/" + t.id + "/apply-hybrid-routing", "POST", {});
      if (ticket !== seq || !zone.isConnected) return;
      const fresh = await admin("teams/" + t.id + "/llm-policy");
      if (ticket !== seq || !zone.isConnected) return;
      drawOrgPolicy(t, ticket, zone, fresh && !Array.isArray(fresh) ? fresh : {});
      message("已应用混合路由（" + failoverLabel(res?.failover_mode) + "）");
    },
    "btn btn-sm",
    "Route",
  );
  const discard = btn(
    "放弃更改",
    () => {
      policyDrafts.delete(t.id);
      loadOrgPolicy(t, ticket, zone);
    },
    "btn btn-sm",
  );
  const save = btn(
    "保存策略",
    async () => {
      const body = {
        hide_reasoning_effort: checked(hide),
        allowed_reasoning_efforts: allowedInputs
          .filter(([, l]) => checked(l))
          .map(([key]) => key),
        default_reasoning_effort: defaultSel.value || null,
        hybrid_failover_mode: mode,
      };
      const response = await admin("teams/" + t.id + "/llm-policy", "PUT", body);
      policyDrafts.delete(t.id);
      if (ticket !== seq || !zone.isConnected) return;
      drawOrgPolicy(
        t,
        ticket,
        zone,
        response && !Array.isArray(response) ? response : body,
      );
      message("思考强度与切换策略已保存");
    },
    "btn btn-sm",
    "Check",
  );
  function syncDirty() {
    const draft = draftOfForm();
    const dirty = !samePolicy(draft, saved);
    if (dirty) policyDrafts.set(t.id, draft);
    else policyDrafts.delete(t.id);
    dirtyBadge.hidden = !dirty;
    discard.hidden = !dirty;
    save.classList.toggle("btn-primary", dirty);
    return dirty;
  }
  hide.firstChild.addEventListener("change", syncDirty);
  for (const [, l] of allowedInputs)
    l.firstChild.addEventListener("change", syncDirty);
  defaultSel.addEventListener("change", syncDirty);
  syncDirty();
  zone.replaceChildren(
    panel(
      "思考强度管控",
      row(dirtyBadge, discard, applyHybrid, save),
      row(hide, muted("勾选后用户端不显示思考强度选项，按下方默认强度执行")),
      field(
        "允许的强度等级（留空为不限制）",
        box(
          "effort-pills",
          allowedInputs.map(([, l]) => l),
        ),
      ),
      box(
        "two-col-grid policy-fields",
        field("默认 / 锁定强度", defaultSel),
        field("国内模型故障切换模式", modeBox),
      ),
    ),
  );
}
const impactFields = [
  ["成员", "member_count"],
  ["只读账号", "viewer_count"],
  ["预邀请", "invite_count"],
  ["邀请码", "join_code_count"],
  ["发布令牌", "publisher_count"],
  ["私有插件", "skill_count"],
  ["团队包", "bundle_count"],
  ["待核销", "pending_reconcile"],
];
async function deletionPreview(t) {
  const data = await admin("teams/" + t.id + "/deletion-preview");
  if (
    data.id !== t.id ||
    data.slug !== t.slug ||
    data.deleted_at ||
    typeof data.protected !== "boolean" ||
    !impactFields.every(
      ([, key]) => Number.isSafeInteger(data[key]) && data[key] >= 0,
    )
  )
    throw Error("组织状态异常，请刷新页面");
  return data;
}

async function dangerZone(t, ticket) {
  if (session.team_id !== null || t.deleted_at) return;
  const zone = box("stack");
  main.append(zone);
  async function check(open) {
    try {
      const data = await deletionPreview(t);
      if (ticket !== seq || !zone.isConnected) return;
      if (data.protected) {
        zone.replaceChildren(
          panel("危险操作", null, muted("受保护的组织，不能删除。")),
        );
      } else if (open && !dialog.open) {
        confirmDeletion(t, data);
      } else {
        zone.replaceChildren(
          panel(
            "危险操作",
            btn("删除组织", () => check(true), "btn btn-danger-ghost"),
            muted("删除后无法恢复。如需暂时停用，请使用归档。"),
          ),
        );
      }
    } catch (e) {
      if (ticket !== seq) return;
      if (e.status === 404 || e.status === 403) zone.replaceChildren();
      else
        zone.replaceChildren(
          panel(
            "危险操作",
            btn("重试", () => check(false)),
            muted("无法获取删除预览"),
          ),
        );
    }
  }
  await check(false);
}

function confirmDeletion(t, preview) {
  const modal = n("dialog", "delete-dialog");
  modal.setAttribute("aria-label", "删除组织");
  const identity = n("strong", ""),
    slug = input(),
    error = n("output", "output"),
    summary = n("dl", "org-facts");
  slug.autocomplete = "off";
  slug.spellcheck = false;
  slug.autocapitalize = "none";
  const cancel = btn("取消", () => modal.close());
  const submit = n("button", "btn delete-confirm", "确认删除");
  submit.type = "button";
  let busy = false;
  function sync() {
    submit.disabled =
      busy || !preview || preview.protected || slug.value !== preview.slug;
    cancel.disabled = slug.disabled = busy;
  }
  function show() {
    identity.textContent = preview.name + " · " + preview.slug;
    summary.replaceChildren(
      ...impactFields.map(([label, key]) =>
        box("", n("dt", "", label), n("dd", "", preview[key])),
      ),
    );
    sync();
  }
  slug.oninput = sync;
  modal.oncancel = (e) => {
    if (busy) e.preventDefault();
  };
  modal.onclose = () => modal.remove();
  modal.append(
    n("h2", "drawer-title", "删除组织"),
    identity,
    n(
      "p",
      "",
      "删除后不可恢复，组织标识永久保留。成员访问将停止，账号、邀请和令牌将失效，私有插件与团队包将冻结。历史财务账单与审计日志仍完整留存。",
    ),
    summary,
    field("输入组织标识 " + preview.slug + " 确认", slug),
    error,
    row(cancel, submit),
  );
  document.body.append(modal);
  show();
  modal.showModal();
  submit.onclick = async () => {
    if (busy || !preview || preview.protected || slug.value !== preview.slug)
      return;
    busy = true;
    sync();
    error.textContent = "";
    try {
      await admin("teams/" + t.id + "/delete", "POST", {
        confirm_slug: slug.value,
        expected_preview: preview,
      });
    } catch (e) {
      if (e.status === 409) {
        preview = null;
        slug.value = "";
        try {
          preview = await deletionPreview(t);
          show();
          error.textContent = preview.protected
            ? "受保护的组织，不能删除。"
            : "组织状态刚有变动，已刷新最新影响范围，请重新确认";
        } catch {
          error.textContent = "刷新影响范围失败，请关闭后重试";
        }
      } else {
        error.textContent =
          e.status === 422
            ? "组织标识不匹配，请核对后重试"
            : e.status
              ? e.message
              : "网络异常，未确认删除结果，请重试";
      }
      busy = false;
      sync();
      slug.focus();
      return;
    }
    modal.close();
    cache = {};
    orgFilter = "0";
    message("组织已删除");
    await go(0);
  };
}

async function deletedHistory(t) {
  const ticket = ++seq;
  main.replaceChildren(muted("正在加载…"));
  const back = btn("‹ 已删除组织", () => go(0), "bc-back");
  try {
    const [pending, logs] = await Promise.all([
      admin("pending"),
      admin("audit-logs?limit=500"),
    ]);
    if (ticket !== seq) return;
    const related = logs.filter(
      ({ target }) =>
        target?.team_id === t.id ||
        target?.id === t.id ||
        target?.before?.id === t.id,
    );
    main.replaceChildren(
      back,
      head(t.name, badge(false, "", "已删除")),
      muted(t.slug + " · 删除于 " + date(t.deleted_at)),
      n("h2", "card-title", "账单与对账"),
      bills(t.id),
      panel(
        "待核销",
        null,
        table(
          "日期 模型 预占 操作",
          pending
            .filter((r) => r.team_id === t.id)
            .map((r) => pendingCells(r, () => deletedHistory(t))),
          [0, 2],
        ),
      ),
      panel(
        "审计流水",
        null,
        muted("仅显示平台最近 500 条记录中明确关联此组织的操作"),
        auditTable(related),
      ),
    );
  } catch (e) {
    if (ticket === seq)
      main.replaceChildren(back, muted("历史记录加载失败，请返回重试"));
  }
}

const groups = {
  domestic_default: "国内默认",
  overseas_premium: "海外高级",
  openrouter: "OpenRouter",
  siliconflow: "硅基流动",
};
const effortLevels = [
  ["low", "Low"],
  ["medium", "Medium"],
  ["high", "High"],
  ["xhigh", "XHigh"],
  ["max", "Max"],
];
const failoverModes = [
  ["strict_single", "严格单线隔离（不切换备用）"],
  ["failover_to_backup", "主备自动切换（主线路故障切备用）"],
];
const failoverLabel = (v) =>
  failoverModes.find(([k]) => k === v)?.[1] || "严格单线隔离（不切换备用）";
const group = (g) => (Object.hasOwn(groups, g) ? groups[g] : g);
function routeName(r) {
  return (
    [
      cache.endpoints.find((e) => e.id === r.endpoint_id)?.vendor,
      r.group_key ? group(r.group_key) : null,
      cache.credentials.find((c) => c.id === r.credential_id)?.key_hint,
    ]
      .filter(Boolean)
      .join(" · ") || r.id
  );
}
const modelsFor = (r) =>
  cache.models.filter((m) => m.enabled && m.group_key === r.group_key);
async function saveRoute(id, r, enabled, exclusive, selected) {
  const ref = { team_id: id, route_id: r.id };
  const grant = { ...ref, is_exclusive_override: exclusive, enabled };
  if (!enabled) await put("grants", grant);
  for (const m of modelsFor(r))
    await put("bindings", {
      ...ref,
      group_key: r.group_key,
      model: m.id,
      enabled: selected.includes(m.id),
    });
  if (enabled) await put("grants", grant);
}
function editOrg(t) {
  const name = input("text", t?.name),
    slug = input(),
    day = num(t?.speech_daily_minutes ?? 0),
    month = num(t?.speech_monthly_minutes ?? 0);
  slug.pattern = "[a-z0-9][a-z0-9\\-]{1,31}";
  slug.title = "2–32 位小写字母、数字和连字符";
  const fallback = "org-" + crypto.randomUUID().slice(0, 8);
  let manual = false;
  slug.oninput = () => (manual = !!slug.value);
  name.oninput = () => {
    if (!manual) {
      const s = name.value
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "");
      slug.value = s.length >= 2 ? s.slice(0, 32) : fallback;
    }
  };
  const file = input("file", "", false);
  file.accept = "image/png,image/jpeg,image/webp";
  let preset = t?.icon_preset || (!t ? "agenteam" : null);
  const tiles = Object.entries(presets).map(([k, i]) => {
    const radio = input("radio", k, false);
    radio.name = "preset";
    radio.checked = preset === k;
    radio.onchange = () => {
      preset = k;
      file.value = "";
    };
    const l = n(
      "label",
      "preset-tile" + (k === "agenteam" ? " agenteam" : ""),
      radio,
      icon(i),
    );
    l.title = presetTitles[k] || k;
    radio.setAttribute("aria-label", l.title);
    return l;
  });
  const clear = () => {
    tiles.forEach((l) => (l.firstChild.checked = false));
    preset = null;
  };
  file.onchange = () => {
    if (file.files.length) clear();
  };
  const body = stack(
    field("组织名称", name),
    t ? null : field("组织标识 Slug", slug),
    box("preset-grid-10", tiles),
    field("上传图标 · PNG / JPEG / WebP", file),
    btn("清除图标", () => {
      clear();
      file.value = "";
      preset = "none";
    }),
    pair(field("语音分钟 / 日", day), field("语音分钟 / 月", month)),
  );
  const caps = [amount(), amount()],
    invite = check("创建后立即生成首枚邀请码", true),
    hybridApply = check("应用全局混合路由", false),
    routes = [];
  if (!t) {
    for (const c of caps) c.required = false;
    for (const r of cache.routes.filter((r) => r.enabled)) {
      const l = check(routeName(r) + " · " + modelsFor(r).length + " 个模型");
      routes.push([r, l]);
    }
    body.append(
      stack(
        "默认授权路由",
        routes.length ? routes.map((a) => a[1]) : muted("暂无启用路由"),
      ),
      pair(field("日预算（元）", caps[0]), field("月预算（元）", caps[1])),
      hybridApply,
      invite,
    );
  }
  drawer(
    t ? "编辑组织" : "新建组织",
    body,
    async () => {
      const f = file.files[0];
      if (f && f.size > 2097152) throw Error("图片不能超过 2 MiB");
      const v = {
        name: name.value.trim(),
        speech_daily_minutes: +day.value,
        speech_monthly_minutes: +month.value,
      };
      const id = t
        ? t.id
        : (await admin("teams", "POST", { ...v, slug: slug.value })).id;
      if (t) await admin("teams/" + id, "PATCH", v);
      team = id;
      tab = 0;
      let step = "图标";
      try {
        if (f || preset)
          await put(
            "icons/" + id,
            f ||
              (preset === "none"
                ? { icon_mode: "none" }
                : { icon_mode: "preset", icon_preset: preset }),
          );
        if (t) return;
        step = "路由与模型";
        for (const [r, l] of routes)
          if (checked(l))
            await saveRoute(
              id,
              r,
              true,
              false,
              modelsFor(r).map((m) => m.id),
            );
        step = "预算";
        for (const [i, c] of caps.entries())
          if (c.value)
            await put("budgets", {
              team_id: id,
              scope: "org",
              subject: "",
              period: ["day", "month"][i],
              cap_micro: micro(c),
            });
        step = "混合路由";
        if (checked(hybridApply))
          try {
            await admin("teams/" + id + "/apply-hybrid-routing", "POST", {});
          } catch (e) {
            throw Error("请先在「模型选配与路由」页配置并保存全局混合路由模板");
          }
        step = "邀请码";
        if (checked(invite)) {
          const row = await admin("teams/" + id + "/codes", "POST", {
            rotate: false,
          });
          return {
            secret: row.code,
            invite: {
              orgName: v.name,
              expires_at: row.expires_at,
              max_uses: row.max_uses,
            },
          };
        }
      } catch (e) {
        dialog.close();
        await render();
        throw Error("组织已保存，" + step + "未完成。" + e.message);
      }
    },
    t ? "保存" : "创建组织",
  );
}
function grants() {
  for (const r of cache.routes) {
    const id = team;
    const g = scoped("grants").find((x) => x.route_id === r.id);
    const on = check("授权路由", g?.enabled),
      exclusive = check("专属优先", g?.is_exclusive_override);
    const opts = modelsFor(r).map((m) => [
      m.id,
      check(
        m.display_name,
        scoped("bindings").some(
          (x) => x.route_id === r.id && x.model === m.id && x.enabled,
        ),
      ),
    ]);
    on.onchange = () => {
      if (checked(on)) opts.forEach(([, l]) => (l.firstChild.checked = true));
    };
    main.append(
      panel(
        routeName(r),
        btn("保存授权", async () => {
          await saveRoute(
            id,
            r,
            checked(on),
            checked(exclusive),
            opts.filter(([, l]) => checked(l)).map(([id]) => id),
          );
          await render();
          message("授权已保存");
        }),
        row(badge(r.enabled), on, exclusive),
        box(
          "model-check-grid",
          opts.map((a) => a[1]),
        ),
      ),
    );
  }
  if (!cache.routes.length)
    main.append(
      emptyState(
        "暂无可授权路由",
        btn("前往上游渠道与路由", () => go(1)),
      ),
    );
}
const versionLabel = (v) => (v ? "v" + v.replace(/^v/i, "") : "未上报");
function versionCell(m) {
  const label = m.app_version
    ? n("span", "tag", versionLabel(m.app_version))
    : "—";
  const detail = [
    m.device_platform,
    m.last_seen_at && date(m.last_seen_at),
  ].filter(Boolean);
  const cell = box(
    "device-info",
    row(
      label,
      m.active_device_count > 1
        ? muted("+" + (m.active_device_count - 1))
        : null,
    ),
    detail.length ? muted(detail.join(" · ")) : null,
  );
  if (m.device_name) cell.title = m.device_name;
  return cell;
}

function users() {
  const { users, version_summary } = cache.users;
  const search = input("search", "", false);
  search.placeholder = "搜索姓名、标识、设备或组织";
  search.setAttribute("aria-label", search.placeholder);
  const filters = row(),
    results = box("");
  let selected;
  function draw() {
    const q = search.value.trim().toLowerCase();
    const matches = users.filter(
      (u) =>
        (selected === undefined || u.app_version === selected) &&
        [
          u.display_name,
          u.identifier,
          u.user_id,
          ...u.organizations,
          ...u.devices.map((d) => d.name),
        ].some((x) => x?.toLowerCase().includes(q)),
    );
    results.replaceChildren(
      table(
        "用户/标识 所属组织 设备与平台 客户端版本 最后活跃",
        matches.map((u) => {
          const d = u.devices[0];
          const device = d
            ? box(
                "device-info",
                row(
                  d.name,
                  u.devices.length > 1
                    ? muted("+" + (u.devices.length - 1))
                    : null,
                ),
                muted(d.platform),
              )
            : "—";
          if (d)
            device.title = u.devices
              .map((x) =>
                [
                  x.name,
                  x.platform,
                  versionLabel(x.app_version),
                  date(x.last_seen_at),
                ].join(" · "),
              )
              .join("\n");
          return [
            box(
              "device-info",
              row(
                u.display_name || "—",
                u.status === "disabled" ? n("span", "tag", "禁用") : null,
              ),
              muted(u.identifier || u.user_id),
            ),
            u.organizations.join("、") || "个人",
            device,
            n("span", "tag", versionLabel(u.app_version)),
            date(u.last_seen_at),
          ];
        }),
      ),
    );
  }
  function filter(label, value) {
    const b = btn(
      label,
      () => {
        selected = value;
        for (const item of filters.children)
          item.setAttribute("aria-pressed", String(item === b));
        draw();
      },
      "btn btn-sm version-filter",
    );
    b.setAttribute("aria-pressed", String(value === undefined));
    filters.append(b);
  }
  filter("全部 " + users.length);
  for (const v of version_summary)
    filter(versionLabel(v.app_version) + " (" + v.count + ")", v.app_version);
  search.addEventListener("input", draw);
  main.append(
    head(pages[6], box("search-wrap", icon("Search"), search)),
    box("card card-pad stack", filters, results),
  );
  draw();
}

function members() {
  const base = "teams/" + team,
    code = base + "/codes",
    path = base + "/members";
  function issue() {
    const org = cache.teams.find((t) => t.id === team);
    const presets = [
      ["1h", "1 小时", 1, 1, "1"],
      ["24h", "24 小时", 24, 24, "1"],
      ["7d", "7 天", 168, 7, "24"],
      ["30d", "30 天", 720, 30, "24"],
      ["90d", "90 天", 2160, 90, "24"],
      ["forever", "永久有效", null, 7, "24"],
      ["custom", "自定义", null, 7, "24"],
    ];
    let preset = "7d",
      customMode = "duration";
    const uses = num(1);
    uses.min = 1;
    uses.setAttribute("aria-label", "使用上限");
    const unlimited = check("不限次数");
    unlimited.firstChild.addEventListener("change", () => {
      uses.disabled = checked(unlimited);
    });
    const note = input("text", "", false),
      rotate = check("同时吊销全部旧码");
    const duration = num(7);
    duration.min = 1;
    duration.setAttribute("aria-label", "自定义时长");
    const units = select(
      [
        ["1", "小时"],
        ["24", "天"],
        ["168", "周"],
        ["720", "月"],
      ],
      "24",
    );
    units.setAttribute("aria-label", "时长单位");
    const dt = input("datetime-local", "", false);
    dt.setAttribute("aria-label", "截止日期时间");
    const preview = box("expiry-preview");
    preview.setAttribute("role", "status");
    preview.setAttribute("aria-live", "polite");
    const presetButtons = presets.map(([key, label]) => {
      const b = btn(
        label,
        () => {
          const prev = presets.find((x) => x[0] === preset);
          if (key === "custom") {
            duration.value = String(prev[3]);
            units.value = prev[4];
          }
          preset = key;
          sync();
        },
        "btn btn-sm version-filter",
      );
      b.setAttribute("aria-pressed", String(key === preset));
      return [key, b];
    });
    const modeBtns = [
      ["duration", "按时长"],
      ["datetime", "指定截止时间"],
    ].map(([key, label]) => {
      const b = n("button", "", label);
      b.type = "button";
      b.dataset.mode = key;
      b.addEventListener("click", () => {
        customMode = key;
        if (key === "datetime" && !dt.value)
          dt.value = toLocalInput(new Date(Date.now() + 168 * 3600e3));
        sync();
      });
      return b;
    });
    const durationRow = box("row", duration, units);
    const datetimeRow = box("row", dt);
    const customBox = box(
      "expiry-custom",
      box("seg-control", ...modeBtns),
      durationRow,
      datetimeRow,
    );
    function compute() {
      if (preset === "custom") {
        if (customMode === "datetime") {
          const d = new Date(dt.value);
          if (!dt.value || Number.isNaN(d.getTime()))
            return { error: "请选择截止日期时间" };
          return d.getTime() > Date.now()
            ? { at: d }
            : { error: "截止时间必须晚于当前时间" };
        }
        const v = Number(duration.value);
        if (!Number.isInteger(v) || v < 1)
          return { error: "请输入大于 0 的整数时长" };
        const hours = v * Number(units.value);
        if (hours > 2147483647) return { error: "有效期过长" };
        return { hours };
      }
      const hours = presets.find((x) => x[0] === preset)[2];
      return hours == null ? null : { hours };
    }
    function updatePreview() {
      const v = compute();
      preview.classList.toggle("invalid", Boolean(v?.error));
      preview.textContent = v?.error
        ? v.error
        : v
          ? "有效期至 " +
            fmtDateTime(v.at || new Date(Date.now() + v.hours * 3600e3))
          : "长期有效";
    }
    function sync() {
      for (const [key, b] of presetButtons)
        b.setAttribute("aria-pressed", String(key === preset));
      for (const b of modeBtns) {
        const on = b.dataset.mode === customMode;
        b.classList.toggle("active", on);
        b.setAttribute("aria-pressed", String(on));
      }
      const customDuration = preset === "custom" && customMode === "duration";
      const customDatetime = preset === "custom" && customMode === "datetime";
      customBox.hidden = preset !== "custom";
      durationRow.hidden = !customDuration;
      datetimeRow.hidden = !customDatetime;
      duration.disabled = units.disabled = !customDuration;
      dt.disabled = !customDatetime;
      updatePreview();
    }
    duration.addEventListener("input", updatePreview);
    units.addEventListener("change", updatePreview);
    dt.addEventListener("input", updatePreview);
    dt.addEventListener("change", updatePreview);
    sync();
    drawer(
      "签发邀请码",
      stack(
        field("使用上限", box("row uses-row", uses, unlimited)),
        n(
          "div",
          "form-field expiry-field",
          n("span", "field-label", "有效期"),
          box(
            "expiry-presets",
            presetButtons.map(([, b]) => b),
          ),
          customBox,
          preview,
        ),
        field("备注", note),
        rotate,
      ),
      async () => {
        if (checked(rotate) && !confirm("确认吊销全部旧码？")) return false;
        const expiry = compute();
        if (expiry?.error) throw Error(expiry.error);
        let maxUses = null;
        if (!checked(unlimited)) {
          const raw = uses.value.trim();
          if (raw !== "") {
            const v = Number(raw);
            if (!Number.isInteger(v) || v < 1)
              throw Error("使用上限须为大于 0 的整数");
            maxUses = v;
          }
        }
        const body = {
          max_uses: maxUses,
          note: note.value,
          rotate: checked(rotate),
        };
        if (expiry) {
          if (expiry.at) body.expires_at = expiry.at.toISOString();
          else body.expires_in_hours = expiry.hours;
        }
        const row = await admin(code, "POST", body);
        return {
          secret: row.code,
          invite: {
            orgName: org?.name,
            expires_at: row.expires_at,
            max_uses: row.max_uses,
          },
        };
      },
      "签发",
    );
  }
  function codeStatus(c) {
    if (c.revoked_at) return badge(false, "有效", "已吊销");
    const expired =
      c.expires_at && new Date(c.expires_at).getTime() <= Date.now();
    const exhausted = c.max_uses != null && c.uses_count >= c.max_uses;
    return expired || exhausted
      ? badge(false, "有效", expired ? "已过期" : "已用完")
      : badge(true, "有效", "已吊销");
  }
  const roles = { member: "成员", admin: "管理员", owner: "所有者" };
  function edit(m) {
    const id = input(),
      role = select(Object.entries(roles), m?.role),
      note = input("text", m?.member_note, false),
      invite = check("未注册时预邀为普通成员", true);
    drawer(
      m ? "编辑成员" : "添加成员",
      stack(
        m ? member(m) : field("手机号或邮箱", id),
        field("角色", role),
        field("成员备注", note),
        m ? null : invite,
      ),
      async () => {
        const v = { role: role.value, member_note: note.value };
        if (m) return admin(path + "/" + m.user_id, "PATCH", v);
        const result = await admin(path, "POST", {
          ...v,
          identifier: id.value.trim(),
          invite_if_unregistered: checked(invite),
        });
        if (result.status === "invited") {
          dialog.close();
          message("已添加预邀请");
        }
      },
    );
  }
  main.append(
    panel(
      "成员",
      add("添加成员", () => edit()),
      table(
        "成员 账号 客户端版本 角色 网关 操作",
        scoped("members").map((m) => {
          const k = path + "/" + m.user_id;
          return [
            member(m),
            m.identifier,
            versionCell(m),
            roles[m.role],
            badge(m.enabled),
            row(
              btn("编辑", () => edit(m)),
              action(m.enabled ? "停用" : "恢复", k, {
                gateway_disabled: m.enabled,
              }),
              action("移出", k, undefined, "DELETE", "确认移出成员？"),
            ),
          ];
        }),
      ),
    ),
    panel(
      "预邀请",
      null,
      table(
        "账号 备注 操作",
        scoped("invites")
          .filter((v) => !v.used_at && !v.revoked_at)
          .map((v) => [
            v.identifier,
            v.note,
            action(
              "撤回",
              "invites",
              { identifier: v.identifier },
              "DELETE",
              "撤回预邀请？",
            ),
          ]),
      ),
    ),
    panel(
      "邀请码",
      add("签发邀请码", issue),
      table(
        "前缀 已用/上限 到期 备注 状态 操作",
        cache.codes.map((c) => [
          c.code_prefix,
          c.uses_count + " / " + (c.max_uses ?? "不限"),
          c.expires_at ? fmtDateTime(new Date(c.expires_at)) : "长期有效",
          c.note,
          codeStatus(c),
          c.revoked_at
            ? null
            : action(
                "吊销",
                code + "/" + c.id,
                undefined,
                "DELETE",
                "确认吊销？",
              ),
        ]),
        [1, 2],
      ),
    ),
  );
}
function budgets() {
  const scopes = { org: "机构", group: "分组", model: "模型", member: "成员" };
  const subjects = {
    org: [["", "全部"]],
    group: [
      ...new Set([
        ...Object.keys(groups),
        ...cache.routes.map((r) => r.group_key),
        ...cache.models.map((m) => m.group_key),
      ]),
    ].map((g) => [g, group(g)]),
    model: cache.models.map((m) => [m.public_model_id, m.display_name]),
    member: scoped("members").map((m) => [m.user_id, member(m)]),
  };
  function edit(b) {
    const scope = select(Object.entries(scopes), b?.scope),
      period = select(
        [
          ["day", "日"],
          ["month", "月"],
        ],
        b?.period,
      ),
      cap = amount(b?.cap_micro);
    let subject;
    const slot = box();
    function update() {
      subject = select(subjects[scope.value], b?.subject);
      subject.disabled = !!b;
      slot.replaceChildren(field("对象", subject));
    }
    scope.onchange = update;
    scope.disabled = period.disabled = !!b;
    update();
    drawer(
      "设置预算",
      stack(
        field("范围", scope),
        slot,
        pair(field("周期", period), field("预算（元）", cap)),
      ),
      () => {
        if (!subject.value && scope.value !== "org")
          throw Error("请选择预算对象");
        return put("budgets", {
          team_id: team,
          scope: scope.value,
          subject: subject.value,
          period: period.value,
          cap_micro: micro(cap),
        });
      },
    );
  }
  main.append(
    panel(
      "预算与限额",
      add("设置预算", () => edit()),
      table(
        "范围 对象 周期 限额 操作",
        scoped("budgets").map((b) => [
          scopes[b.scope],
          subjects[b.scope].find((x) => x[0] === b.subject)?.[1] || "已失效",
          b.period === "day" ? "日" : "月",
          money(b.cap_micro),
          row(
            btn("编辑", () => edit(b)),
            remove("budgets", b),
          ),
        ]),
        [3],
      ),
    ),
  );
}

const remove = (k, v) => action("删除", k, v, "DELETE", "确定删除此配置？");
const toggle = (k, v) =>
  action(
    v.enabled ? "停用" : "启用",
    k,
    { ...v, enabled: !v.enabled },
    "PUT",
    v.enabled ? "确定停用？" : null,
  );
const channelPresets = [
  [
    "zenmux",
    "ZenMux",
    {
      vendor: "zenmux",
      base_url: "https://zenmux.ai/api/anthropic",
      region: "global",
      compliance: "approved",
      group_key: "overseas_premium",
    },
  ],
  [
    "openrouter",
    "OpenRouter",
    {
      vendor: "openrouter",
      base_url: "https://openrouter.ai/api",
      region: "global",
      compliance: "approved",
      group_key: "openrouter",
    },
  ],
  [
    "siliconflow",
    "硅基流动",
    {
      vendor: "siliconflow",
      base_url: "https://api.siliconflow.cn",
      region: "cn",
      compliance: "approved",
      group_key: "siliconflow",
    },
  ],
  ["custom", "自定义", null],
];
const probeResults = new Map();
function channels() {
  function probeControl(c) {
    const result = n("span", "probe-result");
    const show = (state) => {
      result.className = "probe-result";
      if (!state) {
        result.textContent = "—";
        result.classList.add("is-idle");
      } else if (state.loading) {
        result.textContent = "测试中…";
        result.classList.add("is-loading");
      } else if (state.ok) {
        const parts = ["连通正常", (state.latencyMs ?? 0) + "ms"];
        if (state.models != null) parts.push(state.models + " 个模型");
        result.textContent = parts.join(" · ");
        result.classList.add("is-ok");
      } else {
        result.textContent = state.error || "连通失败";
        result.classList.add("is-fail");
      }
    };
    const initial = probeResults.get(c.id);
    show(initial);
    const button = btn("测试连通", async () => {
      if (probeResults.get(c.id)?.loading) return;
      const pending = { loading: true };
      probeResults.set(c.id, pending);
      show(pending);
      button.textContent = "测试中…";
      let next;
      try {
        next = await admin("credentials/" + c.id + "/test", "POST", {});
      } catch (e) {
        next = { ok: false, error: e.message };
      }
      probeResults.set(c.id, next);
      if (button.isConnected) {
        show(next);
        button.textContent = "测试连通";
      } else {
        await render();
      }
    });
    if (initial?.loading) {
      button.disabled = true;
      button.textContent = "测试中…";
    }
    return { button, result };
  }
  function create() {
    const vendor = input(),
      url = input("url"),
      region = input("text", "cn"),
      compliance = input(),
      key = input("password"),
      g = select(Object.entries(groups));
    url.pattern = "https://.+";
    let presetKey = "custom";
    const presetButtons = channelPresets.map(([k, label, preset]) => {
      const b = n(
        "button",
        k === presetKey ? "active" : "",
        label,
      );
      b.type = "button";
      b.setAttribute("aria-pressed", String(k === presetKey));
      b.addEventListener("click", () => {
        presetKey = k;
        for (const [id, button] of presetButtons) {
          button.classList.toggle("active", id === k);
          button.setAttribute("aria-pressed", String(id === k));
        }
        if (preset) {
          vendor.value = preset.vendor;
          url.value = preset.base_url;
          region.value = preset.region;
          compliance.value = preset.compliance;
          g.value = preset.group_key;
        } else {
          vendor.value = "";
          url.value = "";
          region.value = "cn";
          compliance.value = "";
          g.value = "domestic_default";
        }
      });
      return [k, b];
    });
    const presetBar = box(
      "seg-control channel-presets",
      presetButtons.map(([, b]) => b),
    );
    presetBar.setAttribute("role", "group");
    presetBar.setAttribute("aria-label", "渠道预设");
    drawer(
      "新建渠道",
      stack(
        field("预设模板", presetBar),
        field("厂商", vendor),
        field("HTTPS 接入地址", url),
        pair(field("地区", region), field("合规标记", compliance)),
        field("API Key", key),
        field("路由分组", g),
      ),
      async () => {
        const { id: endpoint_id } = await put("endpoints", {
          vendor: vendor.value,
          base_url: url.value,
          region: region.value,
          compliance: compliance.value,
          protocol: "anthropic_messages",
          enabled: true,
        });
        let saved = "接入点";
        try {
          const { id: credential_id } = await put("credentials", {
            endpoint_id,
            key: key.value,
            enabled: true,
          });
          saved += "和密钥";
          await put("routes", {
            endpoint_id,
            credential_id,
            group_key: g.value,
            enabled: true,
          });
        } catch (e) {
          dialog.close();
          await render();
          throw Error(saved + "已保存，请展开渠道继续配置。" + e.message);
        }
      },
      "创建渠道",
    );
  }
  main.append(head(pages[1], add("新建渠道", create)));
  if (!cache.endpoints.length) main.append(emptyState("暂无上游渠道"));
  for (const e of cache.endpoints) {
    const creds = cache.credentials.filter((c) => c.endpoint_id === e.id),
      routes = cache.routes.filter((r) => r.endpoint_id === e.id);
    const keyName = (id) => creds.find((c) => c.id === id)?.key_hint;
    function addKey() {
      const k = input("password");
      drawer("追加密钥", field("API Key", k), () =>
        put("credentials", { endpoint_id: e.id, key: k.value, enabled: true }),
      );
    }
    function route(r) {
      const key = select(
          creds.map((c) => [c.id, c.key_hint]),
          r?.credential_id,
        ),
        g = select(Object.entries(groups), r?.group_key);
      key.required = true;
      g.disabled = !!r;
      drawer(
        r ? "切换密钥" : "追加路由",
        stack(field("密钥", key), field("分组", g)),
        () =>
          put("routes", {
            enabled: true,
            endpoint_id: e.id,
            ...r,
            credential_id: key.value,
            group_key: r?.group_key || g.value,
          }),
      );
    }
    main.append(
      panel(
        e.vendor,
        row(badge(e.enabled), toggle("endpoints", e), remove("endpoints", e)),
        row(e.base_url, muted(e.region + " · " + e.compliance)),
        details(
          "密钥与路由（" + creds.length + " / " + routes.length + "）",
          row(
            add("追加密钥", addKey),
            add("追加路由", () => route()),
          ),
          table(
            "密钥 状态 连通性 操作",
            creds.map((c) => {
              const probe = probeControl(c);
              return [
                c.key_hint,
                badge(c.enabled),
                probe.result,
                row(
                  probe.button,
                  toggle("credentials", c),
                  remove("credentials", c),
                ),
              ];
            }),
          ),
          table(
            "分组 密钥 状态 操作",
            routes.map((r) => [
              group(r.group_key),
              keyName(r.credential_id),
              badge(r.enabled),
              row(
                btn("切换密钥", () => route(r)),
                toggle("routes", r),
                remove("routes", r),
              ),
            ]),
          ),
        ),
      ),
    );
  }
}
const units = ["输入", "缓存读", "缓存写", "输出"];
const dedicatedUpstreamGroups = new Set([
  "zenmux",
  "openrouter",
  "siliconflow",
]);
function resolveModelUpstreamSections(allModels, allRoutes, allEndpoints) {
  const endpointById = new Map(
    (Array.isArray(allEndpoints) ? allEndpoints : [])
      .filter((e) => e && e.id)
      .map((e) => [e.id, e]),
  );
  const routes = (Array.isArray(allRoutes) ? allRoutes : []).filter(
    (r) => r && typeof r.group_key === "string",
  );
  const vendorSections = new Map();
  const unroutedSections = new Map();
  let unboundSection = null;
  const modelVendors = new Map();
  const ensureSection = (map, key, title, vendor) => {
    let sec = map.get(key);
    if (!sec) {
      sec = {
        key,
        title,
        vendor,
        baseUrls: [],
        groupKeys: [],
        models: [],
        routeCount: 0,
      };
      map.set(key, sec);
    }
    return sec;
  };
  const pushUnique = (arr, val) => {
    if (val && !arr.includes(val)) arr.push(val);
  };
  for (const m of Array.isArray(allModels) ? allModels : []) {
    if (!m) continue;
    const gKey = String(m.group_key || "");
    const matchedEndpoints = [];
    const seenEndpointIds = new Set();
    for (const r of routes) {
      if (r.group_key !== gKey) continue;
      const ep = endpointById.get(r.endpoint_id);
      if (!ep || !ep.vendor || seenEndpointIds.has(ep.id)) continue;
      seenEndpointIds.add(ep.id);
      matchedEndpoints.push(ep);
    }
    matchedEndpoints.sort((a, b) =>
      String(a.vendor).localeCompare(String(b.vendor), "en"),
    );
    const vendors = [
      ...new Set(
        matchedEndpoints
          .map((ep) => String(ep.vendor).trim())
          .filter(Boolean),
      ),
    ];
    if (vendors.length > 0) {
      modelVendors.set(m, vendors);
      for (const vendor of vendors) {
        const sec = ensureSection(
          vendorSections,
          "vendor:" + vendor,
          vendor,
          vendor,
        );
        for (const ep of matchedEndpoints) {
          if (String(ep.vendor).trim() === vendor)
            pushUnique(sec.baseUrls, ep.base_url);
        }
        pushUnique(sec.groupKeys, gKey);
        sec.models.push(m);
      }
    } else if (dedicatedUpstreamGroups.has(gKey)) {
      const sec = ensureSection(
        unroutedSections,
        "unrouted:" + gKey,
        gKey + "（未配置路由）",
        gKey,
      );
      for (const ep of endpointById.values()) {
        if (String(ep.vendor || "").trim() === gKey)
          pushUnique(sec.baseUrls, ep.base_url);
      }
      pushUnique(sec.groupKeys, gKey);
      sec.models.push(m);
    } else {
      if (!unboundSection) {
        unboundSection = {
          key: "unbound",
          title: "未绑定上游",
          vendor: "",
          baseUrls: [],
          groupKeys: [],
          models: [],
        };
      }
      pushUnique(unboundSection.groupKeys, gKey);
      unboundSection.models.push(m);
    }
  }
  const coveredVendors = new Set();
  for (const sec of [...vendorSections.values(), ...unroutedSections.values()])
    coveredVendors.add(sec.vendor);
  for (const ep of endpointById.values()) {
    if (ep.enabled !== true) continue;
    const vendor = String(ep.vendor || "").trim();
    if (!vendor || coveredVendors.has(vendor)) continue;
    const sec = ensureSection(
      vendorSections,
      "vendor:" + vendor,
      vendor,
      vendor,
    );
    coveredVendors.add(vendor);
    for (const other of endpointById.values()) {
      if (
        other.enabled !== true ||
        String(other.vendor || "").trim() !== vendor
      )
        continue;
      pushUnique(sec.baseUrls, other.base_url);
      for (const r of routes) {
        if (r.endpoint_id !== other.id) continue;
        sec.routeCount++;
        pushUnique(sec.groupKeys, r.group_key);
      }
    }
  }
  const sections = [
    ...[...vendorSections.values()].sort((a, b) =>
      a.vendor.localeCompare(b.vendor, "en"),
    ),
    ...[...unroutedSections.values()].sort((a, b) =>
      a.vendor.localeCompare(b.vendor, "en"),
    ),
    ...(unboundSection ? [unboundSection] : []),
  ];
  for (const sec of sections) {
    sec.defaultGroupKey =
      (sec.vendor && sec.groupKeys.includes(sec.vendor)
        ? sec.vendor
        : sec.groupKeys[0]) || "domestic_default";
  }
  return { sections, modelVendors };
}
function models() {
  function edit(m, presetGroupKey, presetSection) {
    const body = stack(),
      fields = {};
    const groupOpts = [...Object.entries(groups)];
    const initialGroup = m?.group_key ?? presetGroupKey;
    if (initialGroup && !Object.hasOwn(groups, initialGroup))
      groupOpts.push([initialGroup, initialGroup]);
    if (!m && presetSection) {
      const hintParts = [
        "目标上游：" + presetSection.title,
        "预选分组：" + group(initialGroup || presetSection.defaultGroupKey),
      ];
      if (presetSection.baseUrls?.length)
        hintParts.push(presetSection.baseUrls[0]);
      body.append(
        box(
          "sf-drawer-hint stack",
          n("strong", "", hintParts.join(" · ")),
          muted(
            presetSection.vendor === "siliconflow"
              ? "保存后将直接归入 siliconflow 分组，并可在「模型选配与路由 → 硅基流动」按组织与线路一键启用。"
              : "保存后将归入所选路由分组，并可供对应上游线路绑定使用。",
          ),
        ),
      );
    }
    const defaultCurrency =
      m?.currency ??
      (presetSection?.vendor === "siliconflow" || initialGroup === "siliconflow"
        ? "CNY"
        : "CNY");
    for (const [k, t, d] of [
      ["display_name", "显示名称"],
      ["public_model_id", "公开模型 ID"],
      ["upstream_model_id", "上游模型 ID"],
      ["group_key", "分组", groupOpts],
      ["context_window", "上下文", 128000],
      ["max_output_tokens", "输出上限", 8192],
      ["currency", "原币代码", defaultCurrency],
      ["cost_version", "采购版本", 1],
      ["billing_version", "结算版本", 1],
    ]) {
      const x = (fields[k] = Array.isArray(d)
        ? select(d, k === "group_key" ? initialGroup : m?.[k])
        : typeof d === "number"
          ? num(m?.[k] ?? d)
          : input("text", m?.[k] ?? d));
      if (k === "group_key" && m) {
        x.disabled = true;
        if (!x.value) x.add(new Option(m[k], m[k], true, true));
      }
      body.append(field(t, x));
      if (k === "context_window")
        body.append(
          row(
            ...[128000, 200000, 1000000].map((v) =>
              btn(v === 1e6 ? "1M" : v / 1000 + "K", () => {
                x.value = v;
              }),
            ),
          ),
        );
    }
    if (!m && (presetSection?.vendor === "siliconflow" || initialGroup === "siliconflow")) {
      let pubTouched = false;
      let nameTouched = false;
      fields.public_model_id.addEventListener("input", () => {
        pubTouched = fields.public_model_id.value.trim().length > 0;
      });
      fields.display_name.addEventListener("input", () => {
        nameTouched = fields.display_name.value.trim().length > 0;
      });
      fields.upstream_model_id.addEventListener("input", () => {
        const up = fields.upstream_model_id.value.trim();
        if (!up) return;
        if (!pubTouched) fields.public_model_id.value = sfCleanPublicId(up);
        if (!nameTouched) fields.display_name.value = sfCleanDisplayName(up);
      });
    }
    const thinking = check("支持推理", m?.supports_thinking),
      enabled = check("启用", m?.enabled ?? true);
    body.append(row(thinking, enabled));
    const rates = {};
    for (const [k, title] of [
      ["cost_rates", "采购"],
      ["billing_rates", "结算"],
    ]) {
      rates[k] = units.map((_, i) => amount(m?.[k]?.[i]));
      body.append(
        title + "价 · 原币 / 百万 Token",
        box(
          "price-grid-4",
          rates[k].map((x, i) => field(units[i], x)),
        ),
      );
    }
    drawer(m ? "编辑模型" : "新增模型", body, () => {
      const v = {
        id: m?.id,
        supports_thinking: checked(thinking),
        enabled: checked(enabled),
      };
      for (const [k, x] of Object.entries(fields))
        v[k] = x.type === "number" ? +x.value : x.value.trim();
      for (const [k, a] of Object.entries(rates)) v[k] = a.map(micro);
      return put("models", v);
    });
  }
  const price = (a, m) => {
    if (!Array.isArray(a) || a.length !== 4) return "待填定价";
    if (a.every((x) => !(Number(x) > 0)))
      return m?.group_key === "siliconflow" && m?.enabled !== false
        ? "0 / 0 / 0 / 0（免费）"
        : "待填定价";
    return a.map((x) => Number(x) / 1e6).join(" / ");
  };
  const allModels = Array.isArray(cache.models) ? cache.models : [];
  const { sections, modelVendors } = resolveModelUpstreamSections(
    allModels,
    cache.routes,
    cache.endpoints,
  );
  if (!allModels.length && !sections.length) {
    modelUpstreamFilter = "all";
    main.append(
      head(
        pages[2],
        add("新增模型", () => edit()),
      ),
      muted("原币 / 百万 Token · 输入 / 缓存读 / 缓存写 / 输出"),
      box("card", emptyState("暂无记录")),
    );
    return;
  }
  if (
    modelUpstreamFilter !== "all" &&
    !sections.some((s) => s.key === modelUpstreamFilter)
  ) {
    modelUpstreamFilter = "all";
  }
  const filterBar = box("row upstream-filter-bar");
  filterBar.setAttribute("role", "group");
  filterBar.setAttribute("aria-label", "按上游渠道筛选");
  const filterButtons = [];
  const sectionsBox = stack();
  function emptySectionBody(sec) {
    const noRoutes = !sec.routeCount;
    const hint = noRoutes
      ? "当前上游尚未配置路由，请先在「上游渠道与路由」点击「+ 追加路由」，或在「模型选配与路由」一键启用模型"
      : "当前上游已有 " +
        sec.routeCount +
        " 条路由但暂无模型，点击「+ 在此上游新增模型」，或前往「模型选配与路由」勾选并启用模型";
    const actions = noRoutes
      ? [
          btn("前往上游渠道与路由", () => go(1)),
          btn("前往模型选配与路由", () => go(7)),
        ]
      : [btn("前往模型选配与路由", () => go(7))];
    return box("empty-state upstream-empty", muted(hint), row(...actions));
  }
  function renderSectionCard(sec) {
    const groupSummary = sec.groupKeys.length
      ? "路由分组 · " + sec.groupKeys.map(group).join("、")
      : null;
    const card = box(
      "card card-pad stack upstream-card",
      box(
        "card-head upstream-card-head",
        box(
          "upstream-card-meta",
          row(
            n("h2", "card-title", sec.title),
            n("span", "tag", sec.models.length + " 个模型"),
            groupSummary ? n("span", "muted", groupSummary) : null,
          ),
          sec.baseUrls.length
            ? n("small", "muted mono upstream-url", sec.baseUrls.join(" · "))
            : null,
        ),
        btn(
          "在此上游新增模型",
          () => edit(null, sec.defaultGroupKey, sec),
          "btn btn-sm",
          "Plus",
        ),
      ),
      sec.models.length
        ? table(
            "模型 分组 原币 采购 结算 操作",
            sec.models.map((m) => {
              const shared = modelVendors.get(m);
              return [
                stack(
                  n("strong", "", m.display_name),
                  muted(m.public_model_id),
                  shared && shared.length > 1
                    ? muted("共享上游 · " + shared.join(" / "))
                    : null,
                ),
                group(m.group_key),
                m.currency,
                price(m.cost_rates, m),
                price(m.billing_rates, m),
                row(
                  btn("编辑", () => edit(m)),
                  toggle("models", m),
                  remove("models", m),
                ),
              ];
            }),
            [3, 4],
          )
        : emptySectionBody(sec),
    );
    card.dataset.upstream = sec.key;
    return card;
  }
  function drawSections() {
    const visible =
      modelUpstreamFilter === "all"
        ? sections
        : sections.filter((s) => s.key === modelUpstreamFilter);
    sectionsBox.replaceChildren(...visible.map(renderSectionCard));
  }
  function addFilter(label, key) {
    const b = btn(
      label,
      () => {
        modelUpstreamFilter = key;
        for (const [k, item] of filterButtons)
          item.setAttribute("aria-pressed", String(k === key));
        drawSections();
      },
      "btn btn-sm version-filter upstream-filter",
    );
    b.dataset.upstream = key;
    b.setAttribute("aria-pressed", String(modelUpstreamFilter === key));
    filterButtons.push([key, b]);
    filterBar.append(b);
  }
  addFilter("全部上游 (" + allModels.length + ")", "all");
  for (const sec of sections)
    addFilter(sec.title + " (" + sec.models.length + ")", sec.key);
  drawSections();
  main.append(
    head(
      pages[2],
      add("新增模型", () =>
        edit(
          null,
          sections.find((s) => s.key === modelUpstreamFilter)?.defaultGroupKey,
        ),
      ),
    ),
    filterBar,
    muted("原币 / 百万 Token · 输入 / 缓存读 / 缓存写 / 输出"),
    sectionsBox,
  );
}
const monthNow = () =>
  new Date(Date.now() + 28800000).toISOString().slice(0, 7);
function bills(id) {
  const org = id ? null : teamSelect(),
    month = input("month", monthNow()),
    period = select([
      ["month", "月汇总"],
      ["day", "日明细"],
    ]);
  const target = () => id || org.value;
  const path = () =>
    "bills/" + target() + "?month=" + month.value + "&period=" + period.value;
  const result = stack(),
    bar = row(org, month, period);
  let version = 0;
  async function load() {
    const v = ++version;
    result.replaceChildren();
    if (!target() || !month.value) return;
    const rows = await api(path());
    if (v !== version) return;
    result.append(
      n(
        "h2",
        "card-title",
        "合计 " + money(rows.reduce((s, r) => s + r.billing_micro_cny, 0)),
      ),
      table(
        "账期 成员 模型 请求数 结算金额",
        rows.map((r) => [
          r.period,
          r.member_note,
          r.model,
          r.requests,
          money(r.billing_micro_cny),
        ]),
        [0, 3, 4],
      ),
    );
  }
  for (const fmt of ["xlsx", "csv"])
    bar.append(
      btn("导出 " + fmt.toUpperCase(), () => {
        if (target() && month.value)
          return api("session").then(() =>
            location.assign("/api/" + path() + "&format=" + fmt),
          );
      }),
    );
  bar.classList.add("bill-tools");
  bar.onchange = load;
  load();
  return box("card card-pad stack", bar, result);
}
function pendingCells(r, refresh) {
  const ticket = seq;
  async function done(text) {
    message(text);
    if (ticket === seq) await refresh();
  }
  function settle() {
    const values = units.map(() => num(0));
    drawer(
      "按实际 Token 核销",
      stack(...values.map((x, i) => field(units[i], x))),
      () =>
        confirm("确认核销？")
          ? put("pending", {
              id: r.id,
              ...Object.fromEntries(
                ["input", "read", "write", "output"].map((k, i) => [
                  k,
                  +values[i].value,
                ]),
              ),
            })
          : false,
      "保存",
      () => done("已核销"),
    );
  }
  const reconcile = btn("核销", settle);
  const release = btn("释放", async () => {
    if (!confirm("确认释放预占？")) return;
    reconcile.disabled = true;
    try {
      await put("pending", { id: r.id, release: true });
      await done("已释放预占");
    } finally {
      reconcile.disabled = false;
    }
  });
  return [
    r.usage_day,
    r.model_id,
    money(r.reserved_micro),
    row(reconcile, release),
  ];
}
function finance() {
  if (!team) main.append(head(pages[3]));
  if (!team) main.append(liveFxPanel());
  main.append(
    bills(team),
    panel(
      "待对账",
      null,
      table(
        "机构 日期 模型 预占 操作",
        scoped("pending").map((r) => {
          const org = team
            ? cache.teams.find((t) => t.id === team)
            : cache.pendingLabels.get(r.team_id);
          const name = org?.name || r.team_id.slice(0, 8);
          return [
            org?.deleted_at ? row(name, badge(false, "", "已删除")) : name,
            ...pendingCells(r, render),
          ];
        }),
        [1, 3],
      ),
    ),
  );
  if (team) return;
  function fx() {
    const month = input("month", monthNow()),
      currency = input("text", "USD"),
      value = amount();
    drawer(
      "月固定汇率",
      stack(
        field("月份", month),
        field("原币代码", currency),
        field("1 原币折合人民币（元）", value),
      ),
      () =>
        put("fx", {
          month_start: month.value + "-01",
          currency: currency.value.toUpperCase(),
          cny_micro_per_unit: micro(value),
        }),
    );
  }
  main.append(
    panel(
      "月固定汇率",
      add("设置汇率", fx),
      table(
        "月份 汇率",
        cache.fx.map((f) => [
          f.month_start.slice(0, 7),
          "1 " + f.currency + " = " + f.cny_micro_per_unit / 1e6 + " 元",
        ]),
        [0, 1],
      ),
    ),
  );
}
const zenmuxVendors = [
  ["anthropic", "Anthropic"],
  ["openai", "OpenAI"],
  ["google", "Google"],
  ["deepseek", "DeepSeek"],
  ["minimax", "MiniMax"],
  ["z-ai", "Z-AI"],
  ["moonshot", "Moonshot"],
  ["x-ai", "xAI"],
  ["other", "其他"],
];
const zenmuxAlias = {
  anthropic: "anthropic",
  openai: "openai",
  google: "google",
  deepseek: "deepseek",
  minimax: "minimax",
  "z-ai": "z-ai",
  zai: "z-ai",
  zhipu: "z-ai",
  zhipuai: "z-ai",
  moonshot: "moonshot",
  moonshotai: "moonshot",
  "x-ai": "x-ai",
  xai: "x-ai",
};
const zenmuxVendorKey = (m) =>
  zenmuxAlias[
    String(m.vendor || String(m.id || "").split("/")[0]).toLowerCase()
  ] || "other";
const zenmuxVendorLabel = (k) =>
  zenmuxVendors.find(([x]) => x === k)?.[1] || "其他";
function zxTokens(v) {
  const x = Number(v) || 0;
  if (x >= 1e6)
    return (
      (x / 1e6).toLocaleString("en-US", { maximumFractionDigits: 1 }) + "M"
    );
  if (x >= 1000)
    return (
      (x / 1000).toLocaleString("en-US", { maximumFractionDigits: 1 }) + "K"
    );
  return String(Math.round(x));
}
const zxUsd = (micro) =>
  "$" +
  (Number(micro) / 1e6).toLocaleString("en-US", {
    maximumFractionDigits: 4,
  });
const zxCny = (micro, rate) =>
  "¥" +
  ((Number(micro) / 1e6) * rate).toLocaleString("zh-CN", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
function zxConvert(rates, fxMicro) {
  if (!Array.isArray(rates) || rates.length !== 4)
    throw Error("目录价格格式异常");
  const fx = BigInt(fxMicro);
  return rates.map((r) => {
    const usd = BigInt(Math.max(0, Math.round(Number(r) || 0)));
    const v = (usd * fx + 999999n) / 1000000n;
    if (v > 1000000000000n) throw Error("模型价格超出支持范围");
    return Number(v);
  });
}
const zxCatalog = (res) => ({
  fetched_at: typeof res?.fetched_at === "string" ? res.fetched_at : null,
  stale: !!res?.stale,
  models: Array.isArray(res?.models)
    ? res.models.filter((m) => m && typeof m.id === "string")
    : [],
});

function zenmuxPicker() {
  const orgs = cache.teams.filter((t) => !t.archived_at && !t.deleted_at);
  const view = {
    orgId: orgs[0]?.id || "",
    routeId: "",
    query: "",
    onlyEnabled: false,
    collapsed: new Set(),
  };
  let catalog = { fetched_at: null, stale: false, models: [] };
  let liveFx = null;
  let catalogLoading = true,
    fxLoading = true;
  const listBox = box("stack");
  const statusBox = box("row zx-status");
  const routes = () =>
    cache.routes.filter((r) => {
      const ep = cache.endpoints.find((e) => e.id === r.endpoint_id);
      const kind =
        ep?.vendor === "zenmux" ||
        r.group_key === "zenmux" ||
        r.group_key === "overseas_premium";
      return kind && r.enabled !== false;
    });
  const grantedFor = (r) =>
    (cache.grants || []).some(
      (g) => g.team_id === view.orgId && g.route_id === r.id && g.enabled,
    );
  const currentRoute = () => {
    const list = routes();
    if (!list.some((r) => r.id === view.routeId))
      view.routeId = list[0]?.id || "";
    return list.find((r) => r.id === view.routeId) || null;
  };
  const fxMicro = () => {
    const v = Number(liveFx?.cny_micro_per_unit);
    return Number.isFinite(v) && v > 0 ? v : null;
  };
  const registryFor = (m, r) =>
    cache.models.find(
      (x) => x.public_model_id === m.id && x.group_key === r.group_key,
    );
  const bindingFor = (reg, r) =>
    cache.bindings.find(
      (b) =>
        b.team_id === view.orgId && b.route_id === r.id && b.model === reg.id,
    );
  const bindLocally = (route, target, enabled) => {
    cache.bindings = [
      ...cache.bindings.filter(
        (b) =>
          !(
            b.team_id === view.orgId &&
            b.route_id === route.id &&
            b.model === target.id
          ),
      ),
      {
        team_id: view.orgId,
        route_id: route.id,
        model: target.id,
        group_key: route.group_key,
        enabled,
      },
    ];
  };
  async function reloadAccess() {
    try {
      const [grants, bindings] = await Promise.all([
        admin("grants"),
        admin("bindings"),
      ]);
      if (Array.isArray(grants)) cache.grants = grants;
      if (Array.isArray(bindings)) cache.bindings = bindings;
    } catch {
      /* keep local state */
    }
  }
  async function bindAll(route) {
    const res = await admin("teams/" + view.orgId + "/bind-route", "POST", {
      route_id: route.id,
      bind_all_enabled_models: true,
    });
    await reloadAccess();
    drawList();
    message("已接入线路并绑定 " + (res?.bound_models_count ?? 0) + " 个模型");
  }
  const isPicked = (m, r) => {
    const reg = registryFor(m, r);
    if (!reg || reg.enabled === false) return false;
    return !!bindingFor(reg, r)?.enabled;
  };

  const routeSel = select([]);
  function drawRoute() {
    const list = routes();
    const route = currentRoute();
    routeSel.replaceChildren(...list.map((r) => new Option(routeName(r), r.id)));
    routeSel.value = route?.id || "";
    routeSel.disabled = !list.length;
  }
  function drawStatus() {
    const chips = [];
    if (fxLoading) chips.push(n("span", "tag", "汇率加载中…"));
    else if (fxMicro()) {
      chips.push(
        n(
          "span",
          "tag zx-rate-tag",
          "1 USD = " + (fxMicro() / 1e6).toFixed(4) + " CNY",
        ),
      );
      if (liveFx.stale) chips.push(n("span", "tag", "缓存汇率"));
    } else chips.push(n("span", "tag", "暂无实时汇率"));
    if (catalogLoading) chips.push(n("span", "tag", "目录加载中…"));
    else if (catalog.stale && catalog.fetched_at)
      chips.push(n("span", "tag", "缓存目录 · " + date(catalog.fetched_at)));
    else if (catalog.fetched_at)
      chips.push(muted("目录更新于 " + date(catalog.fetched_at)));
    statusBox.replaceChildren(...chips);
  }
  function modelRow(m, route, rate) {
    const cb = input("checkbox", "", false);
    cb.className = "zx-check";
    cb.checked = isPicked(m, route);
    cb.setAttribute("aria-label", m.name || m.id);
    const cost =
      Array.isArray(m.cost_usd_per_1m) && m.cost_usd_per_1m.length === 4
        ? m.cost_usd_per_1m
        : null;
    const pick = (i) => Number(cost?.[i]) || 0;
    const free = cost != null && cost.every((x) => !(Number(x) > 0));
    const usd =
      cost == null ? "待填定价" : free ? "免费" : zxUsd(pick(0)) + " / " + zxUsd(pick(3));
    const cny =
      cost == null
        ? "—"
        : free
          ? "免费"
          : rate == null
            ? "—"
            : zxCny(pick(0), rate) + " / " + zxCny(pick(3), rate);
    const rowEl = n(
      "label",
      "zx-row",
      cb,
      box(
        "zx-main",
        n("strong", "zx-name", m.name || m.id),
        n("code", "zx-id", m.id),
      ),
      box(
        "zx-limits",
        muted(tokenLimitText("上下文", m.context_window)),
        muted(tokenLimitText("输出", m.max_output_tokens)),
      ),
      m.supports_thinking
        ? n("span", "tag zx-tag", "推理")
        : n("span", "zx-no-tag", ""),
      box(
        "zx-price",
        n("strong", "zx-usd", usd),
        muted(
          cost == null
            ? "官方未公布"
            : free
              ? "USD · 百万 Token"
              : rate == null
                ? "暂无汇率"
                : "≈ " + cny,
        ),
      ),
    );
    rowEl.title =
      cost == null
        ? "该模型暂无官方公开定价 · 模型 " + m.id
        : "每百万 Token 输入 / 输出：" +
          usd +
          (rate == null || free ? "" : "（折合 " + cny + "）");
    cb.addEventListener("change", () => toggleModel(m, route, cb));
    return rowEl;
  }
  async function toggleModel(m, route, cb) {
    const want = cb.checked;
    cb.disabled = true;
    try {
      const reg = registryFor(m, route);
      let target = reg;
      if (want) {
        if (!target) {
          const fx = fxMicro();
          if (fx == null) throw Error("暂无可用实时汇率，请先在账单页刷新汇率");
          const rates = [0, 1, 2, 3].map((i) =>
            Math.max(0, Math.round(Number(m.cost_usd_per_1m?.[i]) || 0)),
          );
          const payload = {
            public_model_id: m.id,
            upstream_model_id: m.id,
            display_name: m.name || m.id,
            supports_thinking: !!m.supports_thinking,
            group_key: route.group_key,
            context_window:
              Number(m.context_window) > 0
                ? Math.round(Number(m.context_window))
                : 128000,
            max_output_tokens:
              Number(m.max_output_tokens) > 0
                ? Math.round(Number(m.max_output_tokens))
                : 8192,
            cost_version: 1,
            billing_version: 1,
            currency: "USD",
            cost_rates: rates,
            billing_rates: zxConvert(rates, fx),
            enabled: true,
          };
          const saved = await put("models", payload);
          if (!saved?.id) throw Error("保存模型失败");
          target = { ...payload, id: saved.id };
          cache.models = [...cache.models, target];
        } else if (target.enabled === false) {
          await put("models", { ...target, enabled: true });
          target = { ...target, enabled: true };
          cache.models = cache.models.map((x) =>
            x.id === target.id ? target : x,
          );
        }
        if (!grantedFor(route)) {
          await admin("teams/" + view.orgId + "/bind-route", "POST", {
            route_id: route.id,
            model_ids: [target.id],
            bind_all_enabled_models: false,
          });
          cache.grants = [
            ...(cache.grants || []).filter(
              (g) => !(g.team_id === view.orgId && g.route_id === route.id),
            ),
            {
              team_id: view.orgId,
              route_id: route.id,
              is_exclusive_override: false,
              enabled: true,
            },
          ];
        } else {
          await put("bindings", {
            team_id: view.orgId,
            route_id: route.id,
            model: target.id,
            group_key: route.group_key,
            enabled: true,
          });
        }
        bindLocally(route, target, true);
      } else {
        if (!target) throw Error("模型尚未注册");
        await put("bindings", {
          team_id: view.orgId,
          route_id: route.id,
          model: target.id,
          group_key: route.group_key,
          enabled: false,
        });
        bindLocally(route, target, false);
      }
      drawList();
    } catch (e) {
      cb.checked = !want;
      cb.disabled = false;
      message(e.message || "操作失败", "error");
    }
  }
  function drawList() {
    const route = currentRoute();
    if (!orgs.length) {
      listBox.replaceChildren(emptyState("暂无可用组织"));
      return;
    }
    if (!route) {
      listBox.replaceChildren(
        emptyState(
          "暂无可用 ZenMux 上游线路",
          btn("前往上游渠道与路由", () => go(1)),
        ),
      );
      return;
    }
    const banner = grantedFor(route)
      ? null
      : box(
          "card card-pad row zx-banner",
          muted("该组织尚未接入此线路"),
          btn(
            "一键接入并绑定全部已启用模型",
            () => bindAll(route),
            "btn btn-sm",
            "Route",
          ),
        );
    if (catalogLoading || fxLoading) {
      listBox.replaceChildren(
        ...[banner, emptyState("正在加载模型目录…")].filter(Boolean),
      );
      return;
    }
    const q = view.query;
    const models = catalog.models.filter((m) => {
      if (view.onlyEnabled && !isPicked(m, route)) return false;
      if (!q) return true;
      return [m.name, m.id, m.vendor, zenmuxVendorLabel(zenmuxVendorKey(m))].some(
        (x) => String(x || "").toLowerCase().includes(q),
      );
    });
    if (!models.length) {
      listBox.replaceChildren(
        ...[
          banner,
          emptyState(
            catalog.models.length ? "没有匹配的模型" : "目录暂无可选模型",
            catalog.models.length ? null : btn("刷新目录", () => go(7)),
          ),
        ].filter(Boolean),
      );
      return;
    }
    const grouped = new Map();
    for (const m of models) {
      const k = zenmuxVendorKey(m);
      if (!grouped.has(k)) grouped.set(k, []);
      grouped.get(k).push(m);
    }
    const rate = fxMicro() ? fxMicro() / 1e6 : null;
    const sections = zenmuxVendors
      .filter(([k]) => grouped.has(k))
      .map(([k, label]) => {
        const items = grouped.get(k);
        const d = n("details", "zx-vendor");
        d.open = !view.collapsed.has(k);
        const sum = n(
          "summary",
          "zx-vendor-head",
          icon("ChevronRight"),
          n("strong", "", label),
          muted(items.length + " 个模型"),
        );
        d.append(
          sum,
          box(
            "zx-rows",
            items.map((m) => modelRow(m, route, rate)),
          ),
        );
        d.addEventListener("toggle", () => {
          if (d.open) view.collapsed.delete(k);
          else view.collapsed.add(k);
        });
        return d;
      });
    listBox.replaceChildren(...[banner, box("card zx-card", sections)].filter(Boolean));
  }
  async function loadFx() {
    try {
      const res = await admin("fx/live");
      liveFx =
        res && typeof res === "object" && !Array.isArray(res) ? res : null;
    } catch {
      liveFx = null;
    }
    fxLoading = false;
    drawStatus();
    drawList();
  }
  async function loadCatalog() {
    catalogLoading = true;
    drawStatus();
    drawList();
    try {
      catalog = zxCatalog(await admin("catalog/zenmux"));
      catalogLoading = false;
      drawStatus();
      drawList();
    } catch (e) {
      catalogLoading = false;
      catalog = { fetched_at: null, stale: false, models: [] };
      message(e.message || "模型目录加载失败", "error");
      drawStatus();
      listBox.replaceChildren(
        emptyState(
          "模型目录暂不可用",
          btn("重试", loadCatalog, "btn btn-sm", "RotateCw"),
        ),
      );
    }
  }
  const orgSel = select(
    orgs.map((t) => [t.id, t.name]),
    view.orgId,
  );
  orgSel.onchange = () => {
    view.orgId = orgSel.value;
    view.routeId = "";
    drawRoute();
    drawList();
  };
  routeSel.onchange = () => {
    view.routeId = routeSel.value;
    drawList();
  };
  const search = n("input", "input");
  search.type = "search";
  search.placeholder = "搜索名称、ID 或厂商";
  search.setAttribute("aria-label", "搜索模型");
  search.addEventListener("input", () => {
    view.query = search.value.trim().toLowerCase();
    drawList();
  });
  const only = input("checkbox", "", false);
  only.className = "";
  const onlyLabel = n("label", "row zx-only", only, "仅看已启用");
  only.addEventListener("change", () => {
    view.onlyEnabled = only.checked;
    drawList();
  });
  const refreshBtn = btn(
    "刷新目录",
    async () => {
      try {
        catalog = zxCatalog(await admin("catalog/zenmux?refresh=1"));
        catalogLoading = false;
        drawStatus();
        drawList();
        message(
          catalog.stale ? "上游暂不可用，已保留缓存目录" : "模型目录已刷新",
          catalog.stale ? "warning" : "success",
        );
      } catch (e) {
        message(e.message || "刷新目录失败", "error");
      }
    },
    "btn btn-sm",
    "RotateCw",
  );
  const card = box(
    "card card-pad stack zx-section picker-panel",
    box(
      "card-head",
      n("h2", "card-title", "ZenMux 官方模型目录"),
      refreshBtn,
    ),
    box(
      "zx-filters",
      field("组织", orgSel),
      field("路由", routeSel),
      field("搜索", search),
      onlyLabel,
    ),
    statusBox,
    listBox,
  );
  drawRoute();
  drawStatus();
  drawList();
  loadFx();
  loadCatalog();
  return card;
}

const sfFamilyLabels = [
  ["deepseek", "DeepSeek"],
  ["qwen", "通义千问 Qwen"],
  ["glm", "智谱 GLM"],
  ["kimi", "Kimi"],
  ["minimax", "MiniMax"],
  ["other", "其他"],
];
const sfFamilyLabel = (k) =>
  sfFamilyLabels.find(([x]) => x === k)?.[1] || "其他";
const sfCny = (micro) =>
  "¥" +
  (Number(micro || 0) / 1e6).toLocaleString("zh-CN", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 4,
  });
const sfIsPro = (m) =>
  m?.is_pro === true ||
  /^pro\//i.test(String(m?.upstream_model_id || "")) ||
  String(m?.public_model_id || "").startsWith("pro-");
const sfCleanPublicId = (upstream) => {
  const raw = String(upstream || "").trim();
  const last = raw.split("/").pop()?.trim() || "";
  const cleaned = last
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = cleaned || "model";
  return /^pro\//i.test(raw) ? "pro-" + base : base;
};
const sfCleanDisplayName = (upstream) =>
  String(upstream || "")
    .trim()
    .split("/")
    .pop()
    ?.trim() || "";
const sfLooksThinking = (haystack) =>
  /(reasoner|thinking|deepseek-r1|deepseek-v3|deepseek-v4|qwen3|qwq|glm-4\.5|glm-4\.6|glm-4\.7|glm-5|kimi-k2\.[5-9]|minimax-m2)/i.test(
    String(haystack || ""),
  );
const sfInferFamily = (upstream, display) => {
  const hay = (String(upstream || "") + " " + String(display || "")).toLowerCase();
  if (hay.includes("deepseek")) return "deepseek";
  if (hay.includes("qwen") || hay.includes("qwq")) return "qwen";
  if (hay.includes("glm") || hay.includes("zai-org") || hay.includes("zhipu")) return "glm";
  if (hay.includes("kimi") || hay.includes("moonshot")) return "kimi";
  if (hay.includes("minimax")) return "minimax";
  return "other";
};
const sfRates = (m) => {
  const raw = Array.isArray(m?.cost_cny_per_1m) ? m.cost_cny_per_1m : [];
  return [0, 1, 2, 3].map((i) =>
    Math.max(0, Math.round(Number(raw[i]) || 0)),
  );
};
// A zero price is only treated as known when the backend explicitly says so
// (free models) or when at least one rate is positive (legacy payloads).
const sfPriceKnown = (m) =>
  m?.pricing_known === true ||
  (m?.pricing_known !== false && sfRates(m).some((v) => v > 0));
const sfDisplayName = (m) => {
  const base = String(m.display_name || m.public_model_id || "").trim();
  if (!sfIsPro(m) || /·\s*Pro$/i.test(base)) return base;
  return base + " · Pro";
};
const sfLimitText = (label, v) =>
  label + " " + (Number(v) > 0 ? zxTokens(v) : "—");
const tokenLimitText = sfLimitText;
const sfCatalog = (res) => ({
  source: res?.source === "live" ? "live" : "fallback",
  error: typeof res?.error === "string" ? res.error : "",
  endpoint_hint: typeof res?.endpoint_hint === "string" ? res.endpoint_hint : "",
  fetched_at: typeof res?.fetched_at === "string" ? res.fetched_at : null,
  group_key: typeof res?.group_key === "string" ? res.group_key : "siliconflow",
  currency: typeof res?.currency === "string" ? res.currency : "CNY",
  models: Array.isArray(res?.models)
    ? res.models.filter(
        (m) =>
          m &&
          typeof m.public_model_id === "string" &&
          typeof m.upstream_model_id === "string",
      )
    : [],
});

function siliconflowPicker() {
  const orgs = cache.teams.filter((t) => !t.archived_at && !t.deleted_at);
  const view = {
    orgId: orgs[0]?.id || "",
    routeId: "",
    query: "",
    onlyEnabled: false,
    collapsed: new Set(),
  };
  let catalog = {
    source: "fallback",
    error: "",
    endpoint_hint: "",
    fetched_at: null,
    group_key: "siliconflow",
    models: [],
    currency: "CNY",
  };
  let loading = true;
  let loadSeq = 0;
  const listBox = box("stack");
  const statusBox = box("row sf-status");
  const routes = () =>
    cache.routes.filter((r) => {
      if (r.enabled === false) return false;
      const ep = cache.endpoints.find((e) => e.id === r.endpoint_id);
      return ep?.vendor === "siliconflow";
    });
  const grantedFor = (r) =>
    (cache.grants || []).some(
      (g) => g.team_id === view.orgId && g.route_id === r.id && g.enabled,
    );
  const currentRoute = () => {
    const list = routes();
    if (!list.some((r) => r.id === view.routeId))
      view.routeId = list[0]?.id || "";
    return list.find((r) => r.id === view.routeId) || null;
  };
  const registryFor = (m, r) =>
    cache.models.find(
      (x) =>
        x.group_key === r.group_key &&
        (x.public_model_id === m.public_model_id ||
          x.upstream_model_id === m.upstream_model_id),
    );
  const bindingFor = (reg, r) =>
    cache.bindings.find(
      (b) =>
        b.team_id === view.orgId && b.route_id === r.id && b.model === reg.id,
    );
  const bindLocally = (route, target, enabled) => {
    cache.bindings = [
      ...cache.bindings.filter(
        (b) =>
          !(
            b.team_id === view.orgId &&
            b.route_id === route.id &&
            b.model === target.id
          ),
      ),
      {
        team_id: view.orgId,
        route_id: route.id,
        model: target.id,
        group_key: route.group_key,
        enabled,
      },
    ];
  };
  const isPicked = (m, route) => {
    const reg = registryFor(m, route);
    if (!reg || reg.enabled === false) return false;
    return !!bindingFor(reg, route)?.enabled;
  };
  const effectiveModel = (m, route) => {
    const reg = route ? registryFor(m, route) : null;
    if (!reg) return m;
    const regRates = Array.isArray(reg.cost_rates)
      ? [0, 1, 2, 3].map((i) => Math.max(0, Math.round(Number(reg.cost_rates[i]) || 0)))
      : null;
    const regHasKnownPrice = !!regRates && (reg.enabled !== false || regRates.some((v) => v > 0));
    return {
      ...m,
      public_model_id: reg.public_model_id || m.public_model_id,
      display_name: reg.display_name || m.display_name,
      supports_thinking:
        typeof reg.supports_thinking === "boolean"
          ? reg.supports_thinking
          : m.supports_thinking,
      context_window:
        Number(reg.context_window) > 0 ? Number(reg.context_window) : m.context_window,
      max_output_tokens:
        Number(reg.max_output_tokens) > 0
          ? Number(reg.max_output_tokens)
          : m.max_output_tokens,
      pricing_known: sfPriceKnown(m) || regHasKnownPrice,
      cost_cny_per_1m:
        !sfPriceKnown(m) && regRates ? regRates : sfRates(m),
    };
  };
  const mergedCatalogModels = (route) => {
    const base = catalog.models.slice();
    const gKey = route?.group_key || catalog.group_key || "siliconflow";
    const seenUp = new Set(
      base.map((m) => String(m.upstream_model_id || "").toLowerCase()),
    );
    const seenPub = new Set(
      base.map((m) => String(m.public_model_id || "").toLowerCase()),
    );
    const customExtras = [];
    for (const reg of Array.isArray(cache.models) ? cache.models : []) {
      if (!reg || reg.group_key !== gKey) continue;
      const upKey = String(reg.upstream_model_id || "").toLowerCase();
      const pubKey = String(reg.public_model_id || "").toLowerCase();
      if ((upKey && seenUp.has(upKey)) || (pubKey && seenPub.has(pubKey)))
        continue;
      if (upKey) seenUp.add(upKey);
      if (pubKey) seenPub.add(pubKey);
      customExtras.push({
        public_model_id: reg.public_model_id,
        upstream_model_id: reg.upstream_model_id || reg.public_model_id,
        display_name: reg.display_name || reg.public_model_id,
        family: sfInferFamily(reg.upstream_model_id, reg.display_name),
        is_pro: sfIsPro(reg),
        supports_thinking: !!reg.supports_thinking,
        context_window: Number(reg.context_window) || 0,
        max_output_tokens: Number(reg.max_output_tokens) || 0,
        currency: reg.currency || "CNY",
        cost_cny_per_1m: Array.isArray(reg.cost_rates)
          ? [0, 1, 2, 3].map((i) =>
              Math.max(0, Math.round(Number(reg.cost_rates[i]) || 0)),
            )
          : [0, 0, 0, 0],
        pricing_known: true,
        is_custom: true,
      });
    }
    return [...customExtras, ...base];
  };
  const routeSel = select([]);
  routeSel.className = "select sf-route";
  function drawRoute() {
    const list = routes();
    const route = currentRoute();
    routeSel.replaceChildren(...list.map((r) => new Option(routeName(r), r.id)));
    routeSel.value = route?.id || "";
    routeSel.disabled = !list.length;
  }
  function drawStatus() {
    const chips = [];
    const total = mergedCatalogModels(currentRoute()).length;
    if (loading) chips.push(n("span", "tag", "目录加载中…"));
    else if (catalog.source === "live") {
      chips.push(
        n(
          "span",
          "tag",
          "实时目录（共 " +
            total +
            " 个模型）" +
            (catalog.fetched_at ? " · " + date(catalog.fetched_at) : ""),
        ),
      );
      if (catalog.endpoint_hint)
        chips.push(muted("端点 " + catalog.endpoint_hint));
    } else {
      chips.push(n("span", "tag", "兜底目录（共 " + total + " 个模型）"));
    }
    if (!loading && catalog.error) chips.push(muted(catalog.error));
    statusBox.replaceChildren(...chips);
  }
  async function persistAndBindSiliconFlowModel(route, payload, existingModel) {
    if (!view.orgId) throw Error("请先选择组织");
    let target = existingModel || registryFor(payload, route);
    if (!target) {
      const saved = await put("models", payload);
      if (!saved?.id) throw Error("保存模型失败");
      target = { ...payload, id: saved.id };
      cache.models = [...cache.models, target];
    } else {
      const merged = { ...target, ...payload, id: target.id, enabled: true };
      await put("models", merged);
      target = merged;
      cache.models = cache.models.map((x) => (x.id === target.id ? target : x));
    }
    if (!grantedFor(route)) {
      await admin("teams/" + view.orgId + "/bind-route", "POST", {
        route_id: route.id,
        model_ids: [target.id],
        bind_all_enabled_models: false,
      });
      cache.grants = [
        ...(cache.grants || []).filter(
          (g) => !(g.team_id === view.orgId && g.route_id === route.id),
        ),
        {
          team_id: view.orgId,
          route_id: route.id,
          is_exclusive_override: false,
          enabled: true,
        },
      ];
    } else {
      await put("bindings", {
        team_id: view.orgId,
        route_id: route.id,
        model: target.id,
        group_key: route.group_key,
        enabled: true,
      });
    }
    bindLocally(route, target, true);
    const updatedCatalogItem = {
      public_model_id: target.public_model_id,
      upstream_model_id: target.upstream_model_id,
      display_name: target.display_name,
      family: sfInferFamily(target.upstream_model_id, target.display_name),
      is_pro: sfIsPro(target),
      supports_thinking: !!target.supports_thinking,
      context_window: Number(target.context_window) || 0,
      max_output_tokens: Number(target.max_output_tokens) || 0,
      currency: "CNY",
      cost_cny_per_1m: Array.isArray(target.cost_rates) ? target.cost_rates : [0, 0, 0, 0],
      pricing_known: true,
    };
    const idx = catalog.models.findIndex(
      (x) =>
        x.upstream_model_id.toLowerCase() ===
        updatedCatalogItem.upstream_model_id.toLowerCase(),
    );
    if (idx >= 0) {
      catalog.models = catalog.models.map((x, i) =>
        i === idx ? { ...x, ...updatedCatalogItem } : x,
      );
    } else {
      catalog.models = [updatedCatalogItem, ...catalog.models];
    }
    return target;
  }
  function openSiliconFlowModelDrawer({ mode, model, route }) {
    const isCustom = mode === "custom";
    const body = stack();
    const orgName = orgs.find((t) => t.id === view.orgId)?.name || view.orgId;
    body.append(
      box(
        "sf-drawer-hint stack",
        n("strong", "", orgName + " · " + routeName(route)),
        muted(
          isCustom
            ? "填写上游模型 ID 与 CNY 单价，确认后入库并绑定当前线路。"
            : "填写单价或勾选免费模型，确认后入库并启用。",
        ),
      ),
    );
    const upstreamInput = input("text", model?.upstream_model_id || "");
    upstreamInput.placeholder = "如 Pro/deepseek-ai/DeepSeek-V4 或 Qwen/Qwen3.5-397B-A17B";
    if (!isCustom) upstreamInput.disabled = true;
    const publicInput = input("text", model?.public_model_id || "");
    publicInput.placeholder = "自动推导，如 deepseek-v4";
    const displayInput = input(
      "text",
      model ? sfDisplayName(model) : "",
    );
    displayInput.placeholder = "自动推导，如 DeepSeek-V4";
    const ctxInput = num(
      Number(model?.context_window) > 0 ? Number(model.context_window) : 128000,
    );
    const outInput = num(
      Number(model?.max_output_tokens) > 0 ? Number(model.max_output_tokens) : 8192,
    );
    const currencyInput = input("text", "CNY");
    currencyInput.disabled = true;
    const thinkingCheck = check("支持推理", !!model?.supports_thinking);
    const freeCheck = check("确认免费模型 ¥0", false);
    const rateInputs = units.map(() => amount(0));
    const rateGrid = box(
      "price-grid-4",
      rateInputs.map((x, i) => field(units[i], x)),
    );
    const syncFreeState = () => {
      const isFree = checked(freeCheck);
      for (const x of rateInputs) {
        if (isFree) x.value = "0";
        x.disabled = isFree;
      }
    };
    freeCheck.querySelector("input").addEventListener("change", syncFreeState);
    if (isCustom) {
      let pubTouched = false;
      let nameTouched = false;
      let thinkTouched = false;
      publicInput.addEventListener("input", () => {
        pubTouched = publicInput.value.trim().length > 0;
      });
      displayInput.addEventListener("input", () => {
        nameTouched = displayInput.value.trim().length > 0;
      });
      thinkingCheck.querySelector("input").addEventListener("change", () => {
        thinkTouched = true;
      });
      upstreamInput.addEventListener("input", () => {
        const up = upstreamInput.value.trim();
        if (!up) return;
        if (!pubTouched) publicInput.value = sfCleanPublicId(up);
        if (!nameTouched) displayInput.value = sfCleanDisplayName(up);
        if (!thinkTouched)
          thinkingCheck.querySelector("input").checked = sfLooksThinking(up);
      });
    }
    body.append(
      field("上游模型 ID", upstreamInput),
      field("公开模型 ID", publicInput),
      field("显示名称", displayInput),
      field("上下文窗口", ctxInput),
      row(
        ...[128000, 200000, 1000000].map((v) =>
          btn(v === 1e6 ? "1M" : v / 1000 + "K", () => {
            ctxInput.value = v;
          }),
        ),
      ),
      field("最大输出 Token", outInput),
      field("币种", currencyInput),
      row(thinkingCheck, freeCheck),
      "单价 · CNY / 百万 Token（采购价与结算价同步生效）",
      rateGrid,
    );
    drawer(
      isCustom ? "手动添加硅基流动模型" : "填价并启用模型",
      body,
      async () => {
        const upstreamId = upstreamInput.value.trim();
        const publicId = publicInput.value.trim() || sfCleanPublicId(upstreamId);
        const displayName = displayInput.value.trim() || sfCleanDisplayName(upstreamId) || publicId;
        if (!upstreamId) {
          message("请填写上游模型 ID", "error");
          return false;
        }
        if (!publicId) {
          message("请填写公开模型 ID", "error");
          return false;
        }
        const isFree = checked(freeCheck);
        const parsedRates = isFree ? [0, 0, 0, 0] : rateInputs.map((x) => micro(x));
        if (parsedRates.some((v) => !Number.isFinite(v) || v < 0)) {
          message("单价不能为负数", "error");
          return false;
        }
        if (!isFree && parsedRates.every((v) => v === 0)) {
          message("请填写至少一项单价，或勾选「确认免费模型 ¥0」", "error");
          return false;
        }
        const contextWindow = Math.max(1, Math.round(Number(ctxInput.value) || 128000));
        const maxOutput = Math.max(1, Math.round(Number(outInput.value) || 8192));
        const existingReg = model ? registryFor(model, route) : registryFor({ public_model_id: publicId, upstream_model_id: upstreamId }, route);
        const payload = {
          public_model_id: publicId,
          upstream_model_id: upstreamId,
          display_name: displayName,
          supports_thinking: checked(thinkingCheck),
          group_key: route.group_key || catalog.group_key || "siliconflow",
          context_window: contextWindow,
          max_output_tokens: maxOutput,
          cost_version: Number(existingReg?.cost_version) > 0 ? Number(existingReg.cost_version) : 1,
          billing_version: Number(existingReg?.billing_version) > 0 ? Number(existingReg.billing_version) : 1,
          currency: "CNY",
          cost_rates: parsedRates,
          billing_rates: parsedRates,
          enabled: true,
        };
        await persistAndBindSiliconFlowModel(route, payload, existingReg);
        drawStatus();
        drawList();
        return { displayName };
      },
      isCustom ? "添加并启用" : "填价并启用",
      () => {
        message(
          isCustom ? "已添加并启用模型" : "已填价并启用模型",
          "success",
        );
      },
    );
  }
  function modelRow(rawModel, route) {
    const m = effectiveModel(rawModel, route);
    const cb = input("checkbox", "", false);
    cb.className = "sf-check";
    cb.checked = isPicked(m, route);
    cb.setAttribute("aria-label", sfDisplayName(m));
    const pro = sfIsPro(m);
    const rates = sfRates(m);
    const known = sfPriceKnown(m);
    const free = known && rates.every((v) => v === 0);
    const price = !known ? "待填定价" : free ? "免费" : sfCny(rates[0]) + " / " + sfCny(rates[3]);
    const rowEl = n(
      "label",
      "sf-row" + (known ? "" : " sf-row-unknown"),
      cb,
      box(
        "sf-main",
        n(
          "strong",
          "sf-name",
          m.display_name || m.public_model_id,
          pro ? n("span", "tag sf-pro", "Pro") : null,
        ),
        n("code", "sf-id", m.public_model_id),
        muted("上游 " + m.upstream_model_id),
      ),
      box(
        "sf-limits",
        muted(sfLimitText("上下文", m.context_window)),
        muted(sfLimitText("输出", m.max_output_tokens)),
      ),
      m.supports_thinking
        ? n("span", "tag sf-tag", "推理")
        : n("span", "sf-no-tag", ""),
      box(
        "sf-price",
        n("strong", "sf-cny" + (known ? "" : " sf-cny-unknown"), price),
        muted(known ? "CNY · 百万 Token" : "勾选就地填价"),
      ),
    );
    rowEl.title = known
      ? "每百万 Token 输入 / 输出：" +
        price +
        " CNY · 上游模型 " +
        m.upstream_model_id
      : "该模型暂无官方公开定价，勾选后可就地填写单价并一键启用 · 上游模型 " +
        m.upstream_model_id;
    cb.addEventListener("change", () => toggleModel(m, route, cb));
    return rowEl;
  }
  async function toggleModel(m, route, cb) {
    const want = cb.checked;
    if (want && !sfPriceKnown(m)) {
      cb.checked = false;
      if (!view.orgId) {
        message("请先选择组织", "error");
        return;
      }
      openSiliconFlowModelDrawer({ mode: "price", model: m, route });
      return;
    }
    cb.disabled = true;
    try {
      if (!view.orgId) throw Error("请先选择组织");
      const reg = registryFor(m, route);
      let target = reg;
      if (want) {
        if (!target) {
          const rates = sfRates(m);
          const payload = {
            public_model_id: m.public_model_id,
            upstream_model_id: m.upstream_model_id,
            display_name: sfDisplayName(m),
            supports_thinking: !!m.supports_thinking,
            group_key: route.group_key || catalog.group_key || "siliconflow",
            context_window:
              Number(m.context_window) > 0
                ? Math.round(Number(m.context_window))
                : 128000,
            max_output_tokens:
              Number(m.max_output_tokens) > 0
                ? Math.round(Number(m.max_output_tokens))
                : 8192,
            cost_version: 1,
            billing_version: 1,
            currency: "CNY",
            cost_rates: rates,
            billing_rates: rates,
            enabled: true,
          };
          const saved = await put("models", payload);
          if (!saved?.id) throw Error("保存模型失败");
          target = { ...payload, id: saved.id };
          cache.models = [...cache.models, target];
        } else if (target.enabled === false) {
          await put("models", { ...target, enabled: true });
          target = { ...target, enabled: true };
          cache.models = cache.models.map((x) =>
            x.id === target.id ? target : x,
          );
        }
        if (!grantedFor(route)) {
          await admin("teams/" + view.orgId + "/bind-route", "POST", {
            route_id: route.id,
            model_ids: [target.id],
            bind_all_enabled_models: false,
          });
          cache.grants = [
            ...(cache.grants || []).filter(
              (g) => !(g.team_id === view.orgId && g.route_id === route.id),
            ),
            {
              team_id: view.orgId,
              route_id: route.id,
              is_exclusive_override: false,
              enabled: true,
            },
          ];
        } else {
          await put("bindings", {
            team_id: view.orgId,
            route_id: route.id,
            model: target.id,
            group_key: route.group_key,
            enabled: true,
          });
        }
        bindLocally(route, target, true);
      } else {
        if (!target) throw Error("模型尚未注册");
        await put("bindings", {
          team_id: view.orgId,
          route_id: route.id,
          model: target.id,
          group_key: route.group_key,
          enabled: false,
        });
        bindLocally(route, target, false);
      }
      drawList();
    } catch (e) {
      cb.checked = !want;
      cb.disabled = false;
      message(e.message || "操作失败", "error");
    }
  }
  function drawList() {
    const route = currentRoute();
    if (!orgs.length) {
      listBox.replaceChildren(emptyState("暂无可用组织"));
      return;
    }
    if (!route) {
      listBox.replaceChildren(
        emptyState(
          "暂无可用硅基流动上游线路",
          btn("前往上游渠道与路由", () => go(1)),
        ),
      );
      return;
    }
    if (loading) {
      listBox.replaceChildren(emptyState("正在加载模型目录…"));
      return;
    }
    const q = view.query;
    const allItems = mergedCatalogModels(route);
    const models = allItems.filter((m) => {
      if (view.onlyEnabled && !isPicked(m, route)) return false;
      if (!q) return true;
      return [m.display_name, m.public_model_id, m.upstream_model_id, sfFamilyLabel(m.family)].some(
        (x) => String(x || "").toLowerCase().includes(q),
      );
    });
    if (!models.length) {
      listBox.replaceChildren(
        emptyState(allItems.length ? "没有匹配的模型" : "目录暂无可选模型"),
      );
      return;
    }
    const grouped = new Map();
    for (const m of models) {
      const k = sfFamilyLabels.some(([x]) => x === m.family) ? m.family : "other";
      if (!grouped.has(k)) grouped.set(k, []);
      grouped.get(k).push(m);
    }
    const sections = sfFamilyLabels
      .filter(([k]) => grouped.has(k))
      .map(([k, label]) => {
        const items = grouped.get(k);
        const d = n("details", "sf-vendor");
        d.open = !view.collapsed.has(k);
        d.append(
          n(
            "summary",
            "sf-vendor-head",
            icon("ChevronRight"),
            n("strong", "", label),
            muted(items.length + " 个模型"),
          ),
          box("sf-rows", items.map((m) => modelRow(m, route))),
        );
        d.addEventListener("toggle", () => {
          if (d.open) view.collapsed.delete(k);
          else view.collapsed.add(k);
        });
        return d;
      });
    listBox.replaceChildren(box("card sf-card", sections));
  }
  async function loadCatalog() {
    const ticket = ++loadSeq;
    const route = currentRoute();
    loading = true;
    drawStatus();
    drawList();
    try {
      const qs = route?.id ? "?route_id=" + encodeURIComponent(route.id) : "";
      const next = sfCatalog(await admin("catalog/siliconflow" + qs));
      if (ticket !== loadSeq) return;
      catalog = next;
    } catch (e) {
      if (ticket !== loadSeq) return;
      catalog = {
        source: "fallback",
        error: e.message || "目录加载失败",
        endpoint_hint: "",
        fetched_at: null,
        group_key: "siliconflow",
        models: [],
        currency: "CNY",
      };
      message(e.message || "硅基流动目录加载失败", "error");
    }
    loading = false;
    drawStatus();
    drawList();
  }
  const orgSel = select(
    orgs.map((t) => [t.id, t.name]),
    view.orgId,
  );
  orgSel.className = "select sf-org";
  orgSel.onchange = () => {
    const prevRoute = view.routeId;
    view.orgId = orgSel.value;
    view.routeId = "";
    drawRoute();
    if (view.routeId !== prevRoute) loadCatalog();
    else drawList();
  };
  routeSel.onchange = () => {
    view.routeId = routeSel.value;
    loadCatalog();
  };
  const search = n("input", "input sf-search");
  search.type = "search";
  search.placeholder = "搜索名称、ID 或厂商";
  search.setAttribute("aria-label", "搜索硅基流动模型");
  search.addEventListener("input", () => {
    view.query = search.value.trim().toLowerCase();
    drawList();
  });
  const only = input("checkbox", "", false);
  only.className = "";
  const onlyLabel = n("label", "row sf-only", only, "仅看已启用");
  only.addEventListener("change", () => {
    view.onlyEnabled = only.checked;
    drawList();
  });
  const addCustom = btn(
    "手动添加模型",
    () => {
      const route = currentRoute();
      if (!view.orgId) return message("请先选择组织", "error");
      if (!route) return message("请先配置可用硅基流动线路", "error");
      openSiliconFlowModelDrawer({ mode: "custom", model: null, route });
    },
    "btn btn-primary btn-sm sf-add-custom",
    "Plus",
  );
  const refresh = btn(
    "刷新硅基流动目录",
    async () => {
      await loadCatalog();
      const total = mergedCatalogModels(currentRoute()).length;
      message(
        catalog.source === "live"
          ? "硅基流动目录已刷新（共 " + total + " 个模型）"
          : catalog.error || "当前显示兜底目录",
        catalog.source === "live" ? "success" : "warning",
      );
    },
    "btn btn-sm",
    "RotateCw",
  );
  const card = box(
    "card card-pad stack sf-section picker-panel",
    box(
      "card-head",
      n("h2", "card-title", "硅基流动官方模型目录"),
      row(addCustom, refresh),
    ),
    box(
      "sf-filters",
      field("组织", orgSel),
      field("线路", routeSel),
      field("搜索", search),
      onlyLabel,
    ),
    statusBox,
    listBox,
  );
  drawRoute();
  drawStatus();
  drawList();
  loadCatalog();
  return card;
}

function hybridTemplateCard() {
  const card = box("stack ht-section picker-panel");
  const ticket = seq;
  const enabledRoutes = () => cache.routes.filter((r) => r.enabled !== false);
  const isOverseas = (r) => {
    const ep = cache.endpoints.find((e) => e.id === r.endpoint_id);
    return (
      ep?.vendor === "zenmux" ||
      ep?.vendor === "openrouter" ||
      r.group_key === "overseas_premium" ||
      r.group_key === "zenmux" ||
      r.group_key === "openrouter"
    );
  };
  const isDomestic = (r) => {
    const ep = cache.endpoints.find((e) => e.id === r.endpoint_id);
    return (
      ep?.vendor === "siliconflow" ||
      r.group_key === "siliconflow" ||
      r.group_key === "domestic_default"
    );
  };
  card.append(panel("全局混合路由模板", null, muted("加载模板中…")));
  async function load() {
    try {
      const res = await admin("hybrid-routing-template");
      if (ticket !== seq || !card.isConnected) return;
      const data = res && !Array.isArray(res) ? res : {};
      const list = enabledRoutes();
      const overseasList = list.filter(isOverseas);
      const domesticList = list.filter(isDomestic);
      const overseasDefault =
        data.overseas_route_id || overseasList[0]?.id || "";
      const backupDefault =
        data.overseas_backup_route_id &&
        data.overseas_backup_route_id !== overseasDefault
          ? data.overseas_backup_route_id
          : "";
      const domesticDefault =
        data.domestic_route_id || domesticList[0]?.id || "";
      const state = {
        overseas_route_id: overseasDefault,
        overseas_backup_route_id: backupDefault,
        domestic_route_id: domesticDefault,
        failover_mode: failoverModes.some(([k]) => k === data.failover_mode)
          ? data.failover_mode
          : "strict_single",
        overseas: new Set(Array.isArray(data.overseas_model_ids) ? data.overseas_model_ids : []),
        domestic: new Set(Array.isArray(data.domestic_model_ids) ? data.domestic_model_ids : []),
      };
      const routeOpts = (label, routes) => [
        ["", label],
        ...routes.map((r) => [r.id, routeName(r)]),
      ];
      const overseasSel = select(
        routeOpts("请选择海外主线路", overseasList),
        state.overseas_route_id,
      );
      const backupSel = select(
        routeOpts("不启用海外备用线路", overseasList),
        state.overseas_backup_route_id,
      );
      const domesticSel = select(
        routeOpts("请选择国内线路", domesticList),
        state.domestic_route_id,
      );
      const modeSel = select(failoverModes, state.failover_mode);
      const routeById = (id) => list.find((r) => r.id === id) || null;
      const hasToken = (set, m) => set.has(m.public_model_id) || set.has(m.id);
      const setToken = (set, m, on) => {
        set.delete(m.public_model_id);
        set.delete(m.id);
        if (on) set.add(m.public_model_id);
      };
      function pool(title, routes, set) {
        const keys = new Set(routes.map((r) => r.group_key));
        const seen = new Set();
        const models = routes.length
          ? cache.models.filter((m) => {
              if (m.enabled === false || !keys.has(m.group_key)) return false;
              if (seen.has(m.public_model_id)) return false;
              seen.add(m.public_model_id);
              return true;
            })
          : [];
        const items = models.length
          ? box(
              "model-check-grid",
              models.map((m) => {
                const l = check(
                  (m.display_name || m.public_model_id) + " · " + m.public_model_id,
                  hasToken(set, m),
                );
                l.firstChild.addEventListener("change", () => {
                  setToken(set, m, l.firstChild.checked);
                });
                return l;
              }),
            )
          : muted(
              routes.length ? "该线路暂无已启用模型" : "请先选择线路",
            );
        return box(
          "stack ht-pool",
          n("strong", "", title),
          muted(
            routes.length
              ? routes.map((r) => group(r.group_key)).join(" / ")
              : "未选择线路",
          ),
          items,
        );
      }
      const pools = box("two-col-grid ht-pools");
      function drawPools() {
        const primary = routeById(state.overseas_route_id);
        const backup = routeById(state.overseas_backup_route_id);
        const domestic = routeById(state.domestic_route_id);
        pools.replaceChildren(
          pool("海外模型池", [primary, backup].filter(Boolean), state.overseas),
          pool("国内模型池", domestic ? [domestic] : [], state.domestic),
        );
      }
      overseasSel.onchange = () => {
        state.overseas_route_id = overseasSel.value;
        if (state.overseas_backup_route_id === state.overseas_route_id) {
          state.overseas_backup_route_id = "";
          backupSel.value = "";
        }
        drawPools();
      };
      backupSel.onchange = () => {
        state.overseas_backup_route_id = backupSel.value;
        drawPools();
      };
      domesticSel.onchange = () => {
        state.domestic_route_id = domesticSel.value;
        drawPools();
      };
      modeSel.onchange = () => {
        state.failover_mode = modeSel.value;
      };
      const save = btn(
        "保存全局模板",
        async () => {
          const ov = overseasSel.value || null;
          const backup = backupSel.value || null;
          const dom = domesticSel.value || null;
          if (ov && ov === dom) throw Error("海外与国内线路不能相同");
          if (backup && (backup === ov || backup === dom))
            throw Error("海外备用线路不能与主线路或国内线路相同");
          const body = {
            overseas_route_id: ov,
            overseas_backup_route_id: backup,
            domestic_route_id: dom,
            failover_mode: modeSel.value,
            overseas_model_ids: [...state.overseas],
            domestic_model_ids: [...state.domestic],
          };
          const saved = await admin("hybrid-routing-template", "PUT", body);
          if (ticket !== seq || !card.isConnected) return;
          const next = saved && !Array.isArray(saved) ? saved : body;
          state.overseas_route_id = next.overseas_route_id || "";
          state.overseas_backup_route_id = next.overseas_backup_route_id || "";
          state.domestic_route_id = next.domestic_route_id || "";
          state.failover_mode = next.failover_mode || state.failover_mode;
          state.overseas = new Set(Array.isArray(next.overseas_model_ids) ? next.overseas_model_ids : []);
          state.domestic = new Set(Array.isArray(next.domestic_model_ids) ? next.domestic_model_ids : []);
          overseasSel.value = state.overseas_route_id;
          backupSel.value = state.overseas_backup_route_id;
          domesticSel.value = state.domestic_route_id;
          modeSel.value = state.failover_mode;
          drawPools();
          message("全局混合路由模板已保存");
        },
        "btn btn-sm",
        "Check",
      );
      drawPools();
      card.replaceChildren(
        panel(
          "全局混合路由模板",
          save,
          pair(
            field("默认海外主线路（ZenMux / OpenRouter）", overseasSel),
            field("海外备用线路（可选）", backupSel),
          ),
          pair(
            field("默认国内线路（硅基流动）", domesticSel),
            field("默认主备切换模式", modeSel),
          ),
          pools,
          n("small", "muted ht-note", "保存后可在组织详情或新建组织时一键应用"),
        ),
      );
    } catch (e) {
      if (ticket !== seq || !card.isConnected) return;
      card.replaceChildren(
        panel(
          "全局混合路由模板",
          btn("重试", load, "btn btn-sm", "RotateCw"),
          muted("模板加载失败，请稍后重试"),
        ),
      );
    }
  }
  load();
  return card;
}

function zenmux() {
  const tabs = [
    ["zenmux", "ZenMux"],
    ["openrouter", "OpenRouter"],
    ["siliconflow", "硅基流动"],
    ["hybrid", "全局混合路由模板"],
  ];
  const panels = {
    zenmux: zenmuxPicker(),
    openrouter: openrouterPicker(),
    siliconflow: siliconflowPicker(),
    hybrid: hybridTemplateCard(),
  };
  const buttons = new Map();
  const show = (key) => {
    for (const [k, el] of buttons) {
      const on = k === key;
      el.classList.toggle("active", on);
      el.setAttribute("aria-selected", on ? "true" : "false");
    }
    for (const [k, el] of Object.entries(panels)) el.hidden = k !== key;
  };
  const tabBar = box("subtabs picker-tabs");
  tabBar.setAttribute("role", "tablist");
  for (const [key, label] of tabs) {
    const b = n("button", "subtab-btn", label);
    b.type = "button";
    b.setAttribute("role", "tab");
    b.addEventListener("click", () => show(key));
    buttons.set(key, b);
    tabBar.append(b);
  }
  main.append(
    head(pages[7]),
    tabBar,
    box("picker-panels", Object.values(panels)),
  );
  show("zenmux");
}

const orVendorLabels = {
  anthropic: "Anthropic",
  openai: "OpenAI",
  google: "Google",
  deepseek: "DeepSeek",
  "meta-llama": "Meta",
  meta: "Meta",
  mistralai: "Mistral",
  mistral: "Mistral",
  qwen: "通义千问 Qwen",
  alibaba: "通义千问 Qwen",
  "x-ai": "xAI",
  xai: "xAI",
  moonshotai: "Moonshot",
  moonshot: "Moonshot",
  minimax: "MiniMax",
  "z-ai": "智谱 GLM",
  zhipu: "智谱 GLM",
  cohere: "Cohere",
  perplexity: "Perplexity",
  nvidia: "NVIDIA",
  microsoft: "Microsoft",
  amazon: "Amazon",
  "amazon-bedrock": "Amazon",
  baidu: "百度",
  bytedance: "字节跳动",
  tencent: "腾讯",
};
const orVendorKey = (m) => {
  const raw = m.vendor || String(m.id || "").split("/")[0] || "";
  const k = String(raw).toLowerCase();
  return k === "openrouter" ? "" : k || "other";
};
const orVendorLabel = (k) =>
  orVendorLabels[k] || (k && k !== "other" ? k.charAt(0).toUpperCase() + k.slice(1) : "其他");
const orCny = (micro) =>
  "¥" +
  (Number(micro || 0) / 1e6).toLocaleString("zh-CN", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
const orCatalog = (res) => {
  const fxRaw = Number(res?.fx_cny_micro_per_unit);
  return {
    fetched_at: typeof res?.fetched_at === "string" ? res.fetched_at : null,
    stale: !!res?.stale,
    fx_micro: Number.isFinite(fxRaw) && fxRaw > 0 ? fxRaw : null,
    models: Array.isArray(res?.models)
      ? res.models.filter((m) => {
          if (!m || typeof m.id !== "string") return false;
          const raw = String(m.vendor || m.id.split("/")[0] || "").toLowerCase();
          return raw !== "openrouter";
        })
      : [],
  };
};

function openrouterPicker() {
  const orgs = cache.teams.filter((t) => !t.archived_at && !t.deleted_at);
  const view = {
    orgId: orgs[0]?.id || "",
    routeId: "",
    query: "",
    onlyEnabled: false,
    collapsed: new Set(),
  };
  let catalog = {
    fetched_at: null,
    stale: false,
    fx_micro: null,
    models: [],
  };
  let loading = true;
  const listBox = box("stack");
  const statusBox = box("row or-status");
  const routes = () =>
    cache.routes.filter((r) => {
      const ep = cache.endpoints.find((e) => e.id === r.endpoint_id);
      const kind =
        ep?.vendor === "openrouter" || r.group_key === "openrouter";
      return kind && r.enabled !== false;
    });
  const grantedFor = (r) =>
    (cache.grants || []).some(
      (g) => g.team_id === view.orgId && g.route_id === r.id && g.enabled,
    );
  const currentRoute = () => {
    const list = routes();
    if (!list.some((r) => r.id === view.routeId))
      view.routeId = list[0]?.id || "";
    return list.find((r) => r.id === view.routeId) || null;
  };
  const groupKeyFor = (r) => r.group_key || "openrouter";
  const registryFor = (m, r) =>
    cache.models.find(
      (x) =>
        x.public_model_id === m.id && x.group_key === groupKeyFor(r),
    );
  const bindingFor = (reg, r) =>
    cache.bindings.find(
      (b) =>
        b.team_id === view.orgId && b.route_id === r.id && b.model === reg.id,
    );
  const bindLocally = (route, target, enabled) => {
    cache.bindings = [
      ...cache.bindings.filter(
        (b) =>
          !(
            b.team_id === view.orgId &&
            b.route_id === route.id &&
            b.model === target.id
          ),
      ),
      {
        team_id: view.orgId,
        route_id: route.id,
        model: target.id,
        group_key: groupKeyFor(route),
        enabled,
      },
    ];
  };
  async function reloadAccess() {
    try {
      const [grants, bindings] = await Promise.all([
        admin("grants"),
        admin("bindings"),
      ]);
      if (Array.isArray(grants)) cache.grants = grants;
      if (Array.isArray(bindings)) cache.bindings = bindings;
    } catch {
      /* keep local state */
    }
  }
  async function bindAll(route) {
    const res = await admin("teams/" + view.orgId + "/bind-route", "POST", {
      route_id: route.id,
      bind_all_enabled_models: true,
    });
    await reloadAccess();
    drawList();
    message("已接入线路并绑定 " + (res?.bound_models_count ?? 0) + " 个模型");
  }
  const isPicked = (m, r) => {
    const reg = registryFor(m, r);
    if (!reg || reg.enabled === false) return false;
    return !!bindingFor(reg, r)?.enabled;
  };
  const validRates = (v) =>
    Array.isArray(v) &&
    v.length === 4 &&
    v.every((x) => Number.isFinite(Number(x)) && Number(x) >= 0);

  const routeSel = select([]);
  function drawRoute() {
    const list = routes();
    const route = currentRoute();
    routeSel.replaceChildren(...list.map((r) => new Option(routeName(r), r.id)));
    routeSel.value = route?.id || "";
    routeSel.disabled = !list.length;
  }
  function drawStatus() {
    const chips = [];
    if (catalog.fx_micro)
      chips.push(
        n(
          "span",
          "tag or-rate-tag",
          "1 USD = " + (catalog.fx_micro / 1e6).toFixed(4) + " CNY",
        ),
      );
    else if (!loading) chips.push(n("span", "tag", "暂无实时汇率"));
    if (loading) chips.push(n("span", "tag", "目录加载中…"));
    else if (catalog.stale && catalog.fetched_at)
      chips.push(n("span", "tag", "缓存目录 · " + date(catalog.fetched_at)));
    else if (catalog.fetched_at)
      chips.push(muted("目录更新于 " + date(catalog.fetched_at)));
    statusBox.replaceChildren(...chips);
  }
  function modelRow(m, route, rate) {
    const cb = input("checkbox", "", false);
    cb.className = "or-check";
    cb.checked = isPicked(m, route);
    cb.setAttribute("aria-label", m.name || m.id);
    const cost = validRates(m.cost_usd_per_1m) ? m.cost_usd_per_1m : null;
    const pick = (i) => Number(cost?.[i]) || 0;
    const free = cost != null && cost.every((x) => !(Number(x) > 0));
    const usd =
      cost == null ? "待填定价" : free ? "免费" : zxUsd(pick(0)) + " / " + zxUsd(pick(3));
    const cnyRates =
      cost == null || free
        ? null
        : validRates(m.cost_cny_per_1m)
          ? m.cost_cny_per_1m
          : rate == null
            ? null
            : [0, 1, 2, 3].map((i) => Math.round(pick(i) * rate));
    const cny =
      cost == null
        ? "—"
        : free
          ? "免费"
          : cnyRates == null
            ? "—"
            : orCny(cnyRates[0]) + " / " + orCny(cnyRates[3]);
    const tags = [];
    if (m.supports_thinking)
      tags.push(n("span", "tag or-tag", "推理"));
    if (m.supports_vision) tags.push(n("span", "tag or-tag", "视觉"));
    const rowEl = n(
      "label",
      "or-row",
      cb,
      box(
        "or-main",
        n("strong", "or-name", m.name || m.id),
        n("code", "or-id", m.id),
      ),
      box(
        "or-limits",
        muted(tokenLimitText("上下文", m.context_window)),
        muted(tokenLimitText("输出", m.max_output_tokens)),
      ),
      box(
        "or-tags",
        ...(tags.length ? tags : [n("span", "or-no-tag", "")]),
      ),
      box(
        "or-price",
        n("strong", "or-usd", usd),
        muted(
          cost == null
            ? "官方未公布"
            : free
              ? "USD · 百万 Token"
              : cnyRates == null
                ? "暂无汇率"
                : "≈ " + cny,
        ),
      ),
    );
    rowEl.title =
      cost == null
        ? "该模型暂无官方公开定价 · 模型 " + m.id
        : "每百万 Token 输入 / 输出：" +
          usd +
          (cnyRates == null ? "" : "（折合 " + cny + "）");
    cb.addEventListener("change", () => toggleModel(m, route, cb));
    return rowEl;
  }
  async function toggleModel(m, route, cb) {
    const want = cb.checked;
    cb.disabled = true;
    try {
      const reg = registryFor(m, route);
      let target = reg;
      if (want) {
        if (!target) {
          const rates = [0, 1, 2, 3].map((i) =>
            Math.max(0, Math.round(Number(m.cost_usd_per_1m?.[i]) || 0)),
          );
          let billing;
          if (validRates(m.cost_cny_per_1m)) {
            billing = m.cost_cny_per_1m.map((x) =>
              Math.max(0, Math.round(Number(x) || 0)),
            );
          } else if (catalog.fx_micro) {
            billing = zxConvert(rates, catalog.fx_micro);
          } else {
            throw Error("暂无可用实时汇率，请先在账单页刷新汇率");
          }
          const payload = {
            public_model_id: m.id,
            upstream_model_id: m.id,
            display_name: m.name || m.id,
            supports_thinking: !!m.supports_thinking,
            group_key: groupKeyFor(route),
            context_window:
              Number(m.context_window) > 0
                ? Math.round(Number(m.context_window))
                : 128000,
            max_output_tokens:
              Number(m.max_output_tokens) > 0
                ? Math.round(Number(m.max_output_tokens))
                : 8192,
            cost_version: 1,
            billing_version: 1,
            currency: "USD",
            cost_rates: rates,
            billing_rates: billing,
            enabled: true,
          };
          const saved = await put("models", payload);
          if (!saved?.id) throw Error("保存模型失败");
          target = { ...payload, id: saved.id };
          cache.models = [...cache.models, target];
        } else if (target.enabled === false) {
          await put("models", { ...target, enabled: true });
          target = { ...target, enabled: true };
          cache.models = cache.models.map((x) =>
            x.id === target.id ? target : x,
          );
        }
        if (!grantedFor(route)) {
          await admin("teams/" + view.orgId + "/bind-route", "POST", {
            route_id: route.id,
            model_ids: [target.id],
            bind_all_enabled_models: false,
          });
          cache.grants = [
            ...(cache.grants || []).filter(
              (g) => !(g.team_id === view.orgId && g.route_id === route.id),
            ),
            {
              team_id: view.orgId,
              route_id: route.id,
              is_exclusive_override: false,
              enabled: true,
            },
          ];
        } else {
          await put("bindings", {
            team_id: view.orgId,
            route_id: route.id,
            model: target.id,
            group_key: groupKeyFor(route),
            enabled: true,
          });
        }
        bindLocally(route, target, true);
      } else {
        if (!target) throw Error("模型尚未注册");
        await put("bindings", {
          team_id: view.orgId,
          route_id: route.id,
          model: target.id,
          group_key: groupKeyFor(route),
          enabled: false,
        });
        bindLocally(route, target, false);
      }
      drawList();
    } catch (e) {
      cb.checked = !want;
      cb.disabled = false;
      message(e.message || "操作失败", "error");
    }
  }
  function drawList() {
    const route = currentRoute();
    if (!orgs.length) {
      listBox.replaceChildren(emptyState("暂无可用组织"));
      return;
    }
    if (!route) {
      listBox.replaceChildren(
        emptyState(
          "暂无可用 OpenRouter 上游线路",
          btn("前往上游渠道与路由", () => go(1)),
        ),
      );
      return;
    }
    const banner = grantedFor(route)
      ? null
      : box(
          "card card-pad row or-banner",
          muted("该组织尚未接入此线路"),
          btn(
            "一键接入并绑定全部已启用模型",
            () => bindAll(route),
            "btn btn-sm",
            "Route",
          ),
        );
    if (loading) {
      listBox.replaceChildren(
        ...[banner, emptyState("正在加载 OpenRouter 模型目录…")].filter(Boolean),
      );
      return;
    }
    const q = view.query;
    const models = catalog.models.filter((m) => {
      if (view.onlyEnabled && !isPicked(m, route)) return false;
      if (!q) return true;
      const k = orVendorKey(m);
      return [m.name, m.id, m.vendor, k, orVendorLabel(k)].some((x) =>
        String(x || "").toLowerCase().includes(q),
      );
    });
    if (!models.length) {
      listBox.replaceChildren(
        ...[
          banner,
          emptyState(
            catalog.models.length ? "没有匹配的模型" : "目录暂无可选模型",
            catalog.models.length
              ? null
              : btn("刷新 OpenRouter 目录", loadCatalog, "btn btn-sm", "RotateCw"),
          ),
        ].filter(Boolean),
      );
      return;
    }
    const grouped = new Map();
    for (const m of models) {
      const k = orVendorKey(m);
      if (!grouped.has(k)) grouped.set(k, []);
      grouped.get(k).push(m);
    }
    const rate = catalog.fx_micro ? catalog.fx_micro / 1e6 : null;
    const keys = [...grouped.keys()].sort((a, b) =>
      orVendorLabel(a).localeCompare(orVendorLabel(b), "zh-CN"),
    );
    const sections = keys.map((k) => {
      const items = grouped.get(k);
      const d = n("details", "or-vendor");
      d.open = !view.collapsed.has(k);
      const sum = n(
        "summary",
        "or-vendor-head",
        icon("ChevronRight"),
        n("strong", "", orVendorLabel(k)),
        muted(items.length + " 个模型"),
      );
      d.append(
        sum,
        box(
          "or-rows",
          items.map((m) => modelRow(m, route, rate)),
        ),
      );
      d.addEventListener("toggle", () => {
        if (d.open) view.collapsed.delete(k);
        else view.collapsed.add(k);
      });
      return d;
    });
    listBox.replaceChildren(
      ...[banner, box("card or-card", sections)].filter(Boolean),
    );
  }
  async function loadCatalog() {
    loading = true;
    drawStatus();
    drawList();
    try {
      catalog = orCatalog(await admin("catalog/openrouter"));
      loading = false;
      drawStatus();
      drawList();
    } catch (e) {
      loading = false;
      catalog = { fetched_at: null, stale: false, fx_micro: null, models: [] };
      message(e.message || "OpenRouter 模型目录加载失败", "error");
      drawStatus();
      listBox.replaceChildren(
        emptyState(
          "模型目录暂不可用",
          btn("重试", loadCatalog, "btn btn-sm", "RotateCw"),
        ),
      );
    }
  }
  const orgSel = select(
    orgs.map((t) => [t.id, t.name]),
    view.orgId,
  );
  orgSel.onchange = () => {
    view.orgId = orgSel.value;
    view.routeId = "";
    drawRoute();
    drawList();
  };
  routeSel.onchange = () => {
    view.routeId = routeSel.value;
    drawList();
  };
  const search = n("input", "input");
  search.type = "search";
  search.placeholder = "搜索名称、ID 或厂商";
  search.setAttribute("aria-label", "搜索模型");
  search.addEventListener("input", () => {
    view.query = search.value.trim().toLowerCase();
    drawList();
  });
  const only = input("checkbox", "", false);
  only.className = "";
  const onlyLabel = n("label", "row or-only", only, "仅看已启用");
  only.addEventListener("change", () => {
    view.onlyEnabled = only.checked;
    drawList();
  });
  const refresh = btn(
    "刷新 OpenRouter 目录",
    async () => {
      try {
        catalog = orCatalog(await admin("catalog/openrouter?refresh=1"));
        loading = false;
        drawStatus();
        drawList();
        message(
          catalog.stale ? "上游暂不可用，已保留缓存目录" : "OpenRouter 模型目录已刷新",
          catalog.stale ? "warning" : "success",
        );
      } catch (e) {
        message(e.message || "刷新 OpenRouter 目录失败", "error");
      }
    },
    "btn btn-sm",
    "RotateCw",
  );
  const card = box(
    "card card-pad stack or-section picker-panel",
    box(
      "card-head",
      n("h2", "card-title", "OpenRouter 官方模型目录"),
      refresh,
    ),
    box(
      "or-filters",
      field("组织", orgSel),
      field("线路", routeSel),
      field("搜索", search),
      onlyLabel,
    ),
    statusBox,
    listBox,
  );
  drawRoute();
  drawStatus();
  drawList();
  loadCatalog();
  return card;
}

function liveFxPanel() {
  const state = { data: null };
  const rateEl = box("fx-live-rate");
  const tagEl = box("row");
  const metaEl = box("fx-live-meta");
  const syncBtn = btn(
    "按实时汇率更新 USD 模型结算价",
    async () => {
      if (!confirm("按当前实时汇率重算所有 USD 模型的结算价？")) return;
      try {
        const res = await admin("fx/sync-models", "POST", {});
        if (res?.cny_micro_per_unit != null)
          state.data = {
            ...(state.data || {}),
            currency: res.currency || "USD",
            cny_micro_per_unit: res.cny_micro_per_unit,
            fx_date: res.fx_date,
            source: res.source,
            fetched_at: res.fetched_at,
            origin: "daily",
            stale: false,
          };
        paint();
        message("已更新 " + (res?.updated ?? 0) + " 个 USD 模型");
      } catch (e) {
        message(e.message || "更新失败", "error");
      }
    },
    "btn btn-sm",
    "Check",
  );
  const refreshBtn = btn(
    "立即刷新汇率",
    async () => {
      try {
        const res = await admin("fx/refresh", "POST", {});
        state.data = res && typeof res === "object" ? res : null;
        paint();
        message("汇率已更新");
      } catch (e) {
        message(e.message || "刷新汇率失败", "error");
      }
    },
    "btn btn-sm",
    "RotateCw",
  );
  function paint() {
    const live = state.data;
    const micro = Number(live?.cny_micro_per_unit);
    const rate = Number.isFinite(micro) && micro > 0 ? micro / 1e6 : null;
    rateEl.replaceChildren(
      rate == null
        ? muted("暂无实时汇率")
        : n(
            "strong",
            "fx-live-number",
            "1 " + (live.currency || "USD") + " = " + rate.toFixed(4) + " CNY",
          ),
    );
    if (!live || rate == null) {
      tagEl.replaceChildren();
      metaEl.replaceChildren();
      return;
    }
    if (live.origin === "daily") {
      tagEl.replaceChildren(
        live.stale ? n("span", "tag", "缓存汇率") : badge(true, "实时", ""),
      );
      metaEl.replaceChildren(
        muted(
          "来源 " + (live.source || "—") + " · 抓取于 " + date(live.fetched_at),
        ),
      );
    } else if (live.origin === "monthly") {
      tagEl.replaceChildren(n("span", "tag", "月固定汇率"));
      metaEl.replaceChildren(
        muted("生效月份 " + String(live.fx_date || "").slice(0, 7)),
      );
    } else {
      tagEl.replaceChildren();
      metaEl.replaceChildren();
    }
  }
  paint();
  admin("fx/live")
    .then((res) => {
      state.data =
        res && typeof res === "object" && !Array.isArray(res) ? res : null;
      paint();
    })
    .catch(() => paint());
  return panel(
    "实时汇率",
    row(refreshBtn, syncBtn),
    box("fx-live", row(rateEl, tagEl), metaEl),
  );
}
function plugins() {
  if (!team) main.append(head(pages[4]));
  const policies = {
    required: "必须安装",
    recommended: "推荐安装",
    optional: "可选安装",
  };
  function policy(s, path) {
    const x = select(Object.entries(policies), s.policy);
    drawer("调整策略", field(s.name, x), () =>
      admin(path, "PATCH", { policy: x.value }),
    );
  }
  function issue() {
    const note = input(),
      org = team ? null : teamSelect(),
      pub = check("允许公开发布");
    if (org) org.add(new Option("仅公开发布", ""));
    drawer(
      "签发发布令牌",
      stack(
        field("备注", note),
        org ? field("所属机构", org) : null,
        org ? pub : null,
      ),
      async () => {
        const team_id = team || org.value || null;
        return {
          secret: (
            await admin("publisher-tokens", "POST", {
              team_id,
              note: note.value,
              allow_public: !team_id || checked(pub),
            })
          ).token,
        };
      },
      "签发",
    );
  }
  main.append(
    panel(
      "插件目录",
      null,
      table(
        "名称 机构 策略 安装设备 版本",
        cache.skills
          .filter((s) => !team || s.team_id === team || !s.team_id)
          .map((s) => {
            const path = "skills/" + encodeURIComponent(s.name);
            const editable = !team || s.team_id === team;
            return [
              s.name,
              teamName(s.team_id),
              editable
                ? btn(
                    policies[s.policy],
                    () => policy(s, path),
                    "btn btn-sm",
                    "Edit3",
                  )
                : n("span", "tag", policies[s.policy]),
              s.install_count,
              details(
                s.current_version || "无可用版本",
                ...s.versions.map((v) =>
                  row(
                    v.version,
                    v.yanked ? "已撤回" : "可用",
                    editable
                      ? btn(v.yanked ? "恢复" : "撤回", async () => {
                          const reason = v.yanked
                            ? undefined
                            : prompt("撤回原因");
                          if (!v.yanked && !reason?.trim()) return;
                          await admin(path, "PATCH", {
                            version: v.version,
                            yank: !v.yanked,
                            reason,
                          });
                          await render();
                        })
                      : null,
                  ),
                ),
              ),
            ];
          }),
        [3],
      ),
    ),
    panel(
      "CI 发布令牌",
      add("签发令牌", issue),
      table(
        "备注 机构 公开发布 创建时间 状态 操作",
        scoped("publisher-tokens").map((t) => [
          t.note,
          teamName(t.team_id),
          t.allow_public ? "允许" : "禁止",
          date(t.created_at),
          badge(!t.revoked_at, "有效", "已吊销"),
          t.revoked_at
            ? null
            : action(
                "吊销",
                "publisher-tokens/" + t.id,
                undefined,
                "DELETE",
                "确认吊销发布令牌？",
              ),
        ]),
        [3],
      ),
    ),
  );
}
function security() {
  if (!team) main.append(head(pages[5], bindKey()));
  const k = "console-accounts";
  function edit(a) {
    const org = team || a ? null : teamSelect(),
      name = input(),
      password = input("password");
    password.autocomplete = "new-password";
    password.minLength = 16;
    password.maxLength = 256;
    drawer(
      a ? "重置密码" : "创建只读账号",
      stack(
        org ? field("机构", org) : null,
        a ? a.username : field("账号", name),
        field("密码", password),
        muted(strength),
      ),
      () =>
        a
          ? admin(k + "/" + a.id, "PATCH", { password: password.value })
          : admin(k, "POST", {
              team_id: team || org.value,
              username: name.value,
              password: password.value,
            }),
    );
  }
  main.append(
    panel(
      "只读账号",
      add("创建只读账号", () => edit()),
      table(
        "账号 机构 状态 操作",
        scoped(k)
          .filter((a) => a.role === "org_viewer")
          .map((a) => {
            const path = k + "/" + a.id,
              active = a.status === "active";
            return [
              a.username,
              teamName(a.team_id),
              badge(active),
              row(
                action(active ? "停用" : "启用", path, {
                  status: active ? "disabled" : "active",
                }),
                btn("重置密码", () => edit(a)),
                action("解锁", path, { unlock: true }),
              ),
            ];
          }),
      ),
    ),
  );
  if (team) return plugins();
  main.append(panel("审计流水", null, auditTable(cache["audit-logs"])));
}
function auditTable(logs) {
  return table(
    "时间 操作者 操作 目标",
    logs.map((a) => [
      date(a.created_at),
      a.username,
      a.action,
      Object.assign(
        n("code", "audit-target", a.target?.route ?? JSON.stringify(a.target)),
        { title: JSON.stringify(a.target) },
      ),
    ]),
    [0],
  );
}
init();
