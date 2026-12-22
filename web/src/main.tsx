import { useState, useEffect, FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  Inbox,
  KeyRound,
  Folder,
  Zap,
  Boxes,
  History,
  Lock,
  Plus,
  Search,
  X,
  Sun,
  Moon,
  Globe,
  ArrowRight,
  ShieldCheck,
  CircleCheck,
  Settings2,
  BookOpen,
} from "lucide-react";
import "./style.css";

type Item = {
  name: string;
  group: string;
  mode: string;
  fields: string[];
  tags: string[] | null;
  description: string;
  disabled: boolean;
  updated: string;
};
type Action = {
  source: string;
  approved?: string;
  requested?: boolean;
  rule?: string;
};
type Vault = {
  credentials: Item[];
  groups: string[];
  actions: Record<string, Action>;
  audit: {
    at: string;
    event: string;
    name: string;
    rule?: string;
    digest?: string;
  }[];
  system: boolean;
};
type Form = {
  op: string;
  name: string;
  item?: Item;
  source?: string;
  digest?: string;
  updated?: string;
  problem?: string;
  type?: string;
  inject?: string[];
};
const icon = [
  KeyRound,
  Folder,
  Zap,
  Boxes,
  History,
  BookOpen,
  Settings2,
  Inbox,
];
let token = "";
async function request(op: string, data: object = {}) {
  const res = await fetch("/api", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
    body: JSON.stringify({ ...data, op }),
    cache: "no-store",
  });
  const msg = await res.json().catch(() => null);
  if (!res.ok) throw Error(msg?.error || "Local service unavailable");
  return msg;
}
function App() {
  const [zh, lang] = useState(localStorage.lang === "zh");
  const [dark, theme] = useState(localStorage.theme === "dark");
  const t = (en: string, cn: string) => (zh ? cn : en);
  const names = [
    t("Credentials", "凭据"),
    t("Groups", "分组"),
    t("Actions", "操作"),
    t("Templates", "模板"),
    t("Activity", "使用记录"),
    t("Agent Skills", "智能体技能"),
    t("Settings", "设置"),
    t("Pending actions", "待处理动作"),
  ];
  const [v, set] = useState<Vault>(),
    [templates, providers] = useState<Record<string, string>>({});
  const [page, go] = useState(0),
    [q, query] = useState(""),
    [group, filter] = useState("");
  const [f, modal] = useState<Form>(),
    [err, error] = useState(""),
    [busy, wait] = useState(false),
    [result, show] = useState("");
  const [fields, keys] = useState<string[]>(["token"]);
  function close() {
    modal(undefined);
    error("");
    show("");
    keys(["token"]);
  }
  function open(form: Form) {
    close();
    keys(form.item?.fields || ["token"]);
    modal(form);
  }
  function jump(i: number) {
    close();
    go(i);
    if (i === 7 || i === 2 || i === 4) void perform(load);
    query("");
    filter("");
  }
  function clear() {
    close();
    set(undefined);
    providers({});
    token = "";
    jump(0);
  }
  async function load() {
    const data = await request("list");
    set(data);
  }
  async function perform(fn: () => Promise<void>) {
    if (busy) return;
    wait(true);
    error("");
    try {
      await fn();
    } catch (e) {
      const msg = (e as Error).message;
      if (
        msg.includes("authentication required") ||
        msg.includes("vault locked")
      )
        clear();
      error(msg);
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    document.documentElement.lang = zh ? "zh" : "en";
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  }, [zh, dark]);
  useEffect(() => {
    if (!v) return;
    const id = setInterval(() => {
      if (!busy) void perform(load);
    }, 30000);
    return () => clearInterval(id);
  }, [v, busy]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy]);
  const modes = (
    <>
      <button
        title={t("Language", "语言")}
        onClick={() => {
          localStorage.lang = zh ? "en" : "zh";
          lang(!zh);
        }}
      >
        <Globe />
        {zh ? "EN" : "中文"}
      </button>
      <button
        aria-label="Theme"
        onClick={() => {
          localStorage.theme = dark ? "light" : "dark";
          theme(!dark);
        }}
      >
        {dark ? <Sun /> : <Moon />}
      </button>
    </>
  );
  const auth = (
    <label>
      {t("Vault password", "保险箱密码")}
      <input
        required
        name="password"
        type="password"
        autoComplete="off"
        placeholder="••••••••••••"
      />
    </label>
  );
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const str = (k: string) => String(data.get(k) || "");
    void perform(async () => {
      if (!v) {
        token = (await request("login", { password: str("password") })).token;
        providers(await request("templates"));
        await load();
        return;
      }
      if (!f) return;
      const { op, name } = f;
      const body: Record<string, unknown> = {
        name: str("name") || name,
        ...(data.has("password") ? { password: str("password") } : {}),
      };
      if (op === "add" || op === "update") {
        body.item = {
          name: body.name,
          mode: str("mode") || f.item?.mode,
          description: str("description"),
          group: str("group"),
          tags: str("tags")
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean),
          disabled: f.item?.disabled,
        };
        body.values = Object.fromEntries(
          fields.map((_, i) => [str("key" + i), str("value" + i)]),
        );
        if (Object.keys(body.values as object).length !== fields.length)
          throw Error(t("Duplicate field", "字段重复"));
      }
      if (op === "action.save") {
        body.source = f.source;
        body.name = "";
      }
      if (op === "action.approve") {
        body.digest = f.digest;
        body.updated = f.updated;
        body.confirm = str("confirm");
        body.allowPlaintext = data.has("allowPlaintext");
      }
      if (op === "run") body.values = JSON.parse(str("inputs") || "{}");
      const response = await request(op, body);
      if (op === "get" || op === "run") {
        show(JSON.stringify(response, null, 2));
        modal({ op: "result", name });
      } else close();
      await load();
    });
  }
  const warning = err && (
    <p className="warning" role="alert">
      {err}
    </p>
  );
  if (!v)
    return (
      <div className="login">
        <div className="right">{modes}</div>
        <form onSubmit={submit}>
          <div className="brand">Fine Keyper</div>
          <Lock className="big" />
          <h1>{t("Unlock your vault", "解锁保险箱")}</h1>
          <p>
            {t(
              "Local to this device. Use the password you set with keyper init.",
              "仅限本机。请输入初始化时设置的保险箱密码。",
            )}
          </p>
          {auth}
          {warning}
          <button className="primary" disabled={busy}>
            {t("Unlock", "解锁")}
            <ArrowRight />
          </button>
        </form>
      </div>
    );
  const items = v.credentials.filter(
    (c) =>
      (!group || c.group === group) &&
      [c.name, c.group, c.description, ...(c.tags || [])]
        .join(" ")
        .toLowerCase()
        .includes(q.toLowerCase()),
  );
  const actions = Object.entries(v.actions);
  const pending = actions.filter(([, b]) => !b.approved);
  const counts = [
    v.credentials.length,
    v.groups.length,
    actions.length,
    Object.keys(templates).length,
    undefined,
    undefined,
    undefined,
    pending.length,
  ];
  const btn = (
    op: string,
    name: string,
    label: string,
    item?: Item,
    source?: string,
  ) => (
    <button disabled={busy} onClick={() => open({ op, name, item, source })}>
      {label}
    </button>
  );
  const titles: Record<string, string> = {
    add: t("Add credential", "新增凭据"),
    update: t("Replace all values", "覆盖所有字段"),
    get: t("Reveal manual credential", "提取手动凭据"),
    group: t("New group", "新建分组"),
    delete: t("Delete credential", "删除凭据"),
    enable: t("Enable", "启用"),
    disable: t("Disable", "停用"),
    "action.save": t("Save action draft", "保存操作草稿"),
    "action.approve": t("Review and approve", "审核并批准"),
    "action.disable": t("Revoke approval", "撤销批准"),
    "action.delete": t("Delete action", "删除操作"),
    run: t("Run action", "执行操作"),
    result: t("Result", "结果"),
  };
  const editing = f?.op === "add" || f?.op === "update";
  return (
    <div className="app">
      <aside>
        <div className="brand">Fine Keyper</div>
        <small>{t("WORKSPACE", "工作区")}</small>
        <nav>
          {[0, 1, 2, 7, 3, 4, 5, 6].map((i) => {
            const label = names[i];
            const Icon = icon[i];
            return (
              <button
                key={i}
                className={i === page ? "active" : ""}
                onClick={() => jump(i)}
              >
                <Icon />
                {label}
                <span>{counts[i]}</span>
              </button>
            );
          })}
        </nav>
        <div className="foot">
          <ShieldCheck />
          {t("Local vault", "本地保险箱")}
        </div>
      </aside>
      <main>
        <header>
          <span>
            <i />
            {t("Unlocked", "已解锁")}
          </span>
          {modes}
          <button
            disabled={busy}
            onClick={() =>
              perform(async () => {
                await request("lock");
                clear();
              })
            }
          >
            <Lock />
            {t("Lock", "锁定")}
          </button>
        </header>
        <section>
          <div className="headline">
            <h1>{names[page]}</h1>
            {page === 7 && (
              <button disabled={busy} onClick={() => perform(load)}>
                {t("Refresh", "刷新")}
              </button>
            )}
            {page < 3 && (
              <button
                className="primary"
                onClick={() =>
                  open({ op: ["add", "group", "action.save"][page], name: "" })
                }
              >
                <Plus />
                {[titles.add, titles.group, t("New action", "新建操作")][page]}
              </button>
            )}
          </div>
          {!f && warning}
          {page === 0 && (
            <>
              <div className="filters">
                <div className="search">
                  <Search />
                  <input
                    placeholder={t(
                      "Search names, tags or descriptions",
                      "搜索名称、标签、说明",
                    )}
                    value={q}
                    onChange={(e) => query(e.target.value)}
                  />
                </div>
                <select value={group} onChange={(e) => filter(e.target.value)}>
                  <option value="">{t("All groups", "全部分组")}</option>
                  {v.groups.map((g) => (
                    <option key={g}>{g}</option>
                  ))}
                </select>
              </div>
              {items.length === 0 && (
                <div className="empty">
                  <KeyRound />
                  <h2>
                    {v.credentials.length
                      ? t("No matches", "没有匹配结果")
                      : t("Your first credential", "第一条凭据")}
                  </h2>
                  <p>
                    {t(
                      "Use Manual to retrieve a value later. Choose Managed for approved actions only.",
                      "需要取回明文时选择手动模式。自动模式仅供已批准的操作使用。",
                    )}
                  </p>
                </div>
              )}
              <div className="grid">
                {items.map((c) => (
                  <article key={c.name}>
                    <div className="row">
                      <b className="avatar">
                        {c.name.slice(0, 2).toUpperCase()}
                      </b>
                      <div>
                        <h3>{c.name}</h3>
                        <p>{c.group}</p>
                      </div>
                      <em className={c.disabled ? "disabled" : c.mode}>
                        {c.disabled
                          ? t("Disabled", "停用")
                          : c.mode === "manual"
                            ? t("Manual", "手动")
                            : t("Managed", "自动")}
                      </em>
                    </div>
                    <p>{c.description || c.fields.join(" · ")}</p>
                    <div className="meta">
                      {c.tags?.map((x) => <span key={x}>#{x} </span>)}
                      {new Date(c.updated).toLocaleDateString()}
                    </div>
                    <div className="buttons">
                      {btn("update", c.name, t("Replace", "覆盖"), c)}
                      {c.mode === "manual" &&
                        !c.disabled &&
                        btn("get", c.name, t("Reveal", "提取"))}
                      {btn(
                        c.disabled ? "enable" : "disable",
                        c.name,
                        c.disabled ? titles.enable : titles.disable,
                      )}
                      {btn("delete", c.name, t("Delete", "删除"))}
                    </div>
                  </article>
                ))}
              </div>
            </>
          )}
          {page === 1 &&
            v.groups.map((g) => (
              <button
                key={g}
                className="line"
                onClick={() => {
                  jump(0);
                  filter(g);
                }}
              >
                <Folder />
                {g}
                <span>{v.credentials.filter((x) => x.group === g).length}</span>
                <ArrowRight />
              </button>
            ))}
          {(page === 2 || page === 7) && (
            <>
              <p>
                {page === 7
                  ? t(
                      "Requests and drafts cannot run until approved. Check the full source before approving.",
                      "申请与草稿获批前都不能运行。请先核对完整内容。",
                    )
                  : t(
                      "Start with a template or add YAML. Editing revokes approval.",
                      "从模板开始，或填入 YAML。编辑会撤销已有批准。",
                    )}
              </p>
              {page === 7 && !pending.length && (
                <article>
                  {t("No actions awaiting review.", "暂无待审核动作。")}
                </article>
              )}
              {(page === 7 ? pending : actions).map(([name, b]) => (
                <article key={name}>
                  <div className="row">
                    <Zap />
                    <h3>{name}</h3>
                    <em className={b.approved ? "" : "manual"}>
                      {b.approved
                        ? b.rule
                          ? t("Policy · ", "策略批准 · ") + b.rule
                          : t("Approved", "已批准")
                        : b.requested
                          ? t("Requested", "待审批申请")
                          : t("Draft", "草稿")}
                    </em>
                  </div>
                  <div className="buttons">
                    {btn(
                      "action.save",
                      name,
                      t("Edit", "编辑"),
                      undefined,
                      b.source,
                    )}
                    {b.approved ? (
                      <>
                        {btn("run", name, t("Run", "运行"))}
                        {btn("action.disable", name, t("Disable", "停用"))}
                      </>
                    ) : (
                      <button
                        onClick={() =>
                          perform(async () =>
                            open({
                              op: "action.approve",
                              name,
                              ...(await request("review", { name })),
                            }),
                          )
                        }
                      >
                        {t("Review", "审核")}
                      </button>
                    )}
                    {btn("action.delete", name, t("Delete", "删除"))}
                  </div>
                </article>
              ))}
            </>
          )}
          {page === 3 && (
            <div className="grid">
              {Object.entries(templates).map(([k, s]) => (
                <article key={k}>
                  <div className="row">
                    <Boxes />
                    <h3>{k}</h3>
                  </div>
                  <p>
                    {s.split("\n").find((x) => x.startsWith("url:")) ||
                      t(
                        "Fixed program · receives plaintext",
                        "固定程序 · 接收明文",
                      )}
                  </p>
                  {btn(
                    "action.save",
                    k + ".example",
                    t("Use template", "使用模板"),
                    undefined,
                    s,
                  )}
                </article>
              ))}
            </div>
          )}
          {page === 4 &&
            v.audit.map((a, i) => (
              <div key={i} className="line">
                <CircleCheck />
                {a.name}
                <code>{a.event}</code>
                {a.rule && (
                  <em>
                    {t("Rule · ", "规则 · ")}
                    {a.rule}
                  </em>
                )}
                {a.digest && <code className="digest">{a.digest}</code>}
                <span>{new Date(a.at).toLocaleString()}</span>
              </div>
            ))}
          {page === 5 && (
            <article>
              <h3>{t("Install the local Skill", "安装本地 Skill")}</h3>
              <p>
                Codex · Claude Code · Cursor · Antigravity · Pi · OpenCode · DSH
                · Hermes
              </p>
              <pre>keyper skill install --all{"\n"}keyper skill status</pre>
              <p>
                {t(
                  "Start a new agent session after installation. Only approved operations can run.",
                  "安装后新建智能体会话，仅已批准的操作可执行。",
                )}
              </p>
            </article>
          )}
          {page === 6 && (
            <article>
              <h3>
                {v.system
                  ? t("System keyring configured", "已配置系统密钥库")
                  : t("Password unlock", "密码解锁")}
              </h3>
              <p>
                {t(
                  "Lock to suspend automated use. Manual retrieval always requires your password.",
                  "锁定后暂停自动用钥。手动提取始终需要密码。",
                )}
              </p>
              <div className="buttons">{modes}</div>
            </article>
          )}
        </section>
      </main>
      {f && (
        <div className="overlay">
          <form
            key={f.op}
            className="dialog"
            onSubmit={submit}
            role="dialog"
            aria-label={titles[f.op]}
            autoComplete="off"
          >
            <div className="row">
              <h2>{titles[f.op]}</h2>
              <button
                type="button"
                aria-label="Close"
                disabled={busy}
                onClick={close}
              >
                <X />
              </button>
            </div>
            {["add", "group"].includes(f.op) ? (
              <label>
                {t("Name", "名称")}
                <input name="name" defaultValue={f.name} required />
              </label>
            ) : (
              f.op !== "action.save" && <h3>{f.name}</h3>
            )}
            {editing && (
              <>
                <div className="pair">
                  <label>
                    {t("Mode", "模式")}
                    <select
                      name="mode"
                      defaultValue={f.item?.mode}
                      disabled={!!f.item}
                    >
                      <option value="managed">
                        {t("Managed · no reveal", "自动 · 不可提取")}
                      </option>
                      <option value="manual">
                        {t("Manual · retrievable", "手动 · 可提取")}
                      </option>
                    </select>
                  </label>
                  <label>
                    {t("Group", "分组")}
                    <select
                      name="group"
                      defaultValue={f.item?.group || group || "default"}
                    >
                      {v.groups.map((g) => (
                        <option key={g}>{g}</option>
                      ))}
                    </select>
                  </label>
                </div>
                <label>
                  {t("Description", "说明")}
                  <input
                    name="description"
                    defaultValue={f.item?.description}
                  />
                </label>
                <label>
                  {t("Tags, comma separated", "标签，逗号分隔")}
                  <input name="tags" defaultValue={f.item?.tags?.join(",")} />
                </label>
                {fields.map((x, i) => (
                  <div className="pair" key={i}>
                    <label>
                      {t("Field", "字段")}
                      <input name={"key" + i} defaultValue={x} required />
                    </label>
                    <label>
                      {t("Secret value", "密钥值")}
                      <input
                        type="password"
                        autoComplete="new-password"
                        name={"value" + i}
                        required
                      />
                    </label>
                  </div>
                ))}
                <div className="buttons">
                  <button type="button" onClick={() => keys([...fields, ""])}>
                    + {t("Add field", "增加字段")}
                  </button>
                  {fields.length > 1 && (
                    <button
                      type="button"
                      onClick={() => keys(fields.slice(0, -1))}
                    >
                      {t("Remove last", "移除末项")}
                    </button>
                  )}
                </div>
              </>
            )}
            {f.op === "action.save" && (
              <>
                <label>
                  {t(
                    "Import a YAML file or paste below",
                    "导入 YAML 文件或在下方粘贴",
                  )}
                  <input
                    type="file"
                    accept=".yaml,.yml"
                    disabled={busy}
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file)
                        void perform(async () => {
                          if (file.size > 256 * 1024)
                            throw Error(
                              t("File exceeds 256 KiB", "文件超过 256 KiB"),
                            );
                          const source = await file.text();
                          modal({ ...f, source });
                        });
                    }}
                  />
                </label>
                <label>
                  {t(
                    "Use references only. Saving replaces the action with the same YAML name and revokes its approval.",
                    "仅使用密钥引用。保存会覆盖 YAML 中同名的动作，并撤销已有批准。",
                  )}
                  <textarea
                    rows={13}
                    name="source"
                    value={f.source || ""}
                    onChange={(e) => modal({ ...f, source: e.target.value })}
                    required
                  />
                </label>
              </>
            )}
            {f.op === "action.approve" && (
              <>
                <p className="warning">
                  {f.type === "command"
                    ? t(
                        "This program receives plaintext credentials. Trust its arguments and dependencies.",
                        "程序将接收明文凭据，确认信任参数与依赖。",
                      )
                    : f.type === "python"
                      ? t(
                          "Python runs with your OS permissions. Review all code.",
                          "Python 使用当前用户权限执行，请检查全部代码。",
                        )
                      : t(
                          "Review the destination, method and data sent.",
                          "请核对目标、方法和发送的数据。",
                        )}
                </p>
                <pre>{f.source}</pre>
                {f.problem ? (
                  <p className="warning">{f.problem}</p>
                ) : (
                  <code>{f.digest}</code>
                )}
                {(f.type === "command" || !!f.inject?.length) && (
                  <label>
                    {t(
                      "Type the exact action name to approve plaintext access",
                      "逐字输入动作名以确认明文访问",
                    )}
                    <input required name="confirm" autoComplete="off" />
                  </label>
                )}
                {!!f.inject?.length && (
                  <label className="warning consent">
                    <input name="allowPlaintext" type="checkbox" required />
                    <span>
                      {t(
                        "I allow this Python script to read these fields in plaintext and understand it can store or send them to any destination.",
                        "我允许此 Python 脚本读取下列字段的明文，了解它可以保存这些值或发往任意地址。",
                      )}
                      <strong> {f.inject.join(", ")}</strong>
                    </span>
                  </label>
                )}
              </>
            )}
            {f.op === "run" && (
              <label>
                {t("Public inputs · JSON strings", "非敏感参数 · JSON 字符串")}
                <textarea name="inputs" defaultValue="{}" />
              </label>
            )}
            {f.op === "result" ? (
              <pre>{result}</pre>
            ) : (
              <>
                {!["run", "action.save", "action.approve"].includes(f.op) &&
                  auth}
                <button className="primary" disabled={busy || !!f.problem}>
                  {titles[f.op]}
                </button>
              </>
            )}
            {warning}
          </form>
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
