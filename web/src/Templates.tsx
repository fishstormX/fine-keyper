import type { ReactNode } from "react";
import { Boxes, Code2, Terminal, ShieldCheck, Globe } from "lucide-react";
import { translate } from "./i18n";

const examples = {
  github: {
    title: "GitHub profile",
    description: "Fetch the signed-in user’s login and ID. No input required.",
    method: "GET",
    icon: Globe,
  },
  gitlab: {
    title: "GitLab merge requests",
    description:
      "Enter a project ID to list open merge requests with titles and links.",
    method: "GET",
    icon: Globe,
  },
  openai: {
    title: "OpenAI models",
    description: "List models available to this API key. No prompt is sent.",
    method: "GET",
    icon: Boxes,
  },
  hmac: {
    title: "Signed webhook",
    description:
      "Replace the example URL. Sign the message with HMAC-SHA256 and send it in a POST request.",
    method: "POST",
    icon: ShieldCheck,
  },
  python: {
    title: "Python + HTTPS",
    description:
      "Use Python to extract a GitHub username. Keyper handles authentication. Review the script in a terminal.",
    method: "Python",
    icon: Code2,
  },
  command: {
    title: "Local program",
    description:
      "Set a trusted executable path. The program receives the token in plaintext via stdin. Terminal approval required.",
    method: "CLI",
    icon: Terminal,
  },
} as const;

export type Template = ActionDetails & {
  source: string;
  digest: string;
  builtin: boolean;
  custom: boolean;
};
export type ActionDetails = {
  description: string;
  action: string;
  method: string;
  target: string;
  credential: string;
  plaintext: boolean;
  type: string;
};

type Language = Parameters<typeof translate>[0];
function descriptionText(lang: Language, text: string) {
  const example = Object.values(examples).find(
    (item) => item.description === text,
  );
  return example ? translate(lang)(example.description) : text;
}

export function ActionSummary({
  lang,
  item,
  source,
}: {
  lang: Language;
  item: ActionDetails;
  source: string;
}) {
  const t = translate(lang);
  const { type, method, description, credential, plaintext, target } = item;
  const inputs = [
    ...new Set([...source.matchAll(/\{\{input\.(\w+)\}\}/g)].map((m) => m[1])),
  ];
  const transport =
    type === "command"
      ? "CLI"
      : type === "python"
        ? ["Python", method].filter(Boolean).join(" · ")
        : method;
  const fallback =
    type === "command"
      ? t("Run a local program with this credential.")
      : type === "python"
        ? t("Run a Python script with this credential.")
        : t("Send an HTTPS request with this credential.");
  return (
    <>
      <p>{descriptionText(lang, description) || fallback}</p>
      <div className="action-target">
        <em className={plaintext ? "danger" : "manual"}>{transport}</em>
        {target && <code>{target}</code>}
        {plaintext && (
          <strong className="danger">{t("Plaintext access")}</strong>
        )}
      </div>
      <div className="meta template-fields">
        <span>
          {t("Credential")} · <b>{credential}</b>
        </span>
        {inputs.length > 0 && (
          <span>
            {t("Inputs")} · <b>{inputs.join(", ")}</b>
          </span>
        )}
      </div>
    </>
  );
}

export function Templates({
  lang,
  templates,
  button,
  edit,
  remove,
  busy,
}: {
  lang: Parameters<typeof translate>[0];
  templates: Record<string, Template>;
  button: (name: string, source: string) => ReactNode;
  edit: (name: string, item: Template) => void;
  remove: (name: string, item: Template) => void;
  busy: boolean;
}) {
  const t = translate(lang);
  const keys = [
    ...Object.keys(templates)
      .filter((k) => !templates[k].builtin)
      .sort(),
    ...Object.keys(examples),
  ];
  return (
    <>
      <p className="page-intro">
        {t(
          "Create or edit reusable templates. Select “Use template” to copy one into a draft. Template edits leave existing actions and approvals unchanged.",
        )}
      </p>
      <div className="grid">
        {keys.map((key) => {
          const item = templates[key];
          if (!item) return null;
          const {
            source,
            description,
            action,
            method,
            custom,
            builtin,
            credential,
            target,
            type,
            plaintext,
          } = item;
          const example =
            builtin && !custom
              ? examples[key as keyof typeof examples]
              : undefined;
          const Icon =
            example?.icon ??
            (type === "command" ? Terminal : type === "python" ? Code2 : Globe);
          const inputs = Array.from(
            new Set(
              [...source.matchAll(/\{\{input\.(\w+)\}\}/g)].map((m) => m[1]),
            ),
          );
          return (
            <article className="template-card" key={key}>
              <div className="row">
                <Icon />
                <h3>{example ? t(example.title) : key}</h3>
                <em className={plaintext ? "danger" : "manual"}>
                  {example?.method ??
                    (type === "http"
                      ? method
                      : type === "python"
                        ? "Python"
                        : "CLI")}
                </em>
              </div>
              <p>
                {example ? (
                  t(example.description)
                ) : (
                  <>
                    {builtin ? t("Modified template") : t("Custom template")} ·{" "}
                    {t("Action")} {action}
                    {plaintext && (
                      <strong className="danger">
                        {" "}
                        · {t("Plaintext access")}
                      </strong>
                    )}
                  </>
                )}
              </p>
              {custom && description && (
                <p>{descriptionText(lang, description)}</p>
              )}
              {target && <code>{target}</code>}
              <div className="meta template-fields">
                <span>
                  {t("Credential")} · <b>{credential}</b>
                </span>
                {inputs.length > 0 && (
                  <span>
                    {t("Inputs")} · <b>{inputs.join(", ")}</b>
                  </span>
                )}
              </div>
              <div className="buttons">
                {button(action, source)}
                <button disabled={busy} onClick={() => edit(key, item)}>
                  {t("Edit")}
                </button>
                {custom && (
                  <button
                    className="danger"
                    disabled={busy}
                    onClick={() => remove(key, item)}
                  >
                    {builtin ? t("Restore original") : t("Delete")}
                  </button>
                )}
                <details>
                  <summary>{t("View YAML")}</summary>
                  <pre>{source}</pre>
                </details>
              </div>
            </article>
          );
        })}
      </div>
    </>
  );
}
