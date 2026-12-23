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

export function Templates({
  lang,
  templates,
  button,
}: {
  lang: Parameters<typeof translate>[0];
  templates: Record<string, string>;
  button: (name: string, source: string) => ReactNode;
}) {
  const t = translate(lang);
  return (
    <>
      <p className="page-intro">
        {t(
          "Choose a starting point, edit the action name and credential, then save a draft. Templates never run on selection.",
        )}
      </p>
      <div className="grid">
        {(Object.keys(examples) as (keyof typeof examples)[]).map((key) => {
          const source = templates[key];
          if (!source) return null;
          const { icon: Icon, title, description, method } = examples[key];
          const credential = source.match(/^credential: (.+)$/m)?.[1];
          const endpoint = source.match(/^(?:url|program): (.+)$/m)?.[1];
          const inputs = Array.from(
            new Set(
              [...source.matchAll(/\{\{input\.(\w+)\}\}/g)].map((m) => m[1]),
            ),
          );
          return (
            <article className="template-card" key={key}>
              <div className="row">
                <Icon />
                <h3>{t(title)}</h3>
                <em className={key === "command" ? "danger" : "manual"}>
                  {method}
                </em>
              </div>
              <p>{t(description)}</p>
              <code>{endpoint}</code>
              <div className="meta template-fields">
                <span>
                  {t("Credential")} · <b>{credential}.token</b>
                </span>
                {inputs.length > 0 && (
                  <span>
                    {t("Inputs")} · <b>{inputs.join(", ")}</b>
                  </span>
                )}
              </div>
              <div className="buttons">
                {button(key, source)}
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
