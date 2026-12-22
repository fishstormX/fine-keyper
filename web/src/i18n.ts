import zh from "../../i18n/zh.json";
import ja from "../../i18n/ja.json";
import ko from "../../i18n/ko.json";
import es from "../../i18n/es.json";
import fr from "../../i18n/fr.json";

export const languages = {
  en: "English",
  zh: "简体中文",
  ja: "日本語",
  ko: "한국어",
  es: "Español",
  fr: "Français",
};
type Language = keyof typeof languages;
export type Preference = Language | "auto";
type Message = keyof typeof zh;
const catalogs: Record<Language, Partial<Record<Message, string>>> = {
  en: {},
  zh,
  ja,
  ko,
  es,
  fr,
};

function supported(code: string): code is Language {
  return Object.hasOwn(languages, code);
}

export function preference(): Preference {
  const stored = localStorage.getItem("lang");
  return stored && supported(stored) ? stored : "auto";
}

export function systemLanguage(): Language {
  for (const tag of navigator.languages.length
    ? navigator.languages
    : [navigator.language]) {
    const code = tag.toLowerCase().split(/[-_]/)[0];
    if (supported(code)) return code;
  }
  return "en";
}

export function translate(code: Language) {
  return (key: Message) => catalogs[code][key] ?? key;
}

// Keep wire errors in English for authentication checks. Translate only
// when rendering them, so changing language also updates an open dialog.
export function displayError(code: Language, message: string) {
  const t = translate(code);
  if (Object.hasOwn(zh, message)) return t(message as Message);
  for (const key of Object.keys(zh) as Message[]) {
    const [prefix, suffix] = key.split("%s");
    if (
      suffix !== undefined &&
      message.startsWith(prefix) &&
      message.endsWith(suffix)
    ) {
      const value = message.slice(
        prefix.length,
        message.length - suffix.length,
      );
      return t(key).replace("%s", () => value);
    }
  }
  return message;
}
