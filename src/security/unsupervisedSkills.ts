/**
 * Skills that act on this computer or send mail as soon as the model asks,
 * with no approval step: exec_skill and code_runner_skill run code the model
 * writes (it can read Wardyn's .env and key vault), and email_skill sends mail.
 * They are not offered to the model unless ALLOW_UNSUPERVISED_SKILLS names them
 * ("exec_skill,email_skill", or "all"). Read on every call, so the server's
 * current environment decides.
 */
export const UNSUPERVISED_SKILLS = ["exec_skill", "code_runner_skill", "email_skill"] as const;

const SETTING = "ALLOW_UNSUPERVISED_SKILLS";

// Names already warned about, so a typo is logged once, not on every call.
const warnedUnknown = new Set<string>();

/** Names in the setting that are neither "all" nor one of the three skills. */
export function unknownAllowedNames(value = process.env[SETTING] ?? ""): string[] {
  return value.split(",").map(s => s.trim().toLowerCase()).filter(Boolean)
    .filter(n => n !== "all" && !(UNSUPERVISED_SKILLS as readonly string[]).includes(n));
}

function allowed(): Set<string> {
  const raw = (process.env[SETTING] ?? "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
  for (const name of unknownAllowedNames()) {
    if (warnedUnknown.has(name)) continue;
    warnedUnknown.add(name);
    console.warn(`[skills] ${SETTING} names "${name}", which is not one of ${UNSUPERVISED_SKILLS.join(", ")} (or "all"); it turns nothing on.`);
  }
  return raw.includes("all") ? new Set(UNSUPERVISED_SKILLS) : new Set(raw);
}

/** True when this skill is one of the three and the setting does not turn it on. */
export function isSkillOff(name: string): boolean {
  return (UNSUPERVISED_SKILLS as readonly string[]).includes(name) && !allowed().has(name);
}

/** The skills the model may be offered: all of them but the ones that are off. */
export function offeredSkills<T extends { name: string }>(skills: T[]): T[] {
  return skills.filter(s => !isSkillOff(s.name));
}

export function skillOffMessage(name: string): string {
  return `the skill "${name}" is off: it runs without an approval step, so it is offered to the model only when ${SETTING} names it (see the README, "Important: code execution")`;
}
