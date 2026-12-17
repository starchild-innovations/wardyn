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

function allowed(): Set<string> {
  const raw = (process.env[SETTING] ?? "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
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
