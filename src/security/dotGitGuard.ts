/**
 * A skill that writes files where the model says must not write inside a
 * repository's `.git` folder: a `.git/config` or a hook written there names a
 * program that git runs the next time the git skill is used.
 *
 * A path segment counts as `.git` the way the file system would resolve it,
 * not only when it is spelled that way.
 */

// Characters HFS+ leaves out when it compares names (as git's own check does).
const HFS_IGNORED = /[‌-‏‪-‮⁪-⁯﻿]/g;

/** True when one path segment names a `.git` folder or file. */
export function isDotGitName(segment: string): boolean {
  let name = segment.normalize("NFC").replace(HFS_IGNORED, "");
  // NTFS: "name:stream" and "name::$INDEX_ALLOCATION" open "name".
  const colon = name.indexOf(":");
  if (colon !== -1) name = name.slice(0, colon);
  // Windows drops trailing dots and spaces.
  name = name.replace(/[. ]+$/, "").toLowerCase();
  // `git~1` is the 8.3 short name NTFS gives `.git`.
  return name === ".git" || /^git~\d+$/.test(name);
}

/** True when any segment of the path names `.git`. */
export function hasDotGitSegment(p: string): boolean {
  return p.split(/[/\\]/).some(isDotGitName);
}

/** Throws when the path goes into (or names) a `.git` folder. */
export function assertNotInDotGit(p: string): void {
  if (hasDotGitSegment(p)) {
    throw new Error("Paths inside a .git folder cannot be written, moved or deleted by this skill");
  }
}
