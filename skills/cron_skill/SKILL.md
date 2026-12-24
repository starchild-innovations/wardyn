# cron_skill
Purpose: Schedule recurring tasks using cron expressions. Jobs persist across restarts and can call a skill or show a message. Wardyn checks for due jobs once a minute while it is running, whether or not any heartbeat job is enabled.
Call name: "cron_skill"
Actions:
- create: Schedule a new recurring job. Args: { action: "create", name: "daily backup", schedule: "0 2 * * *", timezone?: "America/New_York", taskType: "skill_call"|"message", skillName?: "...", skillArgs?: {}, message?: "..." }
- list: Show all scheduled jobs with status. Args: { action: "list" }
- delete: Remove a job by ID. Args: { action: "delete", id: "abc123" }
- pause: Temporarily disable a job. Args: { action: "pause", id: "abc123" }
- resume: Re-enable a paused job. Args: { action: "resume", id: "abc123" }
- check: Take the jobs that are due now. Wardyn does this itself every minute; calling it marks them as run without running them. Args: { action: "check" }
Schedule formats: Standard 5-field cron (min hour dom month dow) or shorthands: @hourly, @daily, @weekly, @monthly. Weekday 0 and 7 are both Sunday. When day-of-month and weekday are both given, the job runs on days that match either one (`0 9 1 * 1` = the 1st and every Monday).
Timezone: Optional IANA timezone per job (e.g. America/New_York, Europe/London). Defaults to server local time.
Task types: "message" (shows text), "skill_call" (returns skill name + args — validated on create)
Guardrails: Max 50 jobs, 10KB skillArgs limit, 2000 char message limit, 100 char name limit
Parser safety: Strict field validation — rejects step=0, non-numeric tokens, out-of-range values, invalid ranges
Storage: config/cron_jobs.json (atomic writes, concurrency-safe via in-process lock)
Where results appear: under Recent Runs on the Heartbeat page (/ui/heartbeat.html) and in the server's log. They are not sent to the chat the job was created in; tell the user so.
Missed runs: a run missed by more than an hour (Wardyn stopped, computer asleep) is skipped, and "list" shows it as lastMissed.
Trading: a scheduled job cannot place orders unless HYPERLIQUID_ALLOW_AUTONOMOUS=true.
Returns: JSON with { status, action, elapsedMs, ... }
