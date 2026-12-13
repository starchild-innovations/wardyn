# reminder_skill
Purpose: Set, list, and manage time-based reminders. Reminders persist to disk. Wardyn checks them once a minute while it is running, whether or not any heartbeat job is enabled.
Call name: "reminder_skill"
Actions:
- set: Create a reminder. Args: { action: "set", message: "Check deployment", dueIn: "30m" }. Durations: 30m, 1.5h, 1d, 2w, 3h30m, etc. For months, give the number of days. A duration that is not understood sets no reminder and returns an error. Tell the user the dueAt time from the reply.
- list: Show active reminders. Args: { action: "list" }
- delete: Remove a reminder. Args: { action: "delete", id: "abc123" }
- check: Return the reminders that are due and mark them fired. Args: { action: "check" }. Wardyn does this itself, so a heartbeat job does not need to.
Where a due reminder appears: under Recent Runs on the Heartbeat page (/ui/heartbeat.html) and in the server's log. It is not sent to the chat it was set in; tell the user so. A reminder that came due while Wardyn was stopped appears after the next start.
Returns: Structured JSON with status, action, and reminder data.
