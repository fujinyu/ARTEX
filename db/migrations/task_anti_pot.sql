-- AntiPot task mode: the task targets a suspected honeypot / decoy-laden system.
-- Gates the deception-aware prompt block, sandbox-local target rewrite,
-- report_suspected_pot approval card and mandatory sandbox execution.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS anti_pot BOOLEAN NOT NULL DEFAULT false;
