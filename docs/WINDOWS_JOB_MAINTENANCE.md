# Windows lost-result job maintenance

The owner-local tool installers/close-lost-windows-job.py inspects one exact
job receipt by default. It never terminates processes, retries a job, invents
an exit code, or deletes the original journal history.

This first implementation is intentionally conservative. It accepts only
unknown_result receipts with exact root/keeper and named Job Object identity,
where both creation times precede the current Windows boot, both process
identities are gone, and the named Job Object is absent. Access errors are not
absence. Same-boot cases remain blocked and require further evidence.

For an explicitly reviewed job, use the tool with --agent-dir and --job-id.
Inspection prints the receipt SHA-256. Apply requires --apply and
--expected-sha256 with that exact digest, plus owner approval. Perform during
maintenance, with no concurrent job operations. The existing safe path helper
backs up the complete receipt and compare-and-patches the journal. It records
interrupted, process_exit_confirmed, outcome_unknown and maintenance evidence;
the historical exit code is never fabricated.

This is a local maintenance helper, not a new remotely exposed MCP tool. The
ordinary Agent maintenance gate remains unchanged. No runtime code restart is
required for a correctly acknowledged prior-boot receipt.

Acceptance: six policy regression tests passed in each checkout. Personal
native preflight and apply passed for two obsolete receipts on 26 November
2026; complete active/unknown inventory subsequently empty. No process was
killed or restarted. The Portable source includes the helper but installer UI
integration is pending. Same-boot stale jobs and lost/corrupt receipts are not
automatically cleared.
