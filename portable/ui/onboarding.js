/* A read-only recommendation for the existing wizard controls.
 * Never starts a connection, requests a secret or claims model-side success. */
(function (root) {
  "use strict";
  const validID = value => /^tunnel_[A-Za-z0-9_-]{16,128}$/.test(value || "");
  function next(s) {
    const step = (key, target) => ({key, target});
    if (s.busy) return step("busy", null);
    if (!s.installed) return step("save", null);
    const life = s.lifecycle || {};
    if (life.state === "READY") return step("model", "chatgpt-test-prompt");
    if (life.state === "STARTING") return step("starting", "tunnel-status");
    if (["OWNERSHIP_UNCERTAIN", "PROFILE_CHANGED", "SAVED_PROFILE_MISMATCH",
         "LOCAL_STATE_UNAVAILABLE", "ACTION_IN_PROGRESS"].includes(life.reason))
      return step("inspect", "tunnel-status");
    if (!s.client) return step("check_client", "check-tunnel-client");
    if (!s.client.installed) {
      if (s.client.can_install === false || s.client.action === "OPEN_MANUAL")
        return step("manual_client", "tunnel-client-status");
      return step("install_client", "install-tunnel-client");
    }
    if (!validID(s.tunnelId)) return step("id", "chatgpt-tunnel-id");
    if (!s.key) return step("check_key", "check-tunnel-key");
    if (!s.key.available || s.key.next_action === "REPAIR_VAULT")
      return step("vault", "tunnel-key-status");
    if (!s.key.enrolled) return step("enroll_key", "enroll-tunnel-key");
    if (life.state === "UNHEALTHY") return step("unhealthy", "tunnel-status");
    if (!s.planChecked) return step("verify", "prepare-chatgpt");
    return step("connect", "tunnel-connect");
  }
  if (typeof module !== "undefined" && module.exports) module.exports = {next, validID};
  else root.BLAZAR_ONBOARDING = {next, validID};
})(typeof window !== "undefined" ? window : globalThis);
