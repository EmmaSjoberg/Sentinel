import { state } from "../state.js";
import { ruleDescriptions } from "../config.js";
import { getElement, escapeHtml } from "../utils.js";
import { renderPanel, renderTag } from "../components.js";

/* Rule settings */

function renderRuleSettings(rule, index) {
  if (rule.name === "Suspicious login hours") {
    return `
      <span class="fixed-rule">
        00:00–05:00 UTC
      </span>
    `;
  }

  return `
    <label>
      Threshold

      <input
        id="n${index}"
        type="number"
        required
        min="1"
        max="1000"
        value="${escapeHtml(rule.threshold)}"
      >
    </label>

    <label>
      Minutes

      <input
        id="m${index}"
        type="number"
        required
        min="1"
        max="1440"
        value="${escapeHtml(rule.minutes)}"
      >
    </label>
  `;
}

/* Individual detection rule */

function renderDetectionRule(rule, index) {
  const description = ruleDescriptions[rule.name] || "";

  return `
    <div class="rule">
      <strong>
        ${escapeHtml(rule.name)}
        · ${renderTag(rule.severity)}

        <span class="rule-desc">
          ${escapeHtml(description)}
        </span>
      </strong>

      ${renderRuleSettings(rule, index)}

      <label>
        <input
          id="e${index}"
          type="checkbox"
          ${rule.enabled ? "checked" : ""}
        >

        Enabled
      </label>

      <button
        class="primary"
        data-rule="${index}"
        disabled
        aria-label="Save ${escapeHtml(rule.name)}"
      >
        Save
      </button>
    </div>
  `;
}

/* Page rendering */

export function renderDetectionRules() {
  const rules = state.data.rules.map(renderDetectionRule).join("");

  return renderPanel(
    "Detection configuration",
    `
      <p>
        Changes rescan historical events.
        Existing alerts are retained for auditability.
        Off-hours rule uses fixed 00:00–05:00 UTC.
      </p>

      ${rules}
    `,
  );
}

/* Rule values */

export function getRuleValues(rule, index) {
  const thresholdInput = getElement(`n${index}`);
  const minutesInput = getElement(`m${index}`);
  const enabledInput = getElement(`e${index}`);

  return {
    name: rule.name,
    threshold: Number(thresholdInput?.value ?? rule.threshold),
    minutes: Number(minutesInput?.value ?? rule.minutes),
    enabled: enabledInput.checked,
  };
}

/* Rule validation and event handlers */

export function bindRuleEvents() {
  state.data.rules.forEach((rule, index) => {
    const thresholdInput = getElement(`n${index}`);
    const minutesInput = getElement(`m${index}`);
    const enabledInput = getElement(`e${index}`);

    const saveButton = document.querySelector(`[data-rule="${index}"]`);

    function updateSaveButton() {
      const values = getRuleValues(rule, index);

      const validThreshold = thresholdInput?.checkValidity() ?? true;

      const validMinutes = minutesInput?.checkValidity() ?? true;

      const validRepeatedFailures =
        rule.name !== "Repeated failed logins" || values.threshold >= 2;

      const hasChanges =
        values.threshold !== rule.threshold ||
        values.minutes !== rule.minutes ||
        values.enabled !== Boolean(rule.enabled);

      saveButton.disabled = !(
        validThreshold &&
        validMinutes &&
        validRepeatedFailures &&
        hasChanges
      );
    }

    const inputs = [thresholdInput, minutesInput, enabledInput];

    inputs.forEach((input) => {
      input?.addEventListener("input", updateSaveButton);
    });

    updateSaveButton();
  });
}
