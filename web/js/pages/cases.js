import { state } from "../state.js";
import { caseStatuses } from "../config.js";

import { getElement, escapeHtml, formatDate, notify } from "../utils.js";

import {
  renderPanel,
  renderTag,
  renderOptions,
  renderAlertTable,
  renderEventTable,
} from "../components.js";

import { renderToolbar, renderPagination, filterRecords } from "../filters.js";

/* Alert details */

function renderAlertDetails(alert) {
  const details = renderPanel(
    escapeHtml(alert.rule),
    `
      <p>
        ${renderTag(alert.severity)}
        · ${escapeHtml(alert.ip_address)}
        · ${formatDate(alert.timestamp)}
      </p>

      <p>${escapeHtml(alert.details)}</p>

      <p>
        Possible false positive:
        ${escapeHtml(alert.false_positive_note)}
      </p>

      <label>
        Status

        <select id="caseStatus">
          ${renderOptions(
            caseStatuses.map((status) => [status, status]),
            alert.status,
          )}
        </select>
      </label>

      <p>
        <label for="notes">
          Investigation notes
        </label>
      </p>

      <textarea id="notes" maxlength="4000">${escapeHtml(alert.notes)}</textarea>

      <div class="actions">
        <button class="primary" id="saveCase">
          Save case
        </button>

        <button id="downloadReport">
          Download incident report
        </button>

        <button id="closeCase">
          Back to list
        </button>
      </div>

      <p>
        Incident reports contain saved case information.
        Save any changes before downloading.
      </p>
    `,
  );

  const relatedEvents = state.data.events
    .filter((event) => event.ip_address === alert.ip_address)
    .slice(0, 10);

  return (
    details +
    renderPanel(
      "Related events from this IP (latest 10)",
      renderEventTable(relatedEvents),
    )
  );
}

/* Shared case list */

function renderCaseList(alerts, title) {
  if (state.selectedAlertId) {
    const selectedAlert = state.data.alerts.find(
      (alert) => alert.id === state.selectedAlertId,
    );

    if (selectedAlert) {
      return renderAlertDetails(selectedAlert);
    }
  }

  const options = ["New", "Investigating", "Resolved", "False Positive"];

  return renderPanel(
    title,
    renderToolbar(options) +
      renderPagination(filterRecords(alerts), renderAlertTable),
  );
}

/* Page rendering */

export function renderAlerts() {
  return renderCaseList(state.data.alerts, "Security cases");
}

export function renderInvestigations() {
  const investigations = state.data.alerts.filter(
    (alert) => alert.status === "Investigating",
  );

  return renderCaseList(investigations, "Open investigations");
}

/* Incident report download */

async function downloadIncidentReport(button) {
  const alertId = state.selectedAlertId;
  const originPage = state.currentPage;

  if (!alertId) {
    notify("No security case selected.", "error");
    return;
  }

  const originalText = button.textContent;

  button.disabled = true;
  button.textContent = "Generating report...";

  try {
    const response = await fetch(
      `/api/incidents/${encodeURIComponent(alertId)}/pdf`,
    );

    if (!response.ok) {
      throw new Error("Unable to generate incident report.");
    }

    const contentType = response.headers.get("Content-Type") || "";

    if (!contentType.startsWith("application/pdf")) {
      throw new Error("Invalid incident report format.");
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;
    link.download = `sentinel-incident-${alertId}.pdf`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);

    if (state.currentPage === originPage && state.selectedAlertId === alertId) {
      notify("Incident report generated.", "success");
    }
  } catch (error) {
    if (state.currentPage === originPage && state.selectedAlertId === alertId) {
      notify(error.message, "error");
    }
  } finally {
    button.disabled = false;
    button.textContent = originalText;
  }
}

/* Case event handlers */

export function bindCaseEvents(render, postData) {
  const saveButton = getElement("saveCase");
  const closeButton = getElement("closeCase");
  const reportButton = getElement("downloadReport");

  if (saveButton) {
    saveButton.onclick = () =>
      postData("alert", {
        id: state.selectedAlertId,
        status: getElement("caseStatus").value,
        notes: getElement("notes").value,
      });
  }

  if (closeButton) {
    closeButton.onclick = () => {
      state.selectedAlertId = null;
      render();
    };
  }

  if (reportButton) {
    reportButton.onclick = () => downloadIncidentReport(reportButton);
  }
}
