import { state } from "./state.js";
import { auditActionLabels } from "./config.js";
import { escapeHtml, formatDate } from "./utils.js";

/* Shared HTML components */

export function renderTag(value) {
  return `
    <span class="tag ${escapeHtml(value)}">
      ${escapeHtml(value)}
    </span>
  `;
}

export function renderPanel(title, body) {
  return `
    <div class="panel">
      <h2>${title}</h2>
      ${body}
    </div>
  `;
}

export function renderOptions(options, selectedValue) {
  return options
    .map(
      ([value, label]) => `
        <option
          value="${escapeHtml(value)}"
          ${selectedValue === value ? "selected" : ""}
        >
          ${escapeHtml(label)}
        </option>
      `,
    )
    .join("");
}

/* Table components */

export function renderTable(headers, rows) {
  const headerHtml = headers
    .map(
      (header) => `
        <th scope="col">
          ${escapeHtml(header || "Action")}
        </th>
      `,
    )
    .join("");

  const rowsHtml = rows
    .map((row) => {
      const cells = row
        .map(
          (cell, index) => `
            <td>
              <span class="cell-label" aria-hidden="true">
                ${escapeHtml(headers[index] || "Action")}
              </span>

              <span class="cell-value">
                ${cell}
              </span>
            </td>
          `,
        )
        .join("");

      return `<tr>${cells}</tr>`;
    })
    .join("");

  const emptyState = `
    <tr>
      <td colspan="${headers.length}">
        No matching records. Try changing your filters.
      </td>
    </tr>
  `;

  return `
    <div class="tablewrap">
      <table>
        <thead>
          <tr>${headerHtml}</tr>
        </thead>

        <tbody>
          ${rowsHtml || emptyState}
        </tbody>
      </table>
    </div>
  `;
}

export function renderAlertTable(alerts) {
  const showStatus = state.currentPage !== "Investigations";

  const headers = [
    "Rule",
    "Severity",
    "IP address",
    "Time (UTC)",
    ...(showStatus ? ["Status"] : []),
    "Action",
  ];

  const rows = alerts.map((alert) => {
    const statusClass = alert.status.replaceAll(" ", "-");

    const status = `
      <span class="case-status ${escapeHtml(statusClass)}">
        ${escapeHtml(alert.status)}
      </span>
    `;

    const inspectButton = `
      <button data-alert="${escapeHtml(alert.id)}">
        Inspect
      </button>
    `;

    return [
      escapeHtml(alert.rule),
      renderTag(alert.severity),
      escapeHtml(alert.ip_address),
      formatDate(alert.timestamp),
      ...(showStatus ? [status] : []),
      inspectButton,
    ];
  });

  return renderTable(headers, rows);
}

export function renderEventTable(events) {
  const headers = ["Time (UTC)", "IP address", "Account", "Result", "Source"];

  const rows = events.map((event) => [
    formatDate(event.timestamp),
    escapeHtml(event.ip_address),
    escapeHtml(event.username),
    renderTag(event.status),
    escapeHtml(event.source),
  ]);

  return renderTable(headers, rows);
}

export function renderAuditTable(entries) {
  const headers = ["Time (UTC)", "Action", "Detail"];

  const rows = entries.map((entry) => [
    formatDate(entry.timestamp),
    escapeHtml(auditActionLabels[entry.action] || entry.action),
    escapeHtml(entry.detail),
  ]);

  return renderTable(headers, rows);
}
