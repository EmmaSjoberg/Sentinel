const pages = [
  "Overview",
  "Alerts",
  "Event Explorer",
  "Investigations",
  "Detection Rules",
  "Audit Log",
  "Data Management",
];

const pageDescriptions = {
  Overview: "Monitor authentication activity and prioritize security alerts.",
  Alerts: "Review detected threats and document your assessment.",
  "Event Explorer": "Search and filter the underlying authentication logs.",
  Investigations: "Review ongoing security cases and record findings.",
  "Detection Rules": "Configure how suspicious activity is detected.",
  "Audit Log": "Review changes made within Sentinel.",
  "Data Management": "Import and export synthetic security data.",
};

const navigationIcons = {
  Overview: "▦",
  Alerts: "⚠",
  "Event Explorer": "≡",
  Investigations: "⌕",
  "Detection Rules": "◇",
  "Audit Log": "▤",
  "Data Management": "⇅",
};

const caseStatuses = ["New", "Investigating", "False Positive", "Resolved"];

const severityLevels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

const severityRank = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const ruleDescriptions = {
  "Repeated failed logins": "Failed attempts from one IP",
  "Password spraying": "Distinct failed accounts from one IP",
  "Successful login after failures":
    "Success following failures for the same account",
  "Suspicious login hours": "Successful login between 00:00 and 05:00 UTC",
  "Unusual login volume": "Total authentication events from one IP",
};

const auditActionLabels = {
  rule: "Rule updated",
  demo: "Demo initialized",
  import: "Data imported",
  alert: "Case updated",
  reset: "Demo reset",
};

const pageSize = 10;
const getElement = (id) => document.getElementById(id);

let data;
let currentPage = "Overview";
let searchQuery = "";
let statusFilter = "";
let severityFilter = "";
let sourceFilter = "";
let sortOrder = "newest";
let offset = 0;
let selectedAlertId = null;
let noticeTimer;

/*HTML and formatting helpers*/

function escapeHtml(value) {
  const characters = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  };

  return String(value ?? "").replace(
    /[&<>"']/g,
    (character) => characters[character],
  );
}

function formatDate(value) {
  return escapeHtml(String(value).replace("T", " ").replace("+00:00", " UTC"));
}

function renderTag(value) {
  return `
    <span class="tag ${escapeHtml(value)}">
      ${escapeHtml(value)}
    </span>
  `;
}

function renderPanel(title, body) {
  return `
    <div class="panel">
      <h2>${title}</h2>
      ${body}
    </div>
  `;
}

function renderOptions(options, selectedValue) {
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

/*Table components*/

function renderTable(headers, rows) {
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

function renderAlertTable(alerts) {
  const showStatus = currentPage !== "Investigations";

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

function renderEventTable(events) {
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

function renderAuditTable(entries) {
  const headers = ["Time (UTC)", "Action", "Detail"];

  const rows = entries.map((entry) => [
    formatDate(entry.timestamp),
    escapeHtml(auditActionLabels[entry.action] || entry.action),
    escapeHtml(entry.detail),
  ]);

  return renderTable(headers, rows);
}

/*API communication*/

async function refreshData() {
  const response = await fetch("/api/report");

  if (!response.ok) {
    throw new Error("Unable to load data");
  }

  data = await response.json();
  render();
}

async function postData(action, body) {
  const originPage = currentPage;

  try {
    const response = await fetch(`/api/${action}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Unable to complete the request");
    }

    await refreshData();

    if (currentPage === originPage) {
      const type = result.changed === false ? "info" : "success";

      notify(result.message, type);
    }
  } catch (error) {
    if (currentPage === originPage) {
      notify(error.message, "error");
    }
  }
}

/*Notifications*/

function clearNotice() {
  clearTimeout(noticeTimer);

  const notice = getElement("notice");

  notice.replaceChildren();
  notice.className = "";
}

function notify(message, type = "success") {
  clearNotice();

  const notice = getElement("notice");
  notice.className = type;

  const messageElement = document.createElement("span");
  messageElement.textContent = message;

  const closeButton = document.createElement("button");

  closeButton.textContent = "×";
  closeButton.setAttribute("aria-label", "Dismiss notification");

  closeButton.onclick = clearNotice;

  notice.append(messageElement, closeButton);

  noticeTimer = setTimeout(clearNotice, 5000);
}

/*Navigation*/

function resetFilters() {
  searchQuery = "";
  statusFilter = "";
  severityFilter = "";
  sourceFilter = "";
  sortOrder = "newest";
  offset = 0;
}

function navigateTo(page) {
  clearNotice();
  resetFilters();

  currentPage = page;
  selectedAlertId = null;

  render();

  getElement("heading").focus();
  getElement("nav").classList.remove("open");

  getElement("menu").setAttribute("aria-expanded", "false");
}

function renderNavigation() {
  const groups = [
    ["Monitoring", pages.slice(0, 3)],
    ["Response", pages.slice(3, 5)],
    ["Administration", pages.slice(5)],
  ];

  getElement("nav").innerHTML = groups
    .map(([group, items]) => {
      const buttons = items
        .map((page) => {
          const isActive = page === currentPage;

          return `
            <button
              class="${isActive ? "active" : ""}"
              data-page="${page}"
              ${isActive ? 'aria-current="page"' : ""}
            >
              <span
                aria-hidden="true"
                class="nav-icon"
              >
                ${navigationIcons[page]}
              </span>

              ${page}
            </button>
          `;
        })
        .join("");

      return `
        <div class="nav-group">
          <span class="nav-label">${group}</span>
          ${buttons}
        </div>
      `;
    })
    .join("");

  getElement("heading").textContent =
    currentPage === "Overview" ? "Security overview" : currentPage;

  getElement("subtitle").textContent = pageDescriptions[currentPage];
}

/*Filtering and sorting*/

function renderStatusFilter(options) {
  if (currentPage === "Investigations") {
    return "";
  }

  const isEventExplorer = currentPage === "Event Explorer";

  const label = isEventExplorer ? "Result" : "Status";

  const defaultLabel = isEventExplorer ? "All results" : "All statuses";

  return `
    <label>
      ${label}

      <select id="filter">
        ${renderOptions(
          [["", defaultLabel], ...options.map((option) => [option, option])],
          statusFilter,
        )}
      </select>
    </label>
  `;
}

function renderSourceFilter() {
  if (currentPage !== "Event Explorer") {
    return "";
  }

  const sources = [...new Set(data.events.map((event) => event.source))].sort();

  return `
    <label>
      Source

      <select id="source">
        ${renderOptions(
          [["", "All sources"], ...sources.map((source) => [source, source])],
          sourceFilter,
        )}
      </select>
    </label>
  `;
}

function renderSeverityFilter() {
  if (currentPage === "Event Explorer") {
    return "";
  }

  return `
    <label>
      Severity

      <select id="severity">
        ${renderOptions(
          [
            ["", "All levels"],
            ...severityLevels.map((level) => [level, level]),
          ],
          severityFilter,
        )}
      </select>
    </label>
  `;
}

function renderSortFilter() {
  const options = [
    ["newest", "Newest first"],
    ["oldest", "Oldest first"],
    ["risk", "Highest severity"],
  ].filter(([value]) => currentPage !== "Event Explorer" || value !== "risk");

  return `
    <label>
      Sort by

      <select id="sort">
        ${renderOptions(options, sortOrder)}
      </select>
    </label>
  `;
}

function renderToolbar(options) {
  const hasActiveFilters =
    searchQuery ||
    statusFilter ||
    severityFilter ||
    sourceFilter ||
    sortOrder !== "newest";

  return `
    <div class="toolbar">
      <label>
        Search

        <input
          id="search"
          placeholder="IP, account or keyword"
          value="${escapeHtml(searchQuery)}"
        >
      </label>

      ${renderStatusFilter(options)}
      ${renderSourceFilter()}
      ${renderSeverityFilter()}
      ${renderSortFilter()}

      <button
        id="clear"
        class="reset-filter"
        ${hasActiveFilters ? "" : "disabled"}
      >
        ↺ Clear filters
      </button>
    </div>
  `;
}

function filterRecords(records) {
  const normalizedQuery = searchQuery.toLowerCase();

  return records
    .filter((record) => {
      const matchesQuery = JSON.stringify(record)
        .toLowerCase()
        .includes(normalizedQuery);

      const matchesStatus = !statusFilter || record.status === statusFilter;

      const matchesSeverity =
        !severityFilter || record.severity === severityFilter;

      const matchesSource = !sourceFilter || record.source === sourceFilter;

      return matchesQuery && matchesStatus && matchesSeverity && matchesSource;
    })
    .sort((first, second) => {
      if (sortOrder === "risk") {
        return (
          severityRank[second.severity] - severityRank[first.severity] ||
          second.timestamp.localeCompare(first.timestamp)
        );
      }

      if (sortOrder === "oldest") {
        return first.timestamp.localeCompare(second.timestamp);
      }

      return second.timestamp.localeCompare(first.timestamp);
    });
}

/*Pagination*/

function renderPagination(records, renderRecords) {
  const totalPages = Math.max(1, Math.ceil(records.length / pageSize));

  offset = Math.min(offset, (totalPages - 1) * pageSize);

  const current = offset / pageSize + 1;

  const pageNumbers = [
    ...new Set(
      [1, current - 1, current, current + 1, totalPages].filter(
        (number) => number >= 1 && number <= totalPages,
      ),
    ),
  ].sort((first, second) => first - second);

  const buttons = pageNumbers
    .map((number, index) => {
      const showEllipsis = index > 0 && number - pageNumbers[index - 1] > 1;

      return `
        ${showEllipsis ? "<span>…</span>" : ""}

        <button
          data-number="${number}"
          ${number === current ? 'aria-current="page"' : ""}
          aria-label="Page ${number}"
        >
          ${number}
        </button>
      `;
    })
    .join("");

  const firstRecord = records.length ? offset + 1 : 0;

  const lastRecord = Math.min(offset + pageSize, records.length);

  const visibleRecords = records.slice(offset, offset + pageSize);

  return `
    ${renderRecords(visibleRecords)}

    <div class="toolbar pagination">
      <span aria-live="polite">
        Showing ${firstRecord}–${lastRecord}
        of ${records.length}
      </span>

      <button
        id="prev"
        ${offset === 0 ? "disabled" : ""}
      >
        Previous
      </button>

      ${buttons}

      <button
        id="next"
        ${offset + pageSize >= records.length ? "disabled" : ""}
      >
        Next
      </button>
    </div>
  `;
}

/*Overview*/

function renderMetrics(activeAlerts) {
  const metrics = [
    ["Total events", data.summary.total],
    ["Failed logins", data.summary.failure],
    ["Active alerts", activeAlerts.length],
    [
      "Open investigations",
      data.alerts.filter((alert) => alert.status === "Investigating").length,
    ],
  ];

  return `
    <div class="cards">
      ${metrics
        .map(
          ([label, value]) => `
            <div class="metric">
              <span>${label}</span>
              <strong>${value}</strong>
            </div>
          `,
        )
        .join("")}
    </div>
  `;
}

function getDailyTimeline() {
  const days = {};

  for (const entry of data.summary.timeline) {
    const day = entry.hour.slice(0, 10);

    days[day] ??= {
      hour: day,
      success: 0,
      failure: 0,
    };

    days[day].success += entry.success;
    days[day].failure += entry.failure;
  }

  return Object.values(days);
}

function renderAuthenticationChart() {
  const timeline = getDailyTimeline();

  const maximum = Math.max(
    1,
    ...timeline.map((entry) => entry.success + entry.failure),
  );

  const axis = [maximum, Math.round(maximum / 2), 0]
    .map((value) => `<span>${value}</span>`)
    .join("");

  const bars = timeline
    .map((entry) => {
      const successHeight = (entry.success / maximum) * 100;

      const failureHeight = (entry.failure / maximum) * 100;

      const description = escapeHtml(
        `${entry.hour}: ${entry.success} successful, ` +
          `${entry.failure} failed`,
      );

      return `
        <div
          class="bar"
          tabindex="0"
          aria-label="${description}"
          title="${description}"
        >
          <i style="height:${successHeight}%"></i>
          <b style="height:${failureHeight}%"></b>
        </div>
      `;
    })
    .join("");

  const dates = [
    timeline[0],
    timeline[Math.floor(timeline.length / 2)],
    timeline.at(-1),
  ]
    .filter(Boolean)
    .map(
      (entry) => `
        <span>
          ${escapeHtml(entry.hour.slice(5))}
        </span>
      `,
    )
    .join("");

  return renderPanel(
    "Authentication activity",
    `
      <p>Blue: success · Red: failure · Daily UTC</p>

      <div class="chart-layout">
        <div class="chart-axis">
          ${axis}
        </div>

        <div class="chart">
          ${bars}
        </div>
      </div>

      <div class="chart-dates">
        ${dates}
      </div>
    `,
  );
}

function renderSeverityChart(activeAlerts) {
  const rows = severityLevels
    .map((level) => {
      const count = activeAlerts.filter(
        (alert) => alert.severity === level,
      ).length;

      const percentage = (count / Math.max(1, activeAlerts.length)) * 100;

      return `
        <div class="severity-row ${level}">
          <span>${level}</span>

          <div class="track">
            <span style="width:${percentage}%"></span>
          </div>

          <strong>${count}</strong>
        </div>
      `;
    })
    .join("");

  return renderPanel("Active alert severity", rows);
}

function renderOverview() {
  const activeAlerts = data.alerts.filter(
    (alert) => alert.status === "New" || alert.status === "Investigating",
  );

  const recentAlerts = renderPanel(
    "Recent alerts",
    `
      ${renderAlertTable(data.alerts.slice(0, 5))}

      <div class="actions">
        <button data-page="Alerts">
          View all alerts
        </button>
      </div>
    `,
  );

  return `
    ${renderMetrics(activeAlerts)}

    <div class="split">
      ${renderAuthenticationChart()}
      ${renderSeverityChart(activeAlerts)}
    </div>

    ${recentAlerts}
  `;
}

/*Alerts and investigations*/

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

      <textarea id="notes">${escapeHtml(alert.notes)}</textarea>

      <div class="actions">
        <button class="primary" id="saveCase">
          Save case
        </button>

        <button id="closeCase">
          Back to list
        </button>
      </div>
    `,
  );

  const relatedEvents = data.events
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

function renderCaseList(alerts, title) {
  if (selectedAlertId) {
    const selectedAlert = data.alerts.find(
      (alert) => alert.id === selectedAlertId,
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

function renderAlerts() {
  return renderCaseList(data.alerts, "Security cases");
}

function renderInvestigations() {
  const investigations = data.alerts.filter(
    (alert) => alert.status === "Investigating",
  );

  return renderCaseList(investigations, "Open investigations");
}

/*Event Explorer*/

function renderEventExplorer() {
  return renderPanel(
    "Authentication events",
    renderToolbar(["SUCCESS", "FAILURE"]) +
      renderPagination(filterRecords(data.events), renderEventTable),
  );
}

/*Detection Rules*/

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
        value="${rule.threshold}"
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
        value="${rule.minutes}"
      >
    </label>
  `;
}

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

function renderDetectionRules() {
  const rules = data.rules.map(renderDetectionRule).join("");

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

/*Audit Log*/

function renderAuditLog() {
  return renderPanel(
    "Recorded changes",
    `
      <p>
        Track changes made within Sentinel,
        including case updates, rule changes and imports.
        This local demo does not identify individual operators.
      </p>

      ${renderPagination(data.audit, renderAuditTable)}
    `,
  );
}

/*Data Management*/

function renderImportPanel() {
  return renderPanel(
    "Import authentication logs",
    `
      <p>
        Use synthetic CSV data only.
        Exact duplicates are ignored.
        Timestamps without offsets are interpreted as UTC.
      </p>

      <div id="drop" class="drop">
        <label for="file">
          Choose or drop a CSV file (max 1 MB)
        </label>

        <input
          id="file"
          type="file"
          accept=".csv,text/csv"
          hidden
        >

        <button id="chooseFile" type="button">
          Choose file
        </button>

        <p id="filename" aria-live="polite"></p>
      </div>

      <div class="actions">
        <button
          class="primary"
          id="import"
          disabled
        >
          Import and analyze
        </button>

        <button id="template">
          Download CSV template
        </button>
      </div>
    `,
  );
}

function renderExportPanel() {
  return renderPanel(
    "Export security data",
    `
      <div class="toolbar">
        <label>
          Data type

          <select id="exportType">
            <option value="alerts">
              Security alerts
            </option>

            <option value="events">
              Authentication events
            </option>

            <option value="audit">
              Audit log
            </option>

            <option value="all">
              Complete report
            </option>
          </select>
        </label>

        <label>
          File format

          <select id="format">
            <option value="csv">CSV</option>
            <option value="json">JSON</option>
          </select>
        </label>

        <button class="primary" id="download">
          Export data
        </button>
      </div>
    `,
  );
}

function renderDemoPanel() {
  return renderPanel(
    "Demo environment",
    `
      <p>
        ${data.events.length} stored events
        · ${data.alerts.length} alerts
      </p>

      <p>
        Reset restores the original synthetic dataset
        and removes imported data, case notes,
        rule changes and audit history.
      </p>

      <button class="reset-filter" id="reset">
        Reset demo data
      </button>
    `,
  );
}

function renderDataManagement() {
  return `
    <div class="data-grid">
      ${renderImportPanel()}
      ${renderExportPanel()}
    </div>

    ${renderDemoPanel()}
  `;
}

/*File export*/

function downloadFile(name, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");

  link.href = url;
  link.download = name;
  link.click();

  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadTemplate() {
  const content = [
    "timestamp,ip_address,username,status,source",
    "2026-11-28T10:00:00,192.0.2.10,demo_user,SUCCESS,web",
    "",
  ].join("\r\n");

  downloadFile("sentinel-template.csv", content, "text/csv");
}

/*Protect exported cells against CSV formula injection*/

function formatCsvCell(value) {
  const escapedValue = String(value ?? "")
    .replace(/^[\s]*[=+@-]/, (match) => "'" + match)
    .replaceAll('"', '""');

  return `"${escapedValue}"`;
}

function createCsv(records, type) {
  const defaultColumns = {
    alerts: [
      "id",
      "rule",
      "severity",
      "ip_address",
      "timestamp",
      "status",
      "notes",
    ],
    events: ["timestamp", "ip_address", "username", "status", "source"],
    audit: ["timestamp", "action", "detail"],
  };

  const columns = records.length
    ? Object.keys(records[0])
    : defaultColumns[type];

  const rows = records.map((record) =>
    columns.map((column) => formatCsvCell(record[column])).join(","),
  );

  return [columns.join(","), ...rows].join("\r\n");
}

function exportData() {
  const type = getElement("exportType").value;
  const format = getElement("format").value;

  const records = type === "all" ? data : data[type];

  if (format === "json") {
    downloadFile(
      `sentinel-${type}.json`,
      JSON.stringify(records, null, 2),
      "application/json",
    );

    return;
  }

  downloadFile(`sentinel-${type}.csv`, createCsv(records, type), "text/csv");
}

/*Filter event handlers*/

function bindFilterEvents() {
  const searchInput = getElement("search");

  if (searchInput) {
    searchInput.oninput = (event) => {
      searchQuery = event.target.value;
      offset = 0;

      const cursorPosition = event.target.selectionStart;

      render();

      const updatedInput = getElement("search");

      updatedInput.focus();
      updatedInput.setSelectionRange(cursorPosition, cursorPosition);
    };
  }

  const filters = [
    [
      "filter",
      (value) => {
        statusFilter = value;
      },
    ],
    [
      "source",
      (value) => {
        sourceFilter = value;
      },
    ],
    [
      "severity",
      (value) => {
        severityFilter = value;
      },
    ],
    [
      "sort",
      (value) => {
        sortOrder = value;
      },
    ],
  ];

  for (const [id, updateFilter] of filters) {
    const element = getElement(id);

    if (!element) {
      continue;
    }

    element.onchange = (event) => {
      updateFilter(event.target.value);

      offset = 0;
      render();

      getElement(id)?.focus();
    };
  }

  const clearButton = getElement("clear");

  if (clearButton) {
    clearButton.onclick = () => {
      resetFilters();
      render();

      getElement("search").focus();
    };
  }
}

/*Pagination event handlers*/

function bindPaginationEvents() {
  const previousButton = getElement("prev");
  const nextButton = getElement("next");

  if (previousButton) {
    previousButton.onclick = () => {
      offset = Math.max(0, offset - pageSize);
      render();
    };
  }

  if (nextButton) {
    nextButton.onclick = () => {
      offset += pageSize;
      render();
    };
  }
}

/*Case event handlers*/

function bindCaseEvents() {
  const saveButton = getElement("saveCase");
  const closeButton = getElement("closeCase");

  if (saveButton) {
    saveButton.onclick = () =>
      postData("alert", {
        id: selectedAlertId,
        status: getElement("caseStatus").value,
        notes: getElement("notes").value,
      });
  }

  if (closeButton) {
    closeButton.onclick = () => {
      selectedAlertId = null;
      render();
    };
  }
}

/*Detection rule event handlers*/

function getRuleValues(rule, index) {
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

function bindRuleEvents() {
  data.rules.forEach((rule, index) => {
    const thresholdInput = getElement(`n${index}`);
    const minutesInput = getElement(`m${index}`);
    const enabledInput = getElement(`e${index}`);

    const saveButton = document.querySelector(`[data-rule="${index}"]`);

    function updateSaveButton() {
      const values = getRuleValues(rule, index);

      const validThreshold = thresholdInput?.checkValidity() ?? true;

      const validMinutes = minutesInput?.checkValidity() ?? true;

      const validRepeatedLoginThreshold =
        rule.name !== "Repeated failed logins" || values.threshold >= 2;

      const hasChanges =
        values.threshold !== rule.threshold ||
        values.minutes !== rule.minutes ||
        values.enabled !== Boolean(rule.enabled);

      saveButton.disabled =
        !validThreshold ||
        !validMinutes ||
        !validRepeatedLoginThreshold ||
        !hasChanges;
    }

    const inputs = [thresholdInput, minutesInput, enabledInput];

    inputs.forEach((input) => {
      input?.addEventListener("input", updateSaveButton);
    });
  });
}

/*Data Management event handlers*/

function bindImportEvents() {
  const fileInput = getElement("file");
  const dropArea = getElement("drop");
  const importButton = getElement("import");

  let selectedFile;

  function selectFile(file) {
    selectedFile = file;

    getElement("filename").textContent = file ? file.name : "";

    importButton.disabled = !file;
  }

  getElement("chooseFile").onclick = () => {
    fileInput.click();
  };

  fileInput.onchange = (event) => {
    selectFile(event.target.files[0]);
  };

  dropArea.ondragover = (event) => {
    event.preventDefault();
  };

  dropArea.ondrop = (event) => {
    event.preventDefault();
    selectFile(event.dataTransfer.files[0]);
  };

  importButton.onclick = async () => {
    if (!selectedFile) {
      return;
    }

    if (selectedFile.size > 1000000) {
      notify("File exceeds 1 MB", "error");
      return;
    }

    try {
      const content = await selectedFile.text();

      await postData("import", {
        csv: content,
      });
    } catch (error) {
      notify(error.message, "error");
    }
  };

  getElement("template").onclick = downloadTemplate;
}

function bindExportEvents() {
  const exportType = getElement("exportType");
  const format = getElement("format");

  exportType.onchange = () => {
    const isCompleteReport = exportType.value === "all";

    format.options[0].disabled = isCompleteReport;

    if (isCompleteReport) {
      format.value = "json";
    }
  };

  getElement("download").onclick = exportData;
}

function bindResetEvent() {
  getElement("reset").onclick = () => {
    const confirmed = confirm(
      "Reset demo data? Imported events, notes, " +
        "rule changes and audit history will be removed.",
    );

    if (confirmed) {
      postData("reset", {
        confirm: true,
      });
    }
  };
}

function bindDataManagementEvents() {
  bindImportEvents();
  bindExportEvents();
  bindResetEvent();
}

/*Page rendering*/

const pageRenderers = {
  Overview: renderOverview,
  Alerts: renderAlerts,
  "Event Explorer": renderEventExplorer,
  Investigations: renderInvestigations,
  "Detection Rules": renderDetectionRules,
  "Audit Log": renderAuditLog,
  "Data Management": renderDataManagement,
};

function render() {
  if (!data) {
    return;
  }

  renderNavigation();

  getElement("content").innerHTML = pageRenderers[currentPage]();

  bindFilterEvents();
  bindPaginationEvents();
  bindCaseEvents();

  if (currentPage === "Detection Rules") {
    bindRuleEvents();
  }

  if (currentPage === "Data Management") {
    bindDataManagementEvents();
  }
}

/*Global event handlers*/

document.addEventListener("click", (event) => {
  const button = event.target.closest("button");

  if (!button || button.disabled) {
    return;
  }

  if (button.dataset.number) {
    const pageNumber = Number(button.dataset.number);

    offset = (pageNumber - 1) * pageSize;

    render();

    document.querySelector(`[data-number="${pageNumber}"]`)?.focus();

    return;
  }

  if (button.dataset.page) {
    navigateTo(button.dataset.page);
    return;
  }

  if (button.dataset.alert) {
    if (currentPage === "Overview") {
      clearNotice();
      resetFilters();

      currentPage = "Alerts";
    }

    selectedAlertId = button.dataset.alert;

    render();

    getElement("heading").focus();

    return;
  }

  if (button.dataset.rule !== undefined) {
    const index = Number(button.dataset.rule);
    const rule = data.rules[index];

    postData("rule", getRuleValues(rule, index));
  }
});

getElement("menu").onclick = () => {
  const isOpen = getElement("nav").classList.toggle("open");

  getElement("menu").setAttribute("aria-expanded", String(isOpen));
};

/*Application initialization*/

refreshData().catch((error) => {
  notify(error.message, "error");
});
