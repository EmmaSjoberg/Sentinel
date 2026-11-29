import { state } from "../state.js";

import { getElement, downloadFile, formatCsvCell } from "../utils.js";

import { renderPanel, renderAuditTable } from "../components.js";

import { renderPagination } from "../filters.js";

/* Audit Log */

export function renderAuditLog() {
  return renderPanel(
    "Recorded changes",
    `
      <p>
        Track changes made within Sentinel,
        including case updates, rule changes and imports.
        This local demo does not identify individual operators.
      </p>

      ${renderPagination(state.data.audit, renderAuditTable)}
    `,
  );
}

/* Data Management */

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
        ${state.data.events.length} stored events
        · ${state.data.alerts.length} alerts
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

export function renderDataManagement() {
  return `
    <div class="data-grid">
      ${renderImportPanel()}
      ${renderExportPanel()}
    </div>

    ${renderDemoPanel()}
  `;
}

/* File export */

function downloadTemplate() {
  const content = [
    "timestamp,ip_address,username,status,source",
    "2026-11-28T10:00:00,192.0.2.10,demo_user,SUCCESS,web",
    "",
  ].join("\r\n");

  downloadFile("sentinel-template.csv", content, "text/csv");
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

  const records = type === "all" ? state.data : state.data[type];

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

/* Import event handlers */

function bindImportEvents(postData, notify) {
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

/* Export event handlers */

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

/* Demo reset */

function bindResetEvent(postData) {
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

/* Data Management event handlers */

export function bindDataManagementEvents(postData, notify) {
  bindImportEvents(postData, notify);
  bindExportEvents();
  bindResetEvent(postData);
}
