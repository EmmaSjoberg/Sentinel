export const pages = [
  "Overview",
  "Alerts",
  "Event Explorer",
  "Investigations",
  "Detection Rules",
  "Audit Log",
  "Data Management",
];

export const pageDescriptions = {
  Overview: "Monitor authentication activity and prioritize security alerts.",
  Alerts: "Review detected threats and document your assessment.",
  "Event Explorer": "Search and filter the underlying authentication logs.",
  Investigations: "Review ongoing security cases and record findings.",
  "Detection Rules": "Configure how suspicious activity is detected.",
  "Audit Log": "Review changes made within Sentinel.",
  "Data Management": "Import and export synthetic security data.",
};

export const navigationIcons = {
  Overview: "▦",
  Alerts: "⚠",
  "Event Explorer": "≡",
  Investigations: "⌕",
  "Detection Rules": "◇",
  "Audit Log": "▤",
  "Data Management": "⇅",
};

export const caseStatuses = [
  "New",
  "Investigating",
  "False Positive",
  "Resolved",
];

export const severityLevels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export const severityRank = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export const ruleDescriptions = {
  "Repeated failed logins": "Failed attempts from one IP",
  "Password spraying": "Distinct failed accounts from one IP",
  "Successful login after failures":
    "Success following failures for the same account",
  "Suspicious login hours": "Successful login between 00:00 and 05:00 UTC",
  "Unusual login volume": "Total authentication events from one IP",
};

export const auditActionLabels = {
  rule: "Rule updated",
  demo: "Demo initialized",
  import: "Data imported",
  alert: "Case updated",
  reset: "Demo reset",
};

export const pageSize = 10;
