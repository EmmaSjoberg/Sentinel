import { state } from "./state.js";
export const getElement = (id) => document.getElementById(id);

/* HTML and formatting helpers */

export function escapeHtml(value) {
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

export function formatDate(value) {
  return escapeHtml(String(value).replace("T", " ").replace("+00:00", " UTC"));
}

/* File download */

export function downloadFile(name, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");

  link.href = url;
  link.download = name;
  link.click();

  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* Protect exported cells against CSV formula injection */

export function formatCsvCell(value) {
  const escapedValue = String(value ?? "")
    .replace(/^[\s]*[=+@-]/, (match) => "'" + match)
    .replaceAll('"', '""');

  return `"${escapedValue}"`;
}

/* Notifications */

export function clearNotice() {
  clearTimeout(state.noticeTimer);

  const notice = getElement("notice");

  notice.replaceChildren();
  notice.className = "";
}

export function notify(message, type = "success") {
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

  state.noticeTimer = setTimeout(clearNotice, 5000);
}
