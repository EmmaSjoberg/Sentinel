import { state } from "./state.js";

export async function refreshData(render) {
  const response = await fetch("/api/report");

  if (!response.ok) {
    throw new Error("Unable to load data");
  }

  state.data = await response.json();
  render();
}

export async function postData(action, body, render, notify) {
  const originPage = state.currentPage;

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

    await refreshData(render);

    if (state.currentPage === originPage) {
      const type = result.changed === false ? "info" : "success";

      notify(result.message, type);
    }
  } catch (error) {
    if (state.currentPage === originPage) {
      notify(error.message, "error");
    }
  }
}
