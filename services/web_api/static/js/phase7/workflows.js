/**
 * Phase 7 workflow actions: alerts, blocks, approvals, model lifecycle,
 * settings, report downloads, and process refresh. All requests are sent
 * through window.apiFetch so CSRF and credentials are handled consistently.
 */

"use strict";

document.addEventListener("DOMContentLoaded", () => {
    initAlertActions();
    initBlockActions();
    initApprovalActions();
    initModelActions();
    initSettingsForm();
    initReportForm();
    initProcessRefresh();
});

async function postJson(url, body) {
    const response = await window.apiFetch(url, {
        method: "POST",
        body: JSON.stringify(body || {}),
    });
    let payload = {};
    try {
        payload = await response.json();
    } catch (error) {
        payload = {};
    }
    if (!response.ok) {
        throw new Error(payload.error || `request failed (${response.status})`);
    }
    return payload;
}

function flashStatus(element, message, isError) {
    if (!element) return;
    element.textContent = message;
    element.className = isError ? "badge badge-critical" : "badge badge-benign";
    window.setTimeout(() => {
        element.textContent = "";
        element.className = "live-state";
    }, 4000);
}

function initAlertActions() {
    document.querySelectorAll("[data-alert-action]").forEach((button) => {
        button.addEventListener("click", async () => {
            const action = button.getAttribute("data-alert-action");
            const alertId = button.getAttribute("data-alert-id");
            let url = "";
            let body = {};

            if (["acknowledged", "investigating", "resolved", "false_positive"].includes(action)) {
                url = `/api/v1/alerts/${alertId}/status`;
                body = { status: action };
            } else if (action === "assign") {
                const input = document.querySelector(`[data-alert-assign-input="${alertId}"]`);
                const userId = parseInt(input ? input.value : "", 10);
                if (!Number.isFinite(userId) || userId < 1) {
                    window.alert("Enter a valid user ID.");
                    return;
                }
                url = `/api/v1/alerts/${alertId}/assign`;
                body = { user_id: userId };
            } else if (action === "comment") {
                const input = document.querySelector(`[data-alert-comment-input="${alertId}"]`);
                const comment = input ? input.value.trim() : "";
                if (!comment) {
                    window.alert("Enter a comment first.");
                    return;
                }
                url = `/api/v1/alerts/${alertId}/comments`;
                body = { comment };
            } else {
                return;
            }

            try {
                const payload = await postJson(url, body);
                const statusEl = document.querySelector(`[data-alert-status="${alertId}"]`);
                if (statusEl && payload.status) statusEl.textContent = String(payload.status);
                const assigneeEl = document.querySelector(`[data-alert-assignee="${alertId}"]`);
                if (assigneeEl && payload.assigned_username) {
                    assigneeEl.textContent = String(payload.assigned_username);
                }
            } catch (error) {
                window.alert(`Alert action failed: ${error.message}`);
            }
        });
    });
}

function initBlockActions() {
    document.querySelectorAll("[data-block-action]").forEach((button) => {
        button.addEventListener("click", async () => {
            const action = button.getAttribute("data-block-action");
            const blockId = button.getAttribute("data-block-id");
            let url;
            let body = {};

            if (action === "unblock") {
                if (!window.confirm(`Unblock rule #${blockId}?`)) return;
                url = `/api/v1/prevention/blocked-ips/${blockId}/unblock`;
            } else if (action === "extend") {
                const text = window.prompt("Extend by how many minutes?", "15");
                if (text === null) return;
                const minutes = parseInt(text, 10);
                if (!Number.isFinite(minutes) || minutes < 1) return;
                url = `/api/v1/prevention/blocked-ips/${blockId}/extend`;
                body = { additional_minutes: minutes };
            } else {
                return;
            }

            try {
                await postJson(url, body);
                window.location.reload();
            } catch (error) {
                window.alert(`Block action failed: ${error.message}`);
            }
        });
    });
}

function initApprovalActions() {
    document.querySelectorAll("[data-approval-action]").forEach((button) => {
        button.addEventListener("click", async () => {
            const action = button.getAttribute("data-approval-action");
            const blockId = button.getAttribute("data-block-id");
            if (!window.confirm(`${action.toUpperCase()} approval for rule #${blockId}?`)) return;
            try {
                await postJson(`/api/v1/prevention/approvals/${blockId}/${action}`, { reason: "web ui" });
                window.location.reload();
            } catch (error) {
                window.alert(`Approval action failed: ${error.message}`);
            }
        });
    });
}

function initModelActions() {
    document.querySelectorAll("[data-model-action]").forEach((button) => {
        button.addEventListener("click", async () => {
            const action = button.getAttribute("data-model-action");
            const version = button.getAttribute("data-model-version");
            const message = button.getAttribute("data-confirm-message") ||
                `${action} ${version}?`;
            if (!window.confirm(message)) return;

            try {
                if (action === "promote") {
                    await postJson(`/api/v1/models/${encodeURIComponent(version)}/promote`, {
                        confirm: true,
                    });
                } else if (action === "rollback") {
                    await postJson("/api/v1/models/rollback", {
                        confirm: true,
                        target_version: version,
                    });
                } else {
                    return;
                }
                window.location.reload();
            } catch (error) {
                window.alert(`Model action failed: ${error.message}`);
            }
        });
    });
}

function initSettingsForm() {
    const form = document.querySelector("[data-settings-form]");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const result = document.getElementById("settings-result");
        if (!window.confirm("Apply these safety settings? The change will be audited.")) return;
        const body = {
            capture_mode: form.elements.capture_mode.value,
            kill_switch: form.elements.kill_switch.checked,
            approval_mode: form.elements.approval_mode.checked,
        };
        try {
            const response = await window.apiFetch("/api/v1/system/settings", {
                method: "PUT",
                body: JSON.stringify(body),
            });
            if (!response.ok) {
                const payload = await response.json().catch(() => ({}));
                throw new Error(payload.error || `request failed (${response.status})`);
            }
            flashStatus(result, "Settings saved", false);
        } catch (error) {
            flashStatus(result, error.message, true);
        }
    });
}

function initReportForm() {
    const form = document.querySelector("[data-report-form]");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const result = document.getElementById("report-result");
        const format = form.elements.format.value;
        const title = form.elements.title.value;
        const range = parseInt(form.elements.range_minutes.value, 10);
        try {
            const response = await window.apiFetch("/api/v1/reports/generate", {
                method: "POST",
                body: JSON.stringify({
                    format,
                    title,
                    range_minutes: Number.isFinite(range) ? range : 1440,
                }),
            });
            if (!response.ok) {
                const payload = await response.json().catch(() => ({}));
                throw new Error(payload.error || `request failed (${response.status})`);
            }
            const blob = await response.blob();
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");
            link.href = url;
            link.download = `report.${format}`;
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            URL.revokeObjectURL(url);
            flashStatus(result, "Report generated", false);
        } catch (error) {
            flashStatus(result, error.message, true);
        }
    });
}

function initProcessRefresh() {
    const button = document.querySelector("[data-process-refresh]");
    if (!button) return;
    button.addEventListener("click", async () => {
        try {
            const response = await window.apiFetch("/api/v1/system/processes");
            if (!response.ok) return;
            const data = await response.json();
            const tbody = document.querySelector("#process-table tbody");
            if (!tbody || !Array.isArray(data.processes)) return;
            tbody.textContent = "";
            data.processes.forEach((proc) => {
                const row = document.createElement("tr");
                [
                    proc.pid,
                    proc.name,
                    proc.cpu_percent,
                    proc.memory_percent,
                    proc.connections,
                    (proc.anomalies || []).join(", ") || "none",
                ].forEach((value, index) => {
                    const cell = document.createElement(index === 0 ? "th" : "td");
                    if (index === 0) cell.setAttribute("scope", "row");
                    cell.textContent = String(value);
                    row.appendChild(cell);
                });
                tbody.appendChild(row);
            });
        } catch (error) {
            console.error("Process refresh failed", error);
        }
    });
}
