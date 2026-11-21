/**
 * Phase 7 live-traffic stream client.
 *
 * Uses Socket.IO with automatic reconnect and a polling fallback. Rendered
 * values are always assigned via textContent so stream data is never treated
 * as markup. The in-browser buffer is capped to bound memory use.
 */

"use strict";

document.addEventListener("DOMContentLoaded", () => {
    const config = document.getElementById("live-config");
    const tbody = document.getElementById("live-rows");
    if (!config || !tbody) return;

    const simulation = config.getAttribute("data-simulation") === "true";
    const rowCap = Math.max(1, parseInt(config.getAttribute("data-row-cap") || "100", 10));
    const connectionEl = document.getElementById("live-connection");
    const countEl = document.getElementById("live-row-count");
    const droppedEl = document.getElementById("live-dropped");
    const statusEl = document.getElementById("live-status");
    const toggleButton = document.getElementById("live-toggle");

    let paused = false;
    let dropped = 0;
    let rows = 0;
    let socket = null;
    let pollTimer = null;
    let connected = false;

    const cells = tbody.querySelectorAll("tr");
    rows = cells.length && cells[0].id !== "live-empty" ? cells.length : 0;
    updateCounters();

    function updateCounters() {
        if (countEl) countEl.textContent = String(rows);
        if (droppedEl) droppedEl.textContent = String(dropped);
    }

    function setConnection(text) {
        if (connectionEl) connectionEl.textContent = text;
    }

    function makeCell(text, className) {
        const cell = document.createElement("td");
        cell.textContent = text === null || text === undefined ? "" : String(text);
        if (className) cell.className = className;
        return cell;
    }

    function addRow(event) {
        if (paused) {
            dropped += 1;
            updateCounters();
            return;
        }

        const empty = document.getElementById("live-empty");
        if (empty) empty.remove();

        const data = event.data || {};
        const row = document.createElement("tr");
        row.appendChild(makeCell(data.timestamp || new Date().toISOString(), "mono-cell"));
        row.appendChild(makeCell(data.src_ip, "mono-strong"));
        row.appendChild(makeCell(`${data.dst_ip || ""}:${data.port || ""}`, "mono-cell"));
        row.appendChild(makeCell(data.protocol || "-"));
        row.appendChild(makeCell(data.label || "-", "strong"));
        row.appendChild(makeCell(
            typeof data.confidence === "number" ? data.confidence.toFixed(2) : "-",
            "mono-cell"
        ));

        if (simulation) {
            row.appendChild(makeCell(data.ground_truth || "n/a", "mono-cell"));
            const result = document.createElement("td");
            const correct = data.ground_truth && String(data.ground_truth) === String(data.label);
            const badge = document.createElement("span");
            badge.className = "badge " + (correct ? "badge-benign badge-correct" : "badge-medium badge-incorrect");
            badge.textContent = data.ground_truth ? (correct ? "correct" : "incorrect") : "n/a";
            result.appendChild(badge);
            row.appendChild(result);
        }

        row.appendChild(makeCell(data.model_version || "-", "mono-cell"));
        tbody.insertBefore(row, tbody.firstChild);
        rows += 1;

        while (tbody.children.length > rowCap) {
            tbody.removeChild(tbody.lastElementChild);
        }
        rows = tbody.children.length;
        updateCounters();
    }

    function handleEvent(event) {
        if (!event || !event.type) return;
        if (event.type === "new_detection") {
            addRow(event);
        } else if (event.type === "new_alert") {
            if (statusEl) statusEl.textContent = `alert: ${event.data.label || event.data.id || "new"}`;
        } else if (event.type === "block:created" || event.type === "block:expired") {
            if (statusEl) statusEl.textContent = `${event.type}: ${event.data.ip_address || "-"}`;
        } else if (event.type === "sensor:status" || event.type === "queue:status") {
            const parts = [];
            if (event.data.sensor) parts.push(`sensor=${event.data.sensor}`);
            if (typeof event.data.queue_depth === "number") parts.push(`queue=${event.data.queue_depth}`);
            if (typeof event.data.lag_ms === "number") parts.push(`lag=${event.data.lag_ms}ms`);
            if (parts.length && statusEl) statusEl.textContent = parts.join(" ");
        }
    }

    function startPolling() {
        if (pollTimer) return;
        setConnection("polling fallback");
        pollTimer = window.setInterval(async () => {
            try {
                const response = await window.apiFetch("/api/v1/stats/dashboard?range_minutes=60");
                if (!response.ok) return;
                const payload = await response.json();
                if (statusEl) {
                    statusEl.textContent = `poll: ${payload.kpis ? payload.kpis.attacks_detected : 0} attacks`;
                }
            } catch (error) {
                console.error("Polling fallback failed", error);
            }
        }, 5000);
    }

    function connect() {
        if (typeof window.io !== "function") {
            startPolling();
            return;
        }

        socket = window.io("/live", {
            reconnection: true,
            reconnectionDelay: 1000,
            reconnectionDelayMax: 5000,
            transports: ["websocket", "polling"],
        });

        socket.on("connect", () => {
            connected = true;
            setConnection("connected");
            if (pollTimer) {
                window.clearInterval(pollTimer);
                pollTimer = null;
            }
        });

        socket.on("disconnect", () => {
            connected = false;
            setConnection("reconnecting");
        });

        socket.on("connect_error", () => {
            connected = false;
            startPolling();
        });

        socket.on("live:state", (state) => {
            if (state && state.batching_seconds) {
                if (statusEl) statusEl.textContent = `batched every ${state.batching_seconds}s`;
            }
        });

        socket.on("live:batch", (batch) => {
            if (batch && Array.isArray(batch.events)) {
                batch.events.forEach(handleEvent);
            }
        });
    }

    if (toggleButton) {
        toggleButton.addEventListener("click", () => {
            paused = !paused;
            toggleButton.textContent = paused ? "Resume stream" : "Pause stream";
            toggleButton.setAttribute("aria-pressed", paused ? "true" : "false");
        });
    }

    connect();
});
