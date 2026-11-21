/**
 * Phase 7 dashboard charts.
 *
 * Reads bounded, server-aggregated JSON from a data-* attribute and renders
 * local Chart.js charts. No inline scripts, no CDN, no build step.
 */

"use strict";

document.addEventListener("DOMContentLoaded", () => {
    const Chart = window.Chart;
    if (!Chart) return;

    const holder = document.getElementById("dashboard-chart-data");
    if (!holder) return;

    let data;
    try {
        data = JSON.parse(holder.getAttribute("data-chart-data") || "{}");
    } catch (error) {
        console.error("Invalid dashboard chart data", error);
        return;
    }

    Chart.defaults.color = "#8b949e";
    Chart.defaults.font.family = "var(--font-mono), monospace";

    const canvas = (id) => document.getElementById(id);

    const normalMalicious = canvas("chart-normal-malicious");
    if (normalMalicious) {
        new Chart(normalMalicious, {
            type: "doughnut",
            data: {
                labels: ["Normal", "Malicious"],
                datasets: [{
                    data: [data.normal || 0, data.malicious || 0],
                    backgroundColor: ["#2ea043", "#f85149"],
                    borderColor: "#161b22",
                }],
            },
            options: { responsive: true, maintainAspectRatio: false },
        });
    }

    const categories = canvas("chart-categories");
    if (categories) {
        const rows = (data.categories || []).slice(0, 10);
        new Chart(categories, {
            type: "bar",
            data: {
                labels: rows.map((row) => row.label),
                datasets: [{
                    label: "Detections",
                    data: rows.map((row) => row.count),
                    backgroundColor: "#d29922",
                }],
            },
            options: {
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
            },
        });
    }

    const trend = canvas("chart-trend");
    if (trend) {
        const rows = data.trend || [];
        new Chart(trend, {
            type: "line",
            data: {
                labels: rows.map((row) => row.bucket),
                datasets: [
                    {
                        label: "Malicious",
                        data: rows.map((row) => row.malicious),
                        borderColor: "#f85149",
                        tension: 0.2,
                    },
                    {
                        label: "Normal",
                        data: rows.map((row) => row.normal),
                        borderColor: "#58a6ff",
                        tension: 0.2,
                    },
                ],
            },
            options: { responsive: true, maintainAspectRatio: false },
        });
    }

    const protocols = canvas("chart-protocols");
    if (protocols) {
        const rows = (data.protocols || []).slice(0, 8);
        new Chart(protocols, {
            type: "pie",
            data: {
                labels: rows.map((row) => `Proto ${row.protocol}`),
                datasets: [{
                    data: rows.map((row) => row.count),
                    backgroundColor: ["#58a6ff", "#bc8cff", "#d29922", "#2ea043", "#f85149"],
                }],
            },
            options: { responsive: true, maintainAspectRatio: false },
        });
    }
});
