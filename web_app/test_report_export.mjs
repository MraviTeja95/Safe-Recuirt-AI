import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("./static/script.js", import.meta.url), "utf8");

function setup(reportData, { clipboardFails = false, omitClipboard = false } = {}) {
    const loaded = [];
    const button = { innerHTML: "Copy Report", style: {} };
    const alerts = [];
    let copied = "";
    const document = {
        addEventListener(event, callback) {
            if (event === "DOMContentLoaded") loaded.push(callback);
        },
        getElementById(id) {
            if (id === "jobData") return { textContent: JSON.stringify(reportData) };
            if (id === "copyReportBtn") return button;
            return null;
        },
        querySelectorAll() { return []; },
        querySelector() { return null; },
    };
    const window = { addEventListener() {} };
    const navigator = omitClipboard ? {} : {
        clipboard: { async writeText(text) {
            if (clipboardFails) throw new Error("Permission denied");
            copied = text;
        } },
    };
    vm.runInNewContext(source, {
        document, window, navigator,
        alert(message) { alerts.push(message); },
        setTimeout() {},
    });
    loaded.forEach(callback => callback());
    return { button, alerts, getCopied: () => copied, copy: window.copyReport };
}

const sample = (verdict, risk, engine = "Rule-based") => ({
    verdict, risk, category: verdict, analysis_engine: engine,
    reasons: ["A sample finding."],
    suggestions: ["Verify independently."],
    final_advice: "Do not share financial details.",
});

test("copy reads structured report data and preserves all verdicts", async () => {
    for (const [verdict, risk] of [["Low risk", 0], ["Review needed", 55], ["High risk", 78]]) {
        const ui = setup(sample(verdict, risk));
        await ui.copy();
        assert.ok(ui.getCopied().includes("Verdict          : " + verdict));
        assert.ok(ui.getCopied().includes("Risk Score       : " + risk + "/100"));
        assert.ok(ui.getCopied().includes("Category         : " + verdict));
        assert.ok(ui.getCopied().includes("Analysis Engine  : Rule-based"));
        assert.ok(ui.getCopied().includes("A sample finding."));
        assert.ok(ui.getCopied().includes("Do not share financial details."));
        assert.ok(ui.getCopied().includes("Verify independently."));
        assert.ok(ui.getCopied().includes("This is a risk estimate, not proof that a job is real or fake."));
        assert.equal(ui.button.innerHTML, "✅ Copied!");
    }
});

test("copy preserves the reported fallback engine", async () => {
    const ui = setup(sample("High risk", 78, "Rule-based fallback"));
    await ui.copy();
    assert.ok(ui.getCopied().includes("Analysis Engine  : Rule-based fallback"));
});

test("no result cannot falsely report successful copy", async () => {
    const ui = setup(null);
    await ui.copy();
    assert.equal(ui.getCopied(), "");
    assert.equal(ui.button.innerHTML, "Copy Report");
    assert.equal(ui.alerts.length, 1);
});

test("clipboard rejection or absence never shows successful copy", async () => {
    for (const options of [{ clipboardFails: true }, { omitClipboard: true }]) {
        const ui = setup(sample("Low risk", 12), options);
        await ui.copy();
        assert.equal(ui.getCopied(), "");
        assert.equal(ui.button.innerHTML, "Copy Report");
        assert.equal(ui.alerts.length, 1);
    }
});
