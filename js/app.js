import { analyzeUrl, loadContext } from "./checker.js";

const form = document.getElementById("check-form");
const input = document.getElementById("url-input");
const statusEl = document.getElementById("list-status");
const resultEl = document.getElementById("result");
const examples = document.querySelectorAll("[data-example]");

let contextPromise = loadContext()
  .then((ctx) => {
    const extra = ctx.lists.extra.size;
    const live = ctx.fetchedAt
      ? `${ctx.count.toLocaleString()} blocklist hosts from ${ctx.source}`
      : ctx.source;
    statusEl.textContent = extra
      ? `${live}. ${extra} extra local host${extra === 1 ? "" : "s"}.`
      : `${live}.`;
    return ctx;
  })
  .catch((err) => {
    statusEl.textContent = `Could not load lists: ${err.message}`;
    throw err;
  });

function renderResult(result) {
  resultEl.hidden = false;
  resultEl.dataset.verdict = result.verdict;
  const hostLine = result.target
    ? `<p class="host">Checked host: <code>${escapeHtml(result.target.hostname || result.target.href)}</code></p>`
    : "";
  const items = result.findings
    .map(
      (f) =>
        `<li data-level="${f.level}"><span>${escapeHtml(f.level)}</span>${escapeHtml(f.message)}</li>`
    )
    .join("");
  resultEl.innerHTML = `
    <p class="badge">${escapeHtml(result.verdict)}</p>
    <h2>${escapeHtml(result.title)}</h2>
    <p class="summary">${escapeHtml(result.summary)}</p>
    ${hostLine}
    ${items ? `<ul class="findings">${items}</ul>` : "<p class=\"muted\">No specific heuristic findings.</p>"}
    ${
      result.verdict === "danger" || result.verdict === "suspicious"
        ? `<div class="next">
      <h3>What to do next</h3>
      <ol>
        <li>Do not click Connect, Approve, or Sign.</li>
        <li>Close the tab. Do not type a seed phrase anywhere.</li>
        <li>Open the real app only from a bookmark you saved earlier.</li>
        <li>If you already signed, revoke token approvals on a known-good tool such as revoke.cash, then move remaining funds to a fresh wallet.</li>
      </ol>
    </div>`
        : ""
    }
  `;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  resultEl.hidden = true;
  try {
    const context = await contextPromise;
    renderResult(analyzeUrl(input.value, context));
  } catch (err) {
    renderResult({
      verdict: "error",
      title: "Check failed",
      summary: err.message,
      target: null,
      findings: [],
    });
  }
});

examples.forEach((button) => {
  button.addEventListener("click", () => {
    input.value = button.dataset.example;
    input.focus();
  });
});
