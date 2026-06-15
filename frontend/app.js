const endpointInput = document.getElementById("apiEndpoint");
const apiKeyInput = document.getElementById("apiKey");
const sgIdInput = document.getElementById("sgId");
const changeTypeSelect = document.getElementById("changeType");
const ruleFields = document.getElementById("ruleFields");
const naclFields = document.getElementById("naclFields");
const protocolInput = document.getElementById("protocol");
const portInput = document.getElementById("port");
const sourceInput = document.getElementById("source");
const naclRuleNumberInput = document.getElementById("naclRuleNumber");
const naclActionInput = document.getElementById("naclAction");
const naclCidrInput = document.getElementById("naclCidr");
const naclEgressInput = document.getElementById("naclEgress");
const skipAiInput = document.getElementById("skipAi");
const runBtn = document.getElementById("runBtn");
const resultCard = document.getElementById("resultCard");
const resultDiv = document.getElementById("result");

// Persist connection settings locally so the user doesn't re-enter them.
endpointInput.value = localStorage.getItem("blastRadiusEndpoint") || "";
apiKeyInput.value = localStorage.getItem("blastRadiusApiKey") || "";

const NACL_CHANGE_TYPES = new Set(["add_nacl_rule", "remove_nacl_rule"]);

changeTypeSelect.addEventListener("change", () => {
  const isNacl = NACL_CHANGE_TYPES.has(changeTypeSelect.value);
  ruleFields.hidden = changeTypeSelect.value === "delete_sg" || isNacl;
  naclFields.hidden = !isNacl;
});

runBtn.addEventListener("click", async () => {
  const endpoint = endpointInput.value.trim();
  const apiKey = apiKeyInput.value.trim();
  const sgId = sgIdInput.value.trim();
  const changeType = changeTypeSelect.value;

  if (!endpoint || !sgId) {
    showError("Please provide the API endpoint and a security group ID.");
    return;
  }

  localStorage.setItem("blastRadiusEndpoint", endpoint);
  localStorage.setItem("blastRadiusApiKey", apiKey);

  const payload = { sg_id: sgId, change_type: changeType, skip_ai: skipAiInput.checked };
  if (NACL_CHANGE_TYPES.has(changeType)) {
    const port = parseInt(portInput.value, 10);
    payload.rule = {
      rule_number: parseInt(naclRuleNumberInput.value, 10),
      action: naclActionInput.value,
      protocol: protocolInput.value.trim() || "tcp",
      from_port: port,
      to_port: port,
      cidr: naclCidrInput.value.trim(),
      egress: naclEgressInput.checked,
    };
  } else if (changeType !== "delete_sg") {
    const port = parseInt(portInput.value, 10);
    payload.rule = {
      protocol: protocolInput.value.trim() || "tcp",
      from_port: port,
      to_port: port,
      sources: [sourceInput.value.trim()],
    };
  }

  runBtn.disabled = true;
  runBtn.textContent = "Simulating…";
  resultCard.hidden = false;
  resultDiv.innerHTML = "<p>Running simulation…</p>";

  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
      },
      body: JSON.stringify(payload),
    });

    const data = await response.json();
    if (!response.ok) {
      showError(data.error || `Request failed with status ${response.status}`);
      return;
    }
    renderReport(data);
  } catch (err) {
    showError(err.message);
  } finally {
    runBtn.disabled = false;
    runBtn.textContent = "Simulate change";
  }
});

function showError(message) {
  resultCard.hidden = false;
  resultDiv.innerHTML = `<p class="error">${escapeHtml(message)}</p>`;
}

function renderReport(report) {
  const parts = [];

  parts.push(`<p><span class="severity ${report.severity}">${report.severity}</span></p>`);

  parts.push(renderResourceList("Directly affected", report.directly_affected, report.affected_node_details));
  parts.push(renderResourceList("Indirectly affected", report.indirectly_affected, report.affected_node_details));
  parts.push(renderPathList("Severed connections", report.severed_paths, "severed"));
  parts.push(renderPathList("New access paths opened", report.new_paths, "new"));

  if (report.ai_narrative) {
    const n = report.ai_narrative;
    if (n.error) {
      parts.push(`<p class="error">${escapeHtml(n.error)}</p>`);
    } else {
      parts.push(`
        <div class="narrative">
          <h3>Summary</h3><p>${escapeHtml(n.summary || "")}</p>
          <h3>Impact analysis</h3><p>${escapeHtml(n.impact_analysis || "")}</p>
          <h3>Safer alternative</h3><p>${escapeHtml(n.safer_alternative || "")}</p>
          <h3>Why this severity</h3><p>${escapeHtml(n.risk_level_explanation || "")}</p>
        </div>
      `);
    }
  }

  resultDiv.innerHTML = parts.join("");
}

function renderResourceList(title, ids, details) {
  if (!ids || ids.length === 0) {
    return `<h3>${title} (0)</h3>`;
  }
  const detailsById = Object.fromEntries((details || []).map((d) => [d.id, d]));
  const items = ids
    .map((id) => {
      const d = detailsById[id] || {};
      return `<li>${escapeHtml(d.name || id)} (${escapeHtml(d.type || "unknown")})</li>`;
    })
    .join("");
  return `<h3>${title} (${ids.length})</h3><ul class="resource-list">${items}</ul>`;
}

function renderPathList(title, paths, cssClass) {
  if (!paths || paths.length === 0) {
    return "";
  }
  const items = paths
    .map((p) => `<li class="${cssClass}">${escapeHtml(p.from_name)} → ${escapeHtml(p.to_name)} — ${escapeHtml(p.reason)}</li>`)
    .join("");
  return `<h3>${title} (${paths.length})</h3><ul class="path-list">${items}</ul>`;
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str ?? "";
  return div.innerHTML;
}
