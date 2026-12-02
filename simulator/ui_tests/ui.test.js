const { JSDOM, VirtualConsole } = require("jsdom");
const fs = require("fs");
const FX = n => JSON.parse(fs.readFileSync(require("path").join(__dirname, "fixtures", n + ".json"), "utf8"));
const html = fs.readFileSync(require("path").join(__dirname, "..", "static", "index.html"), "utf8");
const errors = [], calls = [];
const vc = new VirtualConsole();
vc.on("jsdomError", e => errors.push("jsdomError: " + (e.detail || e.message)));
vc.on("error", e => errors.push("console.error: " + e));
const inc = FX("incident");
function route(url, opt) {
  calls.push((opt && opt.method || "GET") + " " + url);
  const u = url.split("?")[0];
  if (u === "/api/overview") return FX("overview");
  if (u === "/api/incidents") return FX("incidents");
  if (u.startsWith("/api/incident/")) return inc;
  if (u === "/api/timeline") return FX("timeline");
  if (u.startsWith("/api/artifacts/")) return FX("artifacts");
  if (u.startsWith("/api/store/")) return FX("store_edge_blobs");
  if (u === "/api/files") return FX("files");
  if (u === "/api/blocks") return FX("blocks");
  if (u === "/api/scenarios") return FX("scenarios");
  return { ok: true };
}
const dom = new JSDOM(html, { runScripts: "dangerously", pretendToBeVisual: true, virtualConsole: vc,
  beforeParse(w) { w.fetch = async (url, opt) => ({ ok: true, status: 200, statusText: "OK", json: async () => route(url, opt) }); } });
const w = dom.window, $ = q => w.document.querySelector(q), $$ = q => [...w.document.querySelectorAll(q)];
const sleep = ms => new Promise(r => setTimeout(r, ms));
let failed = 0;
const check = (name, cond, extra) => { console.log((cond ? "PASS " : "FAIL ") + name + (extra ? "  -> " + extra : "")); if (!cond) failed++; };
(async () => {
  await sleep(900);
  check("header shows chain id + block", $("#h-chain").textContent === "2024" && $("#h-block").textContent !== "–", $("#h-chain").textContent + " / " + $("#h-block").textContent);
  check("7 node cards", $$(".node").length === 7);
  check("online switches reflect state", $$(".switch.on").length === 7);
  check("7 scenario buttons+", $$(".scn").length >= 8, String($$(".scn").length));
  check("incident dropdown filled", $$("#sel-incident option").length >= 1);
  check("state machine drawn with CLOSED current", $$("#machine .st").length === 9 && $("#machine .st.current text").textContent === "CLOSED", $("#machine .st.current text") && $("#machine .st.current text").textContent);
  check("phase cards 1..7", $$(".phase h4").length >= 7, String($$(".phase h4").length));
  const votePhase = $$("#phases .phase").find(p => p.textContent.includes("Vote (commit"));
  check("vote table lists 4 voters + decision", votePhase && votePhase.querySelectorAll("table tr").length === 4 && votePhase.textContent.includes("decision: QUARANTINE"), votePhase && votePhase.textContent.slice(0, 120).replace(/\s+/g, " "));
  check("governance line", $("#gov-now").textContent.includes("commit"));
  check("sim log rendered", $("#simlog").children.length > 0);
  // timeline tab (default)
  const tl = $$("#tab-body .tl tbody tr:not(.detail)").length;
  check("timeline has rows", tl > 10, String(tl));
  const boxes = $$("#tab-body .box[data-i]").length;
  check("timeline has tx/local/fetch boxes", boxes > 10 && $$("#tab-body .box.local").length > 0, boxes + " boxes");
  $("#tab-body .box[data-i]").click();
  check("clicking a box opens its detail", $$("#tab-body tr.detail").some(r => r.style.display !== "none"));
  // other tabs
  for (const [t, needle] of [["artifacts", "Incident vector"], ["stores", "PRIVATE database"], ["blocks", "Latest blocks"], ["files", "one folder"], ["raw", "registry"]]) {
    $(`#tabs button[data-t="${t}"]`).click(); await sleep(300);
    check(`tab '${t}' renders`, $("#tab-body").textContent.includes(needle), $("#tab-body").textContent.slice(0, 60).replace(/\s+/g, " "));
  }
  $(`#tabs button[data-t="artifacts"]`).click(); await sleep(300);
  check("artifacts: held-by chips + grey non-holders", $$("#tab-body .chip").length > 30);
  // interactions
  $("#f-sev").value = "3"; $("#f-sev").dispatchEvent(new w.Event("input"));
  check("severity slider label", $("#f-sev-v").textContent === "3");
  $("#btn-inject").click(); await sleep(300);
  check("inject posts /api/incident", calls.some(c => c.startsWith("POST /api/incident")));
  $(".scn").click(); await sleep(300);
  check("scenario posts", calls.some(c => c.startsWith("POST /api/scenario/")));
  $(".switch").click(); await sleep(300);
  check("toggle posts online", calls.some(c => /POST \/api\/node\/\w+\/online/.test(c)));
  $("[data-apply]").click(); await sleep(300);
  check("faults apply posts", calls.some(c => /POST \/api\/node\/\w+\/faults/.test(c)));
  $("#f-vector").value = "{bad"; $("#btn-inject").click(); await sleep(100);
  check("invalid JSON is caught", $("#toast").textContent.includes("valid JSON"));
  check("no script errors", errors.length === 0, errors.slice(0, 3).join(" | "));
  console.log(failed ? `\n${failed} FAILED` : "\nALL UI CHECKS PASSED"); process.exit(failed ? 1 : 0);
})();
