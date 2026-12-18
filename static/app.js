const $ = id => document.getElementById(id);
const COLORS = ["var(--c0)", "var(--c1)", "var(--c2)", "var(--c3)", "var(--c4)"];
let mode = "password";

function meter(fill, metaEl, d) {
  fill.style.width = (d.score + 1) * 20 + "%";
  fill.style.background = COLORS[d.score];
  metaEl.textContent = `${d.rating} | ${d.entropy} bits of entropy | brute force takes ${d.crack_time}`;
}

function setMode(m) {
  mode = m;
  $("tPass").classList.toggle("on", m === "password");
  $("tPhrase").classList.toggle("on", m === "passphrase");
  $("pwOpts").hidden = m !== "password"; $("phOpts").hidden = m !== "passphrase";
}
$("tPass").onclick = () => setMode("password");
$("tPhrase").onclick = () => setMode("passphrase");
$("len").oninput = () => { $("lenV").textContent = $("len").value; };
$("words").oninput = () => { $("wV").textContent = $("words").value; };

async function post(url, body) {
  const r = await fetch(url, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || "Something went wrong.");
  return d;
}

$("gen").onclick = async () => {
  $("err").textContent = "";
  const body = mode === "password"
    ? {mode, length: +$("len").value, lower: $("lower").checked, upper: $("upper").checked,
       digits: $("digits").checked, symbols: $("symbols").checked, ambiguous: $("amb").checked}
    : {mode, words: +$("words").value, separator: $("sep").value, capitalize: $("cap").checked, number: $("num").checked};
  try {
    const r = (await post("/api/generate", body)).results[0];
    $("pw").textContent = r.password; $("copy").disabled = false; $("copy").textContent = "Copy";
    meter($("fill"), $("meta"), r);
  } catch (e) { $("err").textContent = e.message; }
};

$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("pw").textContent); $("copy").textContent = "Copied"; }
  catch { $("copy").textContent = "Press Ctrl+C"; }
  setTimeout(() => { $("copy").textContent = "Copy"; }, 1500);
};

$("eye").onclick = () => {
  const hidden = $("mine").type === "password";
  $("mine").type = hidden ? "text" : "password"; $("eye").textContent = hidden ? "Hide" : "Show";
};

let timer;
$("mine").oninput = () => {
  clearTimeout(timer);
  timer = setTimeout(async () => {
    const pw = $("mine").value, ul = $("fb"); ul.replaceChildren();
    if (!pw) { $("fill2").style.width = "0"; $("meta2").textContent = ""; return; }
    try {
      const d = await post("/api/check", {password: pw});
      meter($("fill2"), $("meta2"), d);
      d.issues.forEach(t => { const li = document.createElement("li"); li.className = "bad"; li.textContent = t; ul.append(li); });
      d.tips.forEach(t => { const li = document.createElement("li"); li.textContent = t; ul.append(li); });
    } catch (e) { $("meta2").textContent = e.message; }
  }, 200);
};
