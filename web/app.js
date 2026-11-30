// The page talks to the API with fetch(). The password lives only in this
// variable while the page is unlocked and is sent in the X-Password header,
// never in the URL, so it stays out of browser history and server logs.
let creds = null;

const $ = (id) => document.getElementById(id);

function show(text, isError) {
  $("message").textContent = text;
  $("message").className = isError ? "error" : "ok";
}

function showCall(method, url, status) {
  // Visible proof of the request the page just made, handy for the demo.
  $("last-call").textContent = `${method} ${url}  →  ${status}`;
}

async function callApi(path) {
  const url = `${path}${path.includes("?") ? "&" : "?"}vin=${encodeURIComponent(creds.vin)}`;
  const resp = await fetch(url, { headers: { "X-Password": creds.password } });
  showCall("GET", url, `${resp.status} ${resp.statusText}`);
  return resp;
}

async function errorText(resp) {
  try { return (await resp.json()).detail || `Error ${resp.status}`; }
  catch { return `Error ${resp.status}`; }
}

async function unlock(event) {
  event.preventDefault();
  creds = { vin: $("vin").value.trim().toUpperCase(), password: $("password").value };
  $("password").value = "";
  $("unlock-btn").disabled = true;
  show("Checking…", false);
  try {
    const resp = await callApi("/files");
    if (!resp.ok) { show(await errorText(resp), true); creds = null; return; }
    const data = await resp.json();
    renderFiles(data.vin, data.files);
    show(`${data.files.length} log(s) unlocked.`, false);
  } catch {
    show("Could not reach the server.", true);
    creds = null;
  } finally {
    $("unlock-btn").disabled = false;
  }
}

function renderFiles(vin, files) {
  $("vin-label").textContent = vin;
  const list = $("file-list");
  list.replaceChildren();
  for (const name of files) {
    const li = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = name;                       // textContent: never parsed as HTML
    const buttons = document.createElement("span");
    buttons.className = "buttons";
    for (const [text, kind] of [["Decrypted", "decrypted"], ["Encrypted", "encrypted"]]) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = text;
      if (kind === "encrypted") btn.className = "secondary";
      btn.addEventListener("click", () => download(name, kind));
      buttons.append(btn);
    }
    li.append(label, buttons);
    list.append(li);
  }
  $("unlock").hidden = true;
  $("results").hidden = false;
}

async function download(name, kind) {
  if (!creds) return;
  const encrypted = kind === "encrypted";
  try {
    const path = `/files/${encodeURIComponent(name)}${encrypted ? "/encrypted" : ""}`;
    const resp = await callApi(path);
    if (!resp.ok) { show(await errorText(resp), true); return; }
    const blob = await resp.blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = encrypted ? `${name}_encrypted.txt` : `${name}_decrypted.log`;
    link.click();
    URL.revokeObjectURL(link.href);
    show(`Downloaded ${name} (${kind}).`, false);
  } catch {
    show("Could not reach the server.", true);
  }
}

function lock() {
  creds = null;
  $("file-list").replaceChildren();
  $("results").hidden = true;
  $("unlock").hidden = false;
  show("Locked.", false);
}

$("unlock-form").addEventListener("submit", unlock);
$("lock-btn").addEventListener("click", lock);
