"use strict";

const form = document.querySelector("form");
const byId = id => document.getElementById(id);
const hashes = value => (value || "").match(/[0-9A-F]{8}/g) || [];
let reqId = 0;

function post(callback, payload = {}) {
  const message = { callback, payload, reqId: ++reqId };
  if (window.parent !== window) window.parent.postMessage(message, "https://americasm-nui.local");
  else window.chrome.webview.postMessage(JSON.stringify(message));
}

function row(title, control) {
  const label = document.createElement("label");
  label.append(title, control);
  byId("options").append(label);
}

function show(data) {
  form.hidden = false;
  byId("vehicle").textContent = data.plate + "  /  " + data.model;
  byId("options").replaceChildren();
  const fitted = hashes(data.fitted);
  const disabled = new Set(hashes(data.choices.disabled));
  const parts = Object.entries(data.parts);
  for (const name of Object.values(data.categories)) {
    const group = parts.filter(([, part]) => part.category === name);
    if (!group.length) continue;
    const select = document.createElement("select");
    select.name = name;
    select.add(new Option("Keep current", ""));
    select.add(new Option("Remove", "-"));
    for (const [hash, part] of group) select.add(new Option(part.label, hash));
    select.value = data.choices[name] ?? group.find(([hash]) => fitted.includes(hash))?.[0] ?? "";
    row(name[0].toUpperCase() + name.slice(1), select);
  }
  const observed = [...new Set([...fitted, ...disabled])].filter(hash => !data.parts[hash]);
  if (observed.length) {
    const heading = document.createElement("h2");
    heading.textContent = "Fitted parts";
    const hint = document.createElement("p");
    hint.textContent = "Uncheck to remove. Check again to restore.";
    byId("options").append(heading, hint);
    for (const hash of observed) {
      const box = document.createElement("input");
      box.type = "checkbox";
      box.value = hash;
      box.checked = !disabled.has(hash);
      row("Part " + hash, box);
    }
  }
  byId("save").disabled = !observed.length && !parts.length;
  byId("summary").textContent = byId("save").disabled ? "No known parts" : fitted.length + " / 64 fitted";
}

form.onsubmit = event => {
  event.preventDefault();
  if (byId("save").disabled) return;
  const choices = { disabled: "" };
  for (const input of form.querySelectorAll("input:not(:checked)")) choices.disabled += input.value;
  for (const select of form.querySelectorAll("select")) if (select.value) choices[select.name] = select.value;
  byId("save").disabled = true;
  post("save", choices);
};
byId("close").onclick = () => post("close");
window.addEventListener("keydown", event => {
  if (!form.hidden && event.key === "Escape") post("close");
});
function receive(message) {
  if (message?.action === "open") show(message.data);
  if (message?.action === "close") form.hidden = true;
}
window.addEventListener("message", event => {
  if (event.source === window.parent) receive(event.data);
});
window.chrome?.webview?.addEventListener("message", event => receive(event.data));
