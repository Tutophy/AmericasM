"use strict";
const BUSY = "The server is busy. Try again in a moment.";

// New-character registration and arrival picker. Checks here only give early feedback; the
// server repeats every check.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const state = { slot: null, sex: null, spawn: null, busy: false };
  let reqId = 1;

  const $ = (id) => document.getElementById(id);

  function asList(value) {
    if (Array.isArray(value)) return value;
    if (value && typeof value === "object") return Object.values(value);
    return [];
  }

  function post(callback, payload) {
    const envelope = { callback: callback, reqId: reqId++, payload: payload || {} };
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(envelope, ORIGIN);
    } else if (window.chrome && window.chrome.webview) {
      window.chrome.webview.postMessage(JSON.stringify(envelope));
    }
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  const NAME = /^[A-Za-z][A-Za-z '\-]{1,23}$/;

  function dob() {
    const d = $("dob-d").value.trim().padStart(2, "0");
    const m = $("dob-m").value.trim().padStart(2, "0");
    const y = $("dob-y").value.trim();
    return y + "-" + m + "-" + d;
  }

  function check() {
    const first = $("firstname").value.trim();
    const last = $("lastname").value.trim();
    $("firstname").classList.toggle("invalid", first !== "" && !NAME.test(first));
    $("lastname").classList.toggle("invalid", last !== "" && !NAME.test(last));
    if (!NAME.test(first)) return "Enter a first name of 2 to 24 letters";
    if (!NAME.test(last)) return "Enter a last name of 2 to 24 letters";
    const date = dob();
    const parts = date.split("-").map(Number);
    const real = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2]));
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || real.getUTCMonth() !== parts[1] - 1 || real.getUTCDate() !== parts[2]) {
      return "Enter a real date of birth";
    }
    const now = new Date();
    let age = now.getUTCFullYear() - parts[0];
    if (now.getUTCMonth() + 1 < parts[1] || (now.getUTCMonth() + 1 === parts[1] && now.getUTCDate() < parts[2])) age--;
    if (age < 18 || age > 100) return "Your character must be 18 to 100 years old";
    if (!state.sex) return "Choose a sex";
    return null;
  }

  function setSex(value) {
    state.sex = value;
    document.querySelectorAll(".seg").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.value === value)));
  }

  function setHeight() {
    const r = $("height");
    const fill = ((r.value - r.min) / (r.max - r.min)) * 100 + "%";
    $("height-value").textContent = r.value + " cm";
    r.style.setProperty("--fill", fill);
    if (r.parentElement) r.parentElement.style.setProperty("--fill", fill);
  }

  function setStep(n) {
    $("step-1").className = "step " + (n === 1 ? "active" : "done");
    $("step-2").className = "step" + (n === 2 ? " active" : "");
    $("form-view").classList.toggle("hidden", n !== 1);
    $("spawn-view").classList.toggle("hidden", n !== 2);
  }

  function busy(on, btn, label) {
    state.busy = on;
    btn.disabled = on;
    if (label) btn.textContent = label;
  }

  function reset(slot) {
    state.slot = slot;
    state.spawn = null;
    ["firstname", "lastname", "dob-d", "dob-m", "dob-y"].forEach((id) => {
      $(id).value = "";
      $(id).classList.remove("invalid");
    });
    setSex(null);
    $("height").value = 175;
    setHeight();
    $("error").textContent = "";
    $("spawn-error").textContent = "";
    busy(false, $("submit"), "Continue");
    setStep(1);
  }

  function renderSpawns(list) {
    const root = $("spawns");
    root.replaceChildren();
    list = asList(list);
    if (!list.length) {
      list = [{ id: "", label: "Default arrival", region: "" }];
    }
    list.forEach((sp, i) => {
      const b = el("button", "spawn");
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", "false");
      b.style.animationDelay = i * 40 + "ms";
      b.appendChild(el("span", "spawn-region", sp.region || ""));
      b.appendChild(el("span", "spawn-label", sp.label || sp.id));
      b.addEventListener("click", () => {
        state.spawn = sp.id;
        root.querySelectorAll(".spawn").forEach((x) => x.setAttribute("aria-checked", String(x === b)));
        $("arrive").disabled = false;
      });
      root.appendChild(b);
    });
    $("arrive").disabled = true;
  }

  function submit(e) {
    if (e) e.preventDefault();
    if (state.busy) return;
    const err = check();
    $("error").textContent = err || "";
    if (err) return;
    busy(true, $("submit"), "Saving…");
    post("submit", {
      firstname: $("firstname").value.trim(),
      lastname: $("lastname").value.trim(),
      dob: dob(),
      sex: state.sex,
      height: Number($("height").value),
      slot: state.slot,
    });
  }

  function arrive() {
    if (state.busy || state.spawn === null) return;
    busy(true, $("arrive"), "Arriving…");
    post("spawn", { id: state.spawn });
  }

  function onResult(res) {
    if (res.step === "asx:identity:create") {
      busy(false, $("submit"), "Continue");
      if (!res.ok) {
        $("error").textContent = res.error === "busy" ? BUSY : res.error ? res.error.charAt(0).toUpperCase() + res.error.slice(1) : "Could not save";
        return;
      }
      renderSpawns(res.spawns);
      setStep(2);
    } else if (res.step === "asx:identity:spawn") {
      busy(false, $("arrive"), "Arrive");
      if (!res.ok) $("spawn-error").textContent = (res.error === "busy" ? BUSY : res.error) || "Could not arrive there";
    }
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    const data = msg.data || {};
    if (msg.action === "open") {
      reset(data.slot);
      $("screen").classList.remove("hidden");
      setTimeout(() => $("firstname").focus(), 50);
    } else if (msg.action === "close") {
      $("screen").classList.add("hidden");
    } else if (msg.action === "result") {
      onResult(data);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("form").addEventListener("submit", submit);
    $("cancel").addEventListener("click", () => { if (!state.busy) post("cancel"); });
    $("arrive").addEventListener("click", arrive);
    $("height").addEventListener("input", setHeight);
    document.querySelectorAll(".seg").forEach((b) => b.addEventListener("click", () => setSex(b.dataset.value)));
    ["dob-d", "dob-m", "dob-y"].forEach((id) => {
      $(id).addEventListener("input", () => {
        $(id).value = $(id).value.replace(/\D/g, "");
        const next = { "dob-d": "dob-m", "dob-m": "dob-y" }[id];
        if (next && $(id).value.length === 2) $(next).focus();
      });
    });
    setHeight();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("screen").classList.contains("hidden") && !$("form-view").classList.contains("hidden") && !state.busy) {
      post("cancel");
    }
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin && event.origin !== ORIGIN) return;
    if (event.source !== window.parent) return;
    handle(event.data);
  });
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener("message", (event) => handle(event.data));
  }

  // Preview outside the game: ?preview shows the form, ?preview=spawn the arrival step.
  const preview = /[?&]preview(=(\w+))?/.exec(window.location.search);
  if (preview) {
    document.addEventListener("DOMContentLoaded", () => {
      handle({ action: "open", data: { slot: 2 } });
      if (preview[2] === "spawn") {
        onResult({ step: "asx:identity:create", ok: true, spawns: [
          { id: "harbor_plaza", label: "Harbor Plaza (Downtown)", region: "downtown" },
          { id: "harbor_medical", label: "Harbor Medical Center", region: "harbor" },
          { id: "alpha_station", label: "Alpha Gas Station", region: "harbor" },
          { id: "airport", label: "Airport Terminal", region: "airport" },
        ] });
      } else {
        $("firstname").value = "Alice";
        $("lastname").value = "Moreau";
        $("dob-d").value = "12"; $("dob-m").value = "04"; $("dob-y").value = "1994";
        setSex("f");
      }
    });
  }
})();
