"use strict";

// Garage and impound screen. Lists what the server sends; every action goes back to it.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const state = { data: null, busy: false };
  let reqId = 1;
  let toastTimer = 0;
  const $ = (id) => document.getElementById(id);
  const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });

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

  function toast(text, good) {
    const node = $("toast");
    node.textContent = String(text).charAt(0).toUpperCase() + String(text).slice(1);
    node.className = "toast " + (good ? "good" : "bad");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), 2800);
  }

  function setBusy(on) {
    state.busy = on;
    document.querySelectorAll(".btn").forEach((b) => (b.disabled = on));
  }

  function act(callback, payload) {
    if (state.busy) return;
    setBusy(true);
    post(callback, payload);
    setTimeout(() => setBusy(false), 5000);
  }

  function button(text, cls, onClick) {
    const b = el("button", "btn " + cls, text);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function where(v) {
    if (v.state === "out") return ["Out on the road", ""];
    if (v.state === "impound") return ["At the impound lot · fee " + money.format(v.fee), "red"];
    if (v.here) return ["Parked here", "green"];
    return ["Parked at " + v.garageLabel, ""];
  }

  function render() {
    const d = state.data;
    $("title").textContent = d.label;
    $("subtitle").textContent = d.impound ? "Pay the fee to get your vehicle back" : "Your vehicles";
    $("park").classList.toggle("hidden", !d.parkable);
    $("park-plate").textContent = d.parkable || "";
    if (d.service) {
      $("subtitle").textContent = d.out ? "Service vehicle out: " + d.out : "Service vehicles";
      $("list").replaceChildren(...asList(d.service).map((m) => {
        const card = el("article", "bill");
        const left = el("div");
        left.appendChild(el("div", "bill-title", m.label));
        card.appendChild(left);
        const actions = el("div", "bill-actions");
        if (!d.out) actions.appendChild(button("Take out", "", () => act("takeout", { plate: m.model })));
        if (actions.children.length) card.appendChild(actions);
        return card;
      }));
      return;
    }
    const vehicles = asList(d.vehicles);
    const rows = d.impound ? vehicles.filter((v) => v.state === "impound") : vehicles;
    $("list").replaceChildren(...rows.map((v) => {
      const card = el("article", "bill");
      const left = el("div");
      const title = el("div", "bill-title", v.label);
      title.appendChild(el("span", "plate", v.plate));
      left.appendChild(title);
      const w = where(v);
      const sub = el("div", "bill-sub");
      sub.appendChild(el("span", "pill " + w[1], w[0]));
      left.appendChild(sub);
      card.appendChild(left);
      card.appendChild(el("div", "bill-sub", v.class));
      const actions = el("div", "bill-actions");
      if (d.impound) {
        actions.appendChild(button("Pay by card · " + money.format(v.fee), "", () => act("release", { plate: v.plate, account: "bank" })));
        actions.appendChild(button("Pay cash", "ghost-btn", () => act("release", { plate: v.plate, account: "cash" })));
      } else if (v.here) {
        actions.appendChild(button("Take out", "", () => act("takeout", { plate: v.plate })));
      }
      if (actions.children.length) card.appendChild(actions);
      return card;
    }));
    if (rows.length === 0) $("list").appendChild(el("div", "empty", d.impound ? "None of your vehicles are impounded." : "You do not own a vehicle yet."));
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    const data = msg.data || {};
    if (msg.action === "open") {
      state.data = data;
      $("screen").classList.remove("hidden");
      render();
    } else if (msg.action === "close") {
      $("screen").classList.add("hidden");
    } else if (msg.action === "result") {
      setBusy(false);
      if (data.vehicles) {
        state.data = data;
        render();
      }
      if (data.ok) toast("Done", true);
      else toast(data.error === "busy" ? "The server is busy. Try again in a moment." : data.error || "That did not work", false);
    }
  }

  function closeScreen() {
    post("close");
    $("screen").classList.add("hidden");
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("close").addEventListener("click", closeScreen);
    $("park-btn").addEventListener("click", () => act("park"));
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("screen").classList.contains("hidden")) {
      e.preventDefault();
      closeScreen();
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

  const preview = /[?&]preview(=(\w+))?/.exec(window.location.search);
  if (preview) {
    const impound = preview[2] === "impound";
    document.addEventListener("DOMContentLoaded", () => handle({ action: "open", data: {
      label: impound ? "Roadworks Impound" : "Truck Route Parking", impound: impound, parkable: impound ? null : "K7RX2MPA",
      vehicles: [
        { plate: "K7RX2MPA", label: "Bravado Buffalo", class: "Muscle", state: "out", fee: 0 },
        { plate: "Z3HN8TQE", label: "Pfister Comet S2", class: "Sports", state: "stored", here: true, fee: 0 },
        { plate: "B9WL4CDS", label: "Maibatsu Sanchez", class: "Motorcycle", state: "stored", garageLabel: "Back Alley Parking", fee: 0 },
        { plate: "R2JV6YKN", label: "Declasse Granger 3600LX", class: "SUV", state: "impound", fee: 500 },
      ],
    } }));
  }
})();
