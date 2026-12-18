"use strict";

// Dealership. Prices and balances come from the server; buying goes back to it.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const state = { data: null, account: "bank", filter: "All", busy: false };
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
    toastTimer = setTimeout(() => node.classList.add("hidden"), 3200);
  }

  function setBusy(on) {
    state.busy = on;
    document.querySelectorAll(".car .btn").forEach((b) => (b.disabled = on));
  }

  function render() {
    const d = state.data;
    $("title").textContent = d.dealer;
    $("cash").textContent = money.format(d.cash);
    $("bank").textContent = money.format(d.bank);
    const vehicles = asList(d.vehicles);
    const classes = ["All"].concat(Array.from(new Set(vehicles.map((v) => v.class))));
    $("filters").replaceChildren(...classes.map((c) => {
      const chip = el("button", "chip" + (c === state.filter ? " on" : ""), c);
      chip.type = "button";
      chip.addEventListener("click", () => { state.filter = c; render(); });
      return chip;
    }));
    const funds = state.account === "cash" ? d.cash : d.bank;
    $("grid").replaceChildren(...vehicles.filter((v) => state.filter === "All" || v.class === state.filter).map((v) => {
      const card = el("article", "car");
      card.appendChild(el("div", "car-class", v.class));
      card.appendChild(el("div", "car-name", v.label));
      card.appendChild(el("div", "car-meta", v.seats + " seats"));
      card.appendChild(el("div", "car-price", money.format(v.price)));
      const buy = el("button", "btn" + (funds < v.price ? " ghost-btn" : ""), funds < v.price ? "Not enough money" : "Buy");
      buy.type = "button";
      buy.disabled = funds < v.price || state.busy;
      buy.addEventListener("click", () => {
        if (state.busy) return;
        if (!card.dataset.confirm) {
          card.dataset.confirm = "1";
          buy.textContent = "Confirm · " + money.format(v.price);
          return;
        }
        setBusy(true);
        post("buy", { model: v.model, account: state.account });
        setTimeout(() => setBusy(false), 5000);
      });
      card.appendChild(buy);
      return card;
    }));
  }

  function setAccount(a) {
    state.account = a;
    $("pay-bank").classList.toggle("on", a === "bank");
    $("pay-cash").classList.toggle("on", a === "cash");
    render();
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    const data = msg.data || {};
    if (msg.action === "open") {
      state.data = data;
      state.filter = "All";
      $("screen").classList.remove("hidden");
      render();
    } else if (msg.action === "close") {
      $("screen").classList.add("hidden");
    } else if (msg.action === "result") {
      setBusy(false);
      if (data.ok) {
        state.data = data;
        render();
        toast(data.bought ? data.bought.label + " is yours · plate " + data.bought.plate : "Done", true);
      } else {
        toast(data.error === "busy" ? "The server is busy. Try again in a moment." : data.error || "That did not work", false);
        render();
      }
    }
  }

  function closeScreen() {
    post("close");
    $("screen").classList.add("hidden");
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("close").addEventListener("click", closeScreen);
    $("pay-bank").addEventListener("click", () => setAccount("bank"));
    $("pay-cash").addEventListener("click", () => setAccount("cash"));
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

  if (/[?&]preview/.test(window.location.search)) {
    document.addEventListener("DOMContentLoaded", () => handle({ action: "open", data: {
      dealer: "Harbor Motors", cash: 2400, bank: 48210,
      vehicles: [
        { model: "sanchez", label: "Maibatsu Sanchez", class: "Motorcycle", seats: 2, price: 7500 },
        { model: "sultan", label: "Karin Sultan", class: "Sedan", seats: 4, price: 18000 },
        { model: "buffalo", label: "Bravado Buffalo", class: "Muscle", seats: 4, price: 26000 },
        { model: "granger", label: "Declasse Granger 3600LX", class: "SUV", seats: 4, price: 32000 },
        { model: "dominator", label: "Vapid Dominator GT", class: "Muscle", seats: 2, price: 41000 },
        { model: "comet", label: "Pfister Comet S2", class: "Sports", seats: 2, price: 68000 },
        { model: "cheetah", label: "Grotti Cheetah Classic", class: "Sports", seats: 2, price: 95000 },
        { model: "coquette", label: "Invetero Coquette D10", class: "Super", seats: 2, price: 120000 },
      ],
    } }));
  }
})();
