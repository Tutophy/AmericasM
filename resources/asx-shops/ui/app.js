"use strict";

// Store screen. Prices shown here are for reading only; the server charges its own prices.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const BUSY = "The server is busy. Try again in a moment.";
  const state = { account: "cash", busy: false };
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

  function iconGlyph(itemName, iconFile) {
    const box = el("div", "glyph");
    if (window.ASXIcons && typeof window.ASXIcons.createIcon === "function") {
      box.appendChild(window.ASXIcons.createIcon(itemName, iconFile));
    }
    return box;
  }

  function toast(text, good) {
    const node = $("toast");
    node.textContent = String(text).charAt(0).toUpperCase() + String(text).slice(1);
    node.className = "toast " + (good ? "good" : "bad");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), 2800);
  }

  function setBalances(cash, bank) {
    $("cash").textContent = money.format(Number(cash) || 0);
    $("bank").textContent = money.format(Number(bank) || 0);
  }

  function card(it) {
    const node = el("div", "item" + (it.locked ? " locked" : ""));
    node.setAttribute("role", "listitem");
    node.appendChild(iconGlyph(it.item, it.icon));
    const info = el("div", "info");
    info.appendChild(el("div", "name", it.label));
    info.appendChild(el("div", "desc", it.locked ? "Licence required" : it.description || (Math.round(it.weight / 100) / 10).toFixed(1) + " kg each"));
    const price = el("div", "price", money.format(it.price));
    price.appendChild(el("small", "", " each"));
    info.appendChild(price);
    node.appendChild(info);

    const row = el("div", "buy-row");
    const stepper = el("div", "stepper");
    const minus = el("button", "", "−");
    const input = el("input");
    const plus = el("button", "", "+");
    minus.type = plus.type = "button";
    minus.setAttribute("aria-label", "One less " + it.label);
    plus.setAttribute("aria-label", "One more " + it.label);
    input.type = "number";
    input.min = "1";
    input.max = "50";
    input.value = "1";
    input.setAttribute("aria-label", "How many " + it.label);
    const buy = el("button", "btn");
    buy.type = "button";
    const clamp = () => Math.max(1, Math.min(50, Math.floor(Number(input.value) || 1)));
    const label = () => {
      input.value = String(clamp());
      buy.textContent = it.locked ? "Licence required" : "Buy · " + money.format(it.price * clamp());
    };
    minus.addEventListener("click", () => { input.value = String(clamp() - 1); label(); });
    plus.addEventListener("click", () => { input.value = String(clamp() + 1); label(); });
    input.addEventListener("change", label);
    buy.disabled = !!it.locked;
    buy.addEventListener("click", () => {
      if (state.busy || it.locked) return;
      state.busy = true;
      buy.disabled = true;
      state.pendingButton = buy;
      post("buy", { item: it.item, count: clamp(), account: state.account });
      setTimeout(() => { state.busy = false; buy.disabled = !!it.locked; }, 4000);
    });
    stepper.append(minus, input, plus);
    row.append(stepper, buy);
    node.appendChild(row);
    label();
    return node;
  }

  function open(data) {
    $("shop-title").textContent = data.shop.label;
    document.querySelector(".pay[role=radiogroup]").classList.toggle("hidden", !!data.company);
    $("company").classList.toggle("hidden", !data.company);
    $("company-name").textContent = data.company || "";
    setBalances(data.cash, data.bank);
    const list = $("items");
    list.replaceChildren(...asList(data.items).map(card));
    $("screen").classList.remove("hidden");
  }

  function hide() {
    $("screen").classList.add("hidden");
  }

  function close() {
    post("close");
    hide();
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    if (msg.action === "open") open(msg.data);
    else if (msg.action === "close") hide();
    else if (msg.action === "result") {
      const r = msg.data || {};
      state.busy = false;
      if (state.pendingButton) state.pendingButton.disabled = false;
      if (r.ok) {
        setBalances(r.cash, r.bank);
        toast((r.company ? "Charged to the company: " : "Paid ") + money.format(r.total), true);
      } else {
        toast(r.error === "busy" ? BUSY : r.error || "The purchase failed", false);
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("close").addEventListener("click", close);
    document.querySelectorAll(".seg").forEach((b) => b.addEventListener("click", () => {
      state.account = b.dataset.account;
      document.querySelectorAll(".seg").forEach((o) => {
        o.classList.toggle("active", o === b);
        o.setAttribute("aria-checked", String(o === b));
      });
    }));
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("screen").classList.contains("hidden")) {
      e.preventDefault();
      close();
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
    const weapons = /preview=weapons/.test(window.location.search);
    const armory = /preview=armory/.test(window.location.search);
    if (armory) {
      document.addEventListener("DOMContentLoaded", () => handle({ action: "open", data: {
        shop: { label: "Police Armory" }, company: "Police", cash: 840, bank: 12650, items: [
          { item: "weapon_pistol", label: "Pistol", price: 600, weight: 1100 },
          { item: "weapon_flashlight", label: "Flashlight", price: 60, weight: 400 },
          { item: "radio", label: "Radio", price: 100, weight: 400 },
          { item: "bandage", label: "Bandage", price: 20, weight: 100 },
        ] } }));
      return;
    }
    document.addEventListener("DOMContentLoaded", () => handle({ action: "open", data: weapons ? {
      shop: { label: "Westside Sporting Goods" }, cash: 840, bank: 12650, items: [
        { item: "weapon_pistol", label: "Pistol", price: 1200, weight: 1100, locked: true },
        { item: "ammo_pistol", label: "Pistol Ammo", price: 2, weight: 10 },
      ] } : {
      shop: { label: "Downtown 24/7 Market" }, cash: 840, bank: 12650, items: [
        { item: "water", label: "Water", price: 4, weight: 500, description: "A bottle of water." },
        { item: "bread", label: "Bread", price: 3, weight: 150, description: "Fills you up." },
        { item: "sandwich", label: "Sandwich", price: 7, weight: 250 },
        { item: "coffee", label: "Coffee", price: 5, weight: 300 },
        { item: "bandage", label: "Bandage", price: 25, weight: 100 },
        { item: "phone", label: "Phone", price: 450, weight: 200 },
      ] } }));
  }
})();
