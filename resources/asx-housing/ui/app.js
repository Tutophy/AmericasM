"use strict";

// Homes in a building. Shows what the server sends; every action goes back to it.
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

  function confirmButton(text, confirmText, cls, onConfirm) {
    const b = button(text, cls, () => {
      if (b.dataset.confirm) return onConfirm();
      b.dataset.confirm = "1";
      b.textContent = confirmText;
    });
    return b;
  }

  function render() {
    const d = state.data;
    $("title").textContent = d.label;
    $("cash").textContent = money.format(d.cash);
    $("bank").textContent = money.format(d.bank);
    $("list").replaceChildren(...asList(d.units).map((u) => {
      const card = el("article", "bill");
      const left = el("div");
      left.appendChild(el("div", "bill-title", u.label));
      const sub = el("div", "bill-sub");
      const tag = u.mine ? ["Your home", "green"] : u.key ? ["You have a key", "green"] : u.free ? ["For sale", ""] : ["Sold", "red"];
      sub.appendChild(el("span", "pill " + tag[1], tag[0]));
      sub.appendChild(document.createTextNode("  " + u.slots + " storage slots"));
      left.appendChild(sub);
      card.appendChild(left);
      card.appendChild(el("div", "bill-amount", u.free ? money.format(u.price) : ""));
      const actions = el("div", "bill-actions");
      if (u.free) {
        const funds = Math.max(d.bank, d.cash);
        if (funds < u.price) actions.appendChild(button("Not enough money", "ghost-btn", () => {}));
        else {
          actions.appendChild(confirmButton("Buy by card", "Confirm · " + money.format(u.price), "", () => act("buy", { id: u.id, account: "bank" })));
          actions.appendChild(confirmButton("Pay cash", "Confirm · " + money.format(u.price), "ghost-btn", () => act("buy", { id: u.id, account: "cash" })));
        }
      }
      if (u.mine || u.key) actions.appendChild(button("Go inside", "", () => post("enter", { id: u.id })));
      if (u.mine || u.key) actions.appendChild(button("Open storage", "ghost-btn", () => post("storage", { id: u.id })));
      if (u.mine) actions.appendChild(confirmButton("Sell", "Confirm · get " + money.format(u.sellFor), "danger-btn", () => act("sell", { id: u.id })));
      if (actions.children.length) card.appendChild(actions);
      if (u.mine) {
        const keys = el("div", "key-row");
        const input = el("input", "input");
        input.type = "number";
        input.min = "1";
        input.placeholder = "Player ID";
        keys.appendChild(input);
        keys.appendChild(button("Give a key", "ghost-btn small-btn", () => {
          const target = Math.floor(Number(input.value) || 0);
          if (target < 1) return toast("Enter their player ID", false);
          act("givekey", { id: u.id, target: target });
        }));
        keys.appendChild(confirmButton("Take back all keys", "Confirm", "danger-btn small-btn", () => act("takekeys", { id: u.id })));
        card.appendChild(keys);
      }
      return card;
    }));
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
      if (data.units) {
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

  document.addEventListener("DOMContentLoaded", () => $("close").addEventListener("click", closeScreen));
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
      label: "Harbor Plaza Apartments", cash: 2400, bank: 72000,
      units: [
        { id: "hp_101", label: "Apartment 101", price: 45000, slots: 40, mine: true, sellFor: 27000 },
        { id: "hp_102", label: "Apartment 102", price: 45000, slots: 40, free: false },
        { id: "hp_201", label: "Apartment 201", price: 60000, slots: 50, free: true },
        { id: "hp_301", label: "Penthouse", price: 150000, slots: 80, free: true },
      ],
    } }));
  }
})();
