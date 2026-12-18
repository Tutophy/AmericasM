"use strict";

// Banking screen. Sends requests and shows what the bank answers; balances come only from the
// server.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const BUSY = "The server is busy. Try again in a moment.";
  const TITLES = { overview: "Overview", transfer: "Transfer", history: "History", company: "Company account" };
  const KINDS = {
    deposit: "Deposit", withdraw: "Withdrawal", transfer_in: "Received", transfer_out: "Sent",
    invoice: "Invoice", salary: "Salary",
  };
  const state = { data: null, view: "overview", busy: false, history: [] };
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

  function when(unix) {
    const d = new Date((Number(unix) || 0) * 1000);
    return d.toLocaleDateString("en-US", { month: "short", day: "numeric" }) + ", " + d.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" });
  }

  function incoming(kind) {
    return kind === "deposit" || kind === "transfer_in" || kind === "salary";
  }

  function txRow(t) {
    const li = el("li", "tx");
    li.appendChild(el("div", "tx-title", t.note || KINDS[t.kind] || t.kind));
    const sign = incoming(t.kind) ? "+" : "−";
    li.appendChild(el("div", "tx-amount" + (incoming(t.kind) ? " in" : ""), sign + money.format(t.amount)));
    const sub = [KINDS[t.kind] || t.kind];
    if (t.counterparty) sub.push(t.counterparty);
    sub.push(when(t.at));
    li.appendChild(el("div", "tx-sub", sub.join(" · ")));
    li.appendChild(el("div", "tx-balance", "Balance " + money.format(t.balance)));
    return li;
  }

  function fillList(id, rows, emptyText) {
    const list = $(id);
    rows = asList(rows);
    list.replaceChildren(...rows.map(txRow));
    if (rows.length === 0) list.appendChild(el("li", "empty", emptyText));
  }

  function render() {
    const d = state.data;
    if (!d) return;
    $("place").textContent = d.place.label;
    $("kind").textContent = d.place.kind === "bank" ? "Branch" : "ATM";
    $("holder").textContent = d.name;
    $("account-no").textContent = "Account " + d.citizenid;
    $("bank").textContent = money.format(d.bank);
    $("cash").textContent = money.format(d.cash);
    const atm = d.place.kind !== "bank";
    $("deposit").classList.toggle("hidden", atm);
    $("atm-note").classList.toggle("hidden", !atm);
    fillList("recent", asList(d.history).slice(0, 5), "No transactions yet.");
    $("tab-company").classList.toggle("hidden", !d.company);
    if (d.company) {
      $("company-label").textContent = d.company.label + " · company balance";
      $("company-balance").textContent = money.format(d.company.balance);
      fillList("company-history", asList(d.companyHistory).slice(0, 8), "No company transactions yet.");
    }
    if (state.view === "company" && !d.company) show("overview");
  }

  function show(view) {
    state.view = view;
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.view === view));
    ["overview", "transfer", "history", "company"].forEach((v) => $("view-" + v).classList.toggle("hidden", v !== view));
    $("view-title").textContent = TITLES[view];
    if (view === "history") {
      state.history = asList(state.data && state.data.history);
      fillList("history", state.history, "No transactions yet.");
      $("more").classList.toggle("hidden", state.history.length < 20);
    }
  }

  function amount(id) {
    const n = Math.floor(Number($(id).value) || 0);
    if (n < 1) {
      toast("Enter an amount", false);
      return null;
    }
    return n;
  }

  function send(callback, payload) {
    if (state.busy) return;
    state.busy = true;
    document.querySelectorAll(".btn").forEach((b) => (b.disabled = true));
    post(callback, payload);
    setTimeout(done, 5000);
  }

  function done() {
    state.busy = false;
    document.querySelectorAll(".btn").forEach((b) => (b.disabled = false));
  }

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    const data = msg.data || {};
    if (msg.action === "open") {
      state.data = data;
      $("screen").classList.remove("hidden");
      $("quick").replaceChildren(...asList(data.quickAmounts).map((n) => {
        const chip = el("button", "chip", money.format(n));
        chip.type = "button";
        chip.addEventListener("click", () => ($("amount").value = String(n)));
        return chip;
      }));
      render();
      show("overview");
    } else if (msg.action === "close") {
      $("screen").classList.add("hidden");
    } else if (msg.action === "result") {
      done();
      if (data.ok) {
        const before = state.data;
        state.data = data;
        render();
        const diff = (data.bank - before.bank) || (data.cash - before.cash);
        toast("Done" + (diff ? " · bank " + money.format(data.bank) : ""), true);
        ["amount", "t-amount", "t-note", "t-target", "c-amount"].forEach((id) => ($(id).value = ""));
      } else {
        toast(data.error === "busy" ? BUSY : data.error || "The bank could not do that", false);
      }
    } else if (msg.action === "history") {
      const res = data.res || {};
      if (!res.ok) return toast(res.error || "Could not load history", false);
      const page = asList(res.history);
      state.history = state.history.concat(page);
      fillList("history", state.history, "No transactions yet.");
      $("more").classList.toggle("hidden", page.length < 20);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => show(t.dataset.view)));
    $("close").addEventListener("click", () => { post("close"); $("screen").classList.add("hidden"); });
    $("deposit").addEventListener("click", () => { const n = amount("amount"); if (n) send("deposit", { amount: n }); });
    $("withdraw").addEventListener("click", () => { const n = amount("amount"); if (n) send("withdraw", { amount: n }); });
    $("t-send").addEventListener("click", () => {
      const target = $("t-target").value.trim();
      if (!target) return toast("Enter who gets the money", false);
      const n = amount("t-amount");
      if (n) send("transfer", { target: /^\d+$/.test(target) ? Number(target) : target.toUpperCase(), amount: n, note: $("t-note").value.trim() });
    });
    $("c-deposit").addEventListener("click", () => { const n = amount("c-amount"); if (n) send("company", { direction: "deposit", amount: n }); });
    $("c-withdraw").addEventListener("click", () => { const n = amount("c-amount"); if (n) send("company", { direction: "withdraw", amount: n }); });
    $("more").addEventListener("click", () => {
      const last = state.history[state.history.length - 1];
      if (last) post("history", { account: "personal", before: last.id });
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("screen").classList.contains("hidden")) {
      e.preventDefault();
      post("close");
      $("screen").classList.add("hidden");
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
    const now = Date.now() / 1000;
    const tx = (id, kind, amount, balance, note, cp, ago) => ({ id, kind, amount, balance, note, counterparty: cp, at: now - ago });
    document.addEventListener("DOMContentLoaded", () => {
      handle({ action: "open", data: {
        place: { label: "Harbor Central Bank", kind: "bank" }, name: "Alice Moreau", citizenid: "K4T9QZ2M",
        cash: 840, bank: 48210, quickAmounts: [50, 100, 500, 1000, 5000],
        history: [
          tx(9, "salary", 1250, 48210, "Salary · Police", null, 1800), tx(8, "transfer_out", 600, 46960, "Rent", "M7HQ2PLX", 7200),
          tx(7, "withdraw", 200, 47560, "Withdrawal at Alpha Gas Station ATM", null, 86000), tx(6, "transfer_in", 150, 47760, "Dinner", "B2NC8WEA", 172000),
          tx(5, "deposit", 2000, 47610, "Deposit at Harbor Central Bank", null, 260000),
        ],
        company: { name: "police", label: "Police", balance: 182400 },
        companyHistory: [tx(4, "deposit", 450, 182400, "Invoice #412 · Speeding", "K4T9QZ2M", 3600)],
      } });
      if (preview[2]) show(preview[2]);
    });
  }
})();
