"use strict";

// Bills screen. Shows what the server sends; every action goes back to the server.
(function () {
  const ORIGIN = "https://americasm-nui.local";
  const TITLES = { topay: "To pay", sent: "Sent", new: "New bill" };
  const STATUS = { paid: ["Paid", "green"], declined: ["Declined", "red"], cancelled: ["Cancelled", ""] };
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

  function day(unix) {
    return new Date((Number(unix) || 0) * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric" });
  }

  function button(text, cls, onClick) {
    const b = el("button", "btn " + cls, text);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function pill(text, cls) {
    return el("span", "pill " + (cls || ""), text);
  }

  function billCard(b, mine) {
    const card = el("article", "bill" + (b.overdue ? " overdue" : ""));
    const left = el("div");
    const title = el("div", "bill-title", b.label);
    if (b.status !== "unpaid") title.appendChild(pill(STATUS[b.status][0], STATUS[b.status][1]));
    else if (b.overdue) title.appendChild(pill("Overdue", "red"));
    left.appendChild(title);
    const who = mine ? "From " + b.from : "To " + b.to + (b.company ? " · for " + b.from : "");
    const when = b.status === "unpaid" ? "due " + day(b.due) : day(b.settled || b.at);
    left.appendChild(el("div", "bill-sub", "#" + b.id + " · " + who + " · " + when));
    card.appendChild(left);
    card.appendChild(el("div", "bill-amount", money.format(b.amount)));
    if (b.status === "unpaid") {
      const actions = el("div", "bill-actions");
      if (mine) {
        actions.appendChild(button("Pay by card", "", () => act("pay", { id: b.id, account: "bank" })));
        actions.appendChild(button("Pay cash", "ghost-btn", () => act("pay", { id: b.id, account: "cash" })));
        actions.appendChild(button("Decline", "danger-btn", () => act("decline", { id: b.id })));
      } else {
        actions.appendChild(button("Cancel bill", "danger-btn", () => act("cancel", { id: b.id })));
      }
      card.appendChild(actions);
    }
    return card;
  }

  function fill(id, rows, mine, empty) {
    const list = $(id);
    rows = asList(rows);
    list.replaceChildren(...rows.map((b) => billCard(b, mine)));
    if (rows.length === 0) list.appendChild(el("div", "empty", empty));
  }

  function render() {
    const d = state.data;
    if (!d || !d.bills) return;
    const toPay = asList(d.bills.toPay);
    fill("topay", toPay, true, "Nothing to pay.");
    fill("sent", asList(d.bills.sent), false, "You have not sent any bills.");
    const open = toPay.filter((b) => b.status === "unpaid").length;
    $("count").textContent = String(open);
    $("count").classList.toggle("hidden", open === 0);
    $("n-company-row").classList.toggle("hidden", !d.canCompany);
    $("n-company-text").textContent = "Bill for " + (d.companyLabel || "my job") + " (money goes to the company)";
  }

  function show(view) {
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.view === view));
    Object.keys(TITLES).forEach((v) => $("view-" + v).classList.toggle("hidden", v !== view));
    $("view-title").textContent = TITLES[view];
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

  function handle(msg) {
    if (!msg || typeof msg !== "object") return;
    const data = msg.data || {};
    if (msg.action === "open") {
      state.data = data;
      $("screen").classList.remove("hidden");
      render();
      show("topay");
    } else if (msg.action === "close") {
      $("screen").classList.add("hidden");
    } else if (msg.action === "result") {
      setBusy(false);
      if (data.bills) {
        state.data.bills = data.bills;
        render();
      }
      if (data.ok) {
        toast("Done", true);
        ["n-target", "n-amount", "n-label"].forEach((id) => ($(id).value = ""));
      } else {
        toast(data.error === "busy" ? "The server is busy. Try again in a moment." : data.error || "That did not work", false);
      }
    }
  }

  function closeScreen() {
    post("close");
    $("screen").classList.add("hidden");
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => show(t.dataset.view)));
    $("close").addEventListener("click", closeScreen);
    $("n-send").addEventListener("click", () => {
      const target = Math.floor(Number($("n-target").value) || 0);
      const amount = Math.floor(Number($("n-amount").value) || 0);
      const label = $("n-label").value.trim();
      if (target < 1) return toast("Enter their player ID", false);
      if (amount < 1) return toast("Enter an amount", false);
      if (label.length < 2) return toast("Add a reason", false);
      act("send", { target: target, amount: amount, label: label, company: $("n-company").checked });
    });
  });

  document.addEventListener("keydown", (e) => {
    if ((e.key === "Escape" || e.key === "F7") && !$("screen").classList.contains("hidden")) {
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
    const now = Date.now() / 1000;
    const b = (id, label, amount, status, from, to, company, dueIn, overdue) =>
      ({ id, label, amount, status, from, to, company, at: now - 3600, due: now + dueIn, settled: status === "unpaid" ? null : now - 600, overdue: !!overdue });
    document.addEventListener("DOMContentLoaded", () => {
      handle({ action: "open", data: {
        canCompany: true, companyLabel: "Mechanic",
        bills: {
          toPay: [
            b(418, "Speeding on Harbor Road", 450, "unpaid", "Police", "Alice Moreau", true, 6 * 86400),
            b(402, "Treatment at Harbor Medical", 1200, "unpaid", "Ambulance", "Alice Moreau", true, -86400, true),
            b(377, "Dinner", 64, "paid", "Marco Diaz", "Alice Moreau", false, 0),
          ],
          sent: [
            b(421, "Brake repair", 780, "unpaid", "Mechanic", "Tom Kane", true, 7 * 86400),
            b(390, "Tow", 150, "declined", "Mechanic", "Lee Park", true, 0),
          ],
        },
      } });
      if (preview[2]) show(preview[2]);
    });
  }
})();
