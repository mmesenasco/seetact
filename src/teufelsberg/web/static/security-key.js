// Security keys (WebAuthn, ADR 0066): adding a key and signing in with one.
// The server prepares each ceremony and checks the answer; this file only passes the
// bytes between the page and the browser. Words come from the page (data-* attributes).
(() => {
  const b64 = {
    toBytes(s) {
      const pad = "=".repeat((4 - (s.length % 4)) % 4);
      const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
      return Uint8Array.from(raw, (c) => c.charCodeAt(0));
    },
    fromBytes(buf) {
      let s = "";
      for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
      return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    },
  };
  const csrf = () => (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
  const post = (url, body) =>
    fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: body === undefined ? "{}" : JSON.stringify(body),
    });
  const show = (root, text) => {
    const el = root.querySelector("[data-key-error]");
    if (el) { el.textContent = text; el.hidden = false; }
  };
  const supported = () => window.PublicKeyCredential && navigator.credentials;

  async function signIn(root) {
    const options = await (await post(root.dataset.options)).json();
    options.challenge = b64.toBytes(options.challenge);
    for (const c of options.allowCredentials || []) c.id = b64.toBytes(c.id);
    const cred = await navigator.credentials.get({ publicKey: options });
    const r = cred.response;
    const answer = {
      id: cred.id, rawId: b64.fromBytes(cred.rawId), type: cred.type,
      response: {
        clientDataJSON: b64.fromBytes(r.clientDataJSON),
        authenticatorData: b64.fromBytes(r.authenticatorData),
        signature: b64.fromBytes(r.signature),
        userHandle: r.userHandle ? b64.fromBytes(r.userHandle) : null,
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    };
    const done = await post(root.dataset.verify, { credential: JSON.stringify(answer) });
    const body = await done.json().catch(() => ({}));
    if (done.ok || body.next) { window.location.assign(body.next || "/"); return; }
    throw new Error(body.error || "refused");
  }

  async function add(form) {
    const options = await (await post(form.dataset.options)).json();
    options.challenge = b64.toBytes(options.challenge);
    options.user.id = b64.toBytes(options.user.id);
    for (const c of options.excludeCredentials || []) c.id = b64.toBytes(c.id);
    const cred = await navigator.credentials.create({ publicKey: options });
    const r = cred.response;
    const answer = {
      id: cred.id, rawId: b64.fromBytes(cred.rawId), type: cred.type,
      response: {
        clientDataJSON: b64.fromBytes(r.clientDataJSON),
        attestationObject: b64.fromBytes(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : [],
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    };
    const name = (form.querySelector('input[name="name"]') || {}).value || "";
    const done = await post(form.dataset.verify, { credential: JSON.stringify(answer), name });
    if (!done.ok) throw new Error("refused");
    const body = await done.json();
    const codes = body.codes || [];
    if (!codes.length) { window.location.assign(body.next || form.dataset.next || "/"); return; }
    const box = form.querySelector("[data-key-codes]");
    const list = box.querySelector("ul");
    for (const code of codes) {
      const li = document.createElement("li");
      li.textContent = code;
      list.appendChild(li);
    }
    box.hidden = false;
  }

  for (const root of document.querySelectorAll("[data-key-signin]")) {
    const go = root.querySelector("[data-key-go]");
    go.addEventListener("click", () => {
      if (!supported()) { show(root, root.dataset.unsupported); return; }
      signIn(root).catch(() => show(root, root.dataset.failed));
    });
  }
  for (const form of document.querySelectorAll("form[data-key-add]")) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!supported()) { show(form, form.dataset.unsupported); return; }
      add(form).catch(() => show(form, form.dataset.failed));
    });
  }
})();
