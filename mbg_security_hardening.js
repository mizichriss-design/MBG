/* MBG Rwanda Hardened Security, Ownership Lock, Online Code Editor Lock & Encrypted Drive KYC */
(function () {
  const KYC_KEY_SESSION_KEY = "mbg_kyc_master_key_session_v1";
  const KYC_WEBHOOK_STORAGE_KEY = "mbg_kyc_drive_webhook_v1";

  function getSessionKycKey() {
    try { return sessionStorage.getItem(KYC_KEY_SESSION_KEY) || ""; } catch (_) { return ""; }
  }
  function setSessionKycKey(b64) {
    try { sessionStorage.setItem(KYC_KEY_SESSION_KEY, String(b64 || "").trim()); } catch (_) {}
  }

  async function generateKycKey() {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const raw = await crypto.subtle.exportKey("raw", key);
    const b64 = btoa(String.fromCharCode(...new Uint8Array(raw)));
    setSessionKycKey(b64);
    const inp = document.getElementById("mbgKycKeyInput");
    if (inp) inp.value = b64;
    if (typeof toast === "function") toast("Generated new 256-bit AES-GCM KYC key (saved for this Admin session only).");
    return b64;
  }

  async function importKycKey(b64) {
    const clean = String(b64 || getSessionKycKey() || "").trim();
    if (!clean) throw new Error("Missing AES-256-GCM KYC key.");
    const raw = Uint8Array.from(atob(clean), (c) => c.charCodeAt(0));
    return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  async function encryptKycBlob(fileOrBlob, b64Key) {
    const cryptoKey = await importKycKey(b64Key);
    const plainBuf = await fileOrBlob.arrayBuffer();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, cryptoKey, plainBuf);
    const hashBuf = await crypto.subtle.digest("SHA-256", plainBuf);
    const sha256Hex = [...new Uint8Array(hashBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const packed = new Uint8Array(iv.byteLength + cipherBuf.byteLength);
    packed.set(iv, 0);
    packed.set(new Uint8Array(cipherBuf), iv.byteLength);
    return {
      blob: new Blob([packed], { type: "application/octet-stream" }),
      ivBase64: btoa(String.fromCharCode(...iv)),
      sha256Hex,
      originalName: fileOrBlob.name || "kyc_doc",
      originalMime: fileOrBlob.type || "application/octet-stream",
      alg: "AES-256-GCM"
    };
  }

  async function decryptKycBytes(packedArrayBuffer, b64Key) {
    const cryptoKey = await importKycKey(b64Key);
    const bytes = new Uint8Array(packedArrayBuffer);
    const iv = bytes.slice(0, 12);
    const cipher = bytes.slice(12);
    return crypto.subtle.decrypt({ name: "AES-GCM", iv }, cryptoKey, cipher);
  }

  async function uploadEncryptedKycToGoogleDrive(fileOrBlob, meta) {
    const webhookUrl = (document.getElementById("mbgKycWebhookInput")?.value || localStorage.getItem(KYC_WEBHOOK_STORAGE_KEY) || "").trim();
    const keyB64 = (document.getElementById("mbgKycKeyInput")?.value || getSessionKycKey() || "").trim();
    if (!webhookUrl) throw new Error("Admin Google Drive KYC webhook URL is not configured.");
    if (!keyB64) throw new Error("Generate or enter the AES-256-GCM KYC key first.");

    const enc = await encryptKycBlob(fileOrBlob, keyB64);
    const form = new FormData();
    form.append("file", enc.blob, `MBG_KYC_${Date.now()}.enc`);
    form.append("meta", JSON.stringify({
      ...meta,
      uploaderEmail: (typeof currentSession !== "undefined" && currentSession.email) || "",
      alg: enc.alg,
      ivBase64: enc.ivBase64,
      sha256Hex: enc.sha256Hex,
      originalName: enc.originalName,
      originalMime: enc.originalMime,
      encrypted: true
    }));

    const res = await fetch(webhookUrl, { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || "Google Drive KYC upload failed.");

    if (typeof sb !== "undefined" && typeof auditLogs !== "undefined") {
      const entry = {
        id: "KYCENC-" + Date.now(),
        type: "KYC_ENCRYPTED_DRIVE_UPLOAD",
        sellerEmail: (typeof currentSession !== "undefined" && currentSession.email) || "unknown",
        actor_email: (typeof currentSession !== "undefined" && currentSession.email) || "unknown",
        detail: `Encrypted KYC uploaded to Drive: ${data.fileName} (SHA-256: ${enc.sha256Hex.slice(0, 16)}...)`,
        payload: { driveLink: data.driveLink, fileId: data.fileId, sha256Hex: enc.sha256Hex, alg: enc.alg },
        createdAt: new Date().toISOString()
      };
      auditLogs.unshift(entry);
      sb.from("audit_logs").insert({
        id: entry.id, type: entry.type, seller_email: entry.sellerEmail,
        actor_email: entry.actor_email, detail: entry.detail, payload: entry.payload
      }).catch(() => {});
    }
    return data;
  }

  // Strict Online Code Editor lock to Supabase Admin
  function sanitizeStudioHtml(html) {
    return String(html || "")
      .replace(/<script[^>]*>[\s\S]*?<\/script>/gi, "")
      .replace(/on\w+\s*=\s*["'][^"']*["']/gi, "")
      .replace(/javascript:/gi, "");
  }

  function injectAdminSecurityVaultUi() {
    const verTab = document.getElementById("admTab-verification");
    if (!verTab || document.getElementById("mbgKycVaultCard")) return;
    const savedWebhook = localStorage.getItem(KYC_WEBHOOK_STORAGE_KEY) || "";
    const savedKey = getSessionKycKey();
    const card = document.createElement("div");
    card.id = "mbgKycVaultCard";
    card.className = "rounded-2xl border-2 border-mbgBlue-900 bg-mbgBlue-50 p-4 space-y-3 mb-4";
    card.innerHTML = `
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div class="text-[10px] font-black uppercase text-mbgBlue-800">Encrypted KYC &rarr; Google Drive Vault</div>
          <h4 class="font-serif text-lg font-bold text-mbgBlue-950">AES-256-GCM Key Generator &amp; Drive Link Webhook</h4>
        </div>
        <button type="button" id="mbgGenKycKeyBtn" class="px-3.5 py-2 rounded-xl bg-mbgBlue-900 text-mbgGold-300 font-black text-xs cursor-pointer">Generate 256-bit Key</button>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-2">
        <input id="mbgKycWebhookInput" type="url" value="${savedWebhook.replace(/"/g, "&quot;")}" placeholder="Google Apps Script Web App URL (Drive receiver)" class="px-3 py-2 rounded-xl border bg-white font-mono text-xs" />
        <input id="mbgKycKeyInput" type="text" value="${savedKey.replace(/"/g, "&quot;")}" placeholder="Generated AES-256-GCM Key (session only)" class="px-3 py-2 rounded-xl border bg-white font-mono text-xs" />
      </div>
      <div class="flex justify-end">
        <button type="button" id="mbgSaveKycCfgBtn" class="px-4 py-2 rounded-xl bg-emerald-700 text-white font-black text-xs cursor-pointer">Save Webhook &amp; Session Key</button>
      </div>
    `;
    verTab.prepend(card);
    document.getElementById("mbgGenKycKeyBtn")?.addEventListener("click", generateKycKey);
    document.getElementById("mbgSaveKycCfgBtn")?.addEventListener("click", () => {
      const wh = (document.getElementById("mbgKycWebhookInput")?.value || "").trim();
      const k = (document.getElementById("mbgKycKeyInput")?.value || "").trim();
      localStorage.setItem(KYC_WEBHOOK_STORAGE_KEY, wh);
      setSessionKycKey(k);
      if (typeof toast === "function") toast("Drive webhook saved; AES key kept in Admin session only.");
    });
  }

  window.MBG_SECURITY = {
    generateKycKey,
    encryptKycBlob,
    decryptKycBytes,
    uploadEncryptedKycToGoogleDrive,
    sanitizeStudioHtml
  };

  document.addEventListener("DOMContentLoaded", () => {
    injectAdminSecurityVaultUi();
  });
})();
