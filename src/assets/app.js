// Frontend: SOMENTE interface. Nenhuma criptografia acontece aqui.
// Toda operação sensível é um comando no backend Rust, chamado via invoke().

// --- Acesso à API do Tauri 2 (resolvido na hora do uso, não no carregamento) ---
function api() {
  const t = window.__TAURI__;
  if (!t || !t.core) throw new Error("API do Tauri indisponível");
  return t;
}
const invoke = (cmd, args) => api().core.invoke(cmd, args);
const openDialog = (opts) => api().dialog.open(opts);
const saveDialog = (opts) => api().dialog.save(opts);
const onEvent = (name, cb) => {
  try {
    return api().event.listen(name, cb);
  } catch (_) {
    return Promise.resolve(() => {});
  }
};

// ---- Navegação entre telas ----
const screens = ["home", "create", "open", "vault"];
function show(name) {
  screens.forEach((s) => {
    document.getElementById(`screen-${s}`).classList.toggle("hidden", s !== name);
  });
  document.getElementById("topbar").classList.toggle("hidden", name !== "vault");
}
const $ = (id) => document.getElementById(id);
function setMsg(el, text, kind) {
  el.textContent = text || "";
  el.className = "msg" + (kind ? " " + kind : "");
}

document.querySelectorAll("[data-back]").forEach((b) =>
  b.addEventListener("click", () => show("home"))
);
$("go-create").addEventListener("click", () => show("create"));
$("go-open").addEventListener("click", () => show("open"));

// ---- Helpers de diálogo de arquivo ----
async function pickSaveVault() {
  return await saveDialog({ filters: [{ name: "Cofre", extensions: ["vault"] }] });
}
async function pickOpenAny(filters) {
  return await openDialog({ multiple: false, filters });
}

// ======================= CRIAR =======================
let createVaultPath = null;
let createKeyfilePath = null;

$("create-browse").addEventListener("click", async () => {
  try {
    const p = await pickSaveVault();
    if (p) { createVaultPath = p; $("create-path").value = p; }
  } catch (e) { setMsg($("create-msg"), String(e), "bad"); }
});

$("create-use-kf").addEventListener("change", (e) => {
  $("create-kf-row").classList.toggle("hidden", !e.target.checked);
});

$("create-kf-browse").addEventListener("click", async () => {
  try {
    const p = await pickOpenAny();
    if (p) { createKeyfilePath = p; $("create-kf-path").value = p; }
  } catch (e) { setMsg($("create-msg"), String(e), "bad"); }
});

$("create-kf-gen").addEventListener("click", async () => {
  try {
    const p = await saveDialog({ filters: [{ name: "Keyfile", extensions: ["key"] }] });
    if (!p) return;
    await invoke("generate_keyfile", { path: p });
    createKeyfilePath = p;
    $("create-kf-path").value = p;
    setMsg($("create-msg"), "Keyfile gerado. Guarde-o em local seguro.", "ok");
  } catch (e) {
    setMsg($("create-msg"), String(e), "bad");
  }
});

$("create-pw").addEventListener("input", (e) => {
  const v = e.target.value;
  let score = 0;
  if (v.length >= 8) score++;
  if (v.length >= 12) score++;
  if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score++;
  if (/\d/.test(v)) score++;
  if (/[^A-Za-z0-9]/.test(v)) score++;
  const pct = (score / 5) * 100;
  const bar = $("pw-strength").firstElementChild;
  bar.style.width = pct + "%";
  bar.style.background = pct < 40 ? "var(--bad)" : pct < 80 ? "var(--brass)" : "var(--ok)";
});

$("create-submit").addEventListener("click", async () => {
  const pw = $("create-pw").value;
  const pw2 = $("create-pw2").value;
  if (!createVaultPath) return setMsg($("create-msg"), "Escolha onde salvar o cofre.", "bad");
  if (pw.length < 8) return setMsg($("create-msg"), "Use uma senha de pelo menos 8 caracteres.", "bad");
  if (pw !== pw2) return setMsg($("create-msg"), "As senhas não coincidem.", "bad");
  const useKf = $("create-use-kf").checked;
  if (useKf && !createKeyfilePath) return setMsg($("create-msg"), "Escolha ou gere um keyfile.", "bad");

  try {
    await invoke("create_vault", {
      path: createVaultPath,
      password: pw,
      keyfilePath: useKf ? createKeyfilePath : null,
    });
    setMsg($("create-msg"), "Cofre criado. Abra-o para começar a guardar arquivos.", "ok");
    $("create-pw").value = ""; $("create-pw2").value = "";
  } catch (e) {
    setMsg($("create-msg"), String(e), "bad");
  }
});

// ======================= ABRIR =======================
let openVaultPath = null;
let openKeyfilePath = null;

$("open-browse").addEventListener("click", async () => {
  try {
    const p = await pickOpenAny([{ name: "Cofre", extensions: ["vault"] }]);
    if (!p) return;
    openVaultPath = p; $("open-path").value = p;
    const needsKf = await invoke("vault_requires_keyfile", { path: p });
    $("open-kf-row").classList.toggle("hidden", !needsKf);
  } catch (e) {
    setMsg($("open-msg"), String(e), "bad");
  }
});

$("open-kf-browse").addEventListener("click", async () => {
  try {
    const p = await pickOpenAny();
    if (p) { openKeyfilePath = p; $("open-kf-path").value = p; }
  } catch (e) { setMsg($("open-msg"), String(e), "bad"); }
});

$("open-submit").addEventListener("click", async () => {
  if (!openVaultPath) return setMsg($("open-msg"), "Escolha o arquivo do cofre.", "bad");
  const pw = $("open-pw").value;
  const idle = parseInt($("open-idle").value, 10);
  try {
    const files = await invoke("open_vault", {
      path: openVaultPath,
      password: pw,
      keyfilePath: openKeyfilePath,
      idleSecs: idle,
    });
    $("open-pw").value = "";
    renderFiles(files);
    show("vault");
    startIdlePolling();
  } catch (e) {
    setMsg($("open-msg"), String(e), "bad");
  }
});

// ======================= COFRE ABERTO =======================
function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(1) + " MB";
}
function fmtDate(epoch) {
  if (!epoch) return "—";
  return new Date(epoch * 1000).toLocaleString();
}

function renderFiles(files) {
  const ul = $("file-list");
  ul.innerHTML = "";
  if (!files || files.length === 0) {
    ul.innerHTML = '<li class="empty">O cofre está vazio.</li>';
    return;
  }
  for (const f of files) {
    const li = document.createElement("li");
    const info = document.createElement("div");
    info.className = "file-info";
    info.innerHTML =
      `<span class="file-name">${escapeHtml(f.name)}</span>` +
      `<span class="file-meta">${fmtSize(f.size)} · ${fmtDate(f.added_at)}</span>`;
    const acts = document.createElement("div");
    acts.className = "file-actions";
    const ext = document.createElement("button");
    ext.className = "ghost small"; ext.textContent = "Extrair";
    ext.onclick = () => extractFile(f.name);
    const rm = document.createElement("button");
    rm.className = "ghost small"; rm.textContent = "Remover";
    rm.onclick = () => removeFile(f.name);
    acts.append(ext, rm);
    li.append(info, acts);
    ul.append(li);
  }
}
function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

async function addFromPath(sourcePath) {
  try {
    const files = await invoke("add_file", { sourcePath });
    renderFiles(files);
    setMsg($("vault-msg"), "Arquivo adicionado.", "ok");
  } catch (e) {
    setMsg($("vault-msg"), String(e), "bad");
  }
}

$("add-file").addEventListener("click", async () => {
  try {
    const p = await pickOpenAny();
    if (p) addFromPath(p);
  } catch (e) { setMsg($("vault-msg"), String(e), "bad"); }
});

async function extractFile(name) {
  try {
    const dest = await saveDialog({ defaultPath: name });
    if (!dest) return;
    await invoke("extract_file", { name, destPath: dest });
    setMsg($("vault-msg"), "Arquivo extraído.", "ok");
  } catch (e) {
    setMsg($("vault-msg"), String(e), "bad");
  }
}

async function removeFile(name) {
  try {
    const files = await invoke("remove_file", { name });
    renderFiles(files);
    setMsg($("vault-msg"), "Arquivo removido (backup automático criado).", "ok");
  } catch (e) {
    setMsg($("vault-msg"), String(e), "bad");
  }
}

$("export-backup").addEventListener("click", async () => {
  try {
    const dest = await saveDialog({ filters: [{ name: "Cofre", extensions: ["vault"] }] });
    if (!dest) return;
    await invoke("export_backup", { destPath: dest });
    setMsg($("vault-msg"), "Backup exportado e verificado.", "ok");
  } catch (e) {
    setMsg($("vault-msg"), String(e), "bad");
  }
});

$("change-creds").addEventListener("click", async () => {
  const pw = prompt("Nova senha (mín. 8 caracteres):");
  if (pw === null) return;
  if (pw.length < 8) return setMsg($("vault-msg"), "Senha muito curta.", "bad");
  let kfPath = null;
  if (confirm("Exigir um keyfile com a nova senha? (Cancelar = só senha)")) {
    try { kfPath = await pickOpenAny(); } catch (_) {}
    if (!kfPath) return setMsg($("vault-msg"), "Nenhum keyfile escolhido.", "bad");
  }
  try {
    await invoke("change_credentials", { newPassword: pw, newKeyfilePath: kfPath });
    setMsg($("vault-msg"), "Credenciais atualizadas (backup automático criado).", "ok");
  } catch (e) {
    setMsg($("vault-msg"), String(e), "bad");
  }
});

// Drag & drop visual
const dz = $("dropzone");
["dragenter", "dragover"].forEach((ev) =>
  dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("hot"); })
);
["dragleave", "drop"].forEach((ev) =>
  dz.addEventListener(ev, () => dz.classList.remove("hot"))
);
onEvent("tauri://drag-drop", (e) => {
  const paths = (e.payload && e.payload.paths) || [];
  paths.forEach((p) => addFromPath(p));
});

// ======================= TRAVAR / TIMER =======================
$("lock-now").addEventListener("click", lockAndHome);

async function lockAndHome() {
  try { await invoke("lock_vault"); } catch (_) {}
  stopIdlePolling();
  show("home");
}

let pollTimer = null;
function startIdlePolling() {
  stopIdlePolling();
  pollTimer = setInterval(async () => {
    try {
      const st = await invoke("vault_status");
      if (!st.open) { stopIdlePolling(); show("home"); return; }
      const ind = $("idle-indicator");
      const m = Math.floor(st.seconds_remaining / 60);
      const s = st.seconds_remaining % 60;
      ind.textContent = `trava em ${m}:${String(s).padStart(2, "0")}`;
      ind.classList.toggle("warn", st.seconds_remaining <= 30);
    } catch (_) {}
  }, 1000);
}
function stopIdlePolling() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
}

let lastReport = 0;
function reportActivity() {
  const now = Date.now();
  if (now - lastReport < 5000) return;
  lastReport = now;
  invoke("report_activity").catch(() => {});
}
["mousemove", "keydown", "click", "scroll"].forEach((ev) =>
  window.addEventListener(ev, reportActivity, { passive: true })
);

onEvent("vault-locked", () => {
  stopIdlePolling();
  show("home");
});

show("home");
