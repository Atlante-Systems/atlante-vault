import "./style.css";
import { api } from "./api";
import type { VaultData, VaultEntry, Category, VaultStatus, PasswordOptions } from "./types";

/* ─────────────────────────── State ─────────────────────────── */
type View = "loading" | "setup" | "unlock" | "vault";
type ThemePref = "system" | "light" | "dark";

type ModalState =
  | { kind: "entry"; mode: "create" | "edit"; entryId?: string }
  | { kind: "category"; mode: "create" | "edit"; category?: Category }
  | { kind: "delete-entry"; entry: VaultEntry }
  | { kind: "delete-category"; category: Category }
  | { kind: "settings" }
  | { kind: "change-password" }
  | { kind: "generator" };

interface AppState {
  view: View;
  status: VaultStatus | null;
  vault: VaultData | null;
  selectedCategoryId: string; // "all" | "uncategorized" | category id
  selectedEntryId: string | null;
  search: string;
  modal: ModalState | null;
  busy: boolean;
  authError: string;
  revealPassword: boolean;
  genOptions: PasswordOptions;
  genResult: string;
  theme: ThemePref;
}

const THEME_KEY = "atlante-theme";
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

function readThemePref(): ThemePref {
  const saved = localStorage.getItem(THEME_KEY);
  return saved === "light" || saved === "dark" || saved === "system" ? saved : "system";
}
function resolvedTheme(pref: ThemePref): "light" | "dark" {
  if (pref === "system") return systemDark.matches ? "dark" : "light";
  return pref;
}
function applyTheme(pref: ThemePref) {
  const resolved = resolvedTheme(pref);
  document.documentElement.dataset.theme = resolved;
  document.documentElement.style.colorScheme = resolved;
}

const state: AppState = {
  view: "loading",
  status: null,
  vault: null,
  selectedCategoryId: "all",
  selectedEntryId: null,
  search: "",
  modal: null,
  busy: false,
  authError: "",
  revealPassword: false,
  genOptions: { length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true },
  genResult: "",
  theme: readThemePref(),
};

applyTheme(state.theme);
systemDark.addEventListener("change", () => {
  if (state.theme === "system") applyTheme("system");
});

const app = document.getElementById("app")!;

/* ─────────────────────────── Helpers ─────────────────────────── */
function uid(): string {
  return "id-" + Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-6);
}
function nowIso(): string { return new Date().toISOString(); }
function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function formatDate(iso: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
function domainFromUrl(url: string): string {
  try { const u = new URL(url.includes("://") ? url : "https://" + url); return u.hostname.replace(/^www\./, ""); } catch { return url; }
}
function faviconLetter(title: string): string { const t = title.trim(); return (t ? t[0] : "?").toUpperCase(); }
function categoryById(id: string): Category | undefined { return state.vault?.categories.find((c) => c.id === id); }
function entriesForCurrentView(): VaultEntry[] {
  if (!state.vault) return [];
  let list = [...state.vault.entries];
  if (state.selectedCategoryId === "uncategorized") list = list.filter((e) => !e.categoryId || !categoryById(e.categoryId));
  else if (state.selectedCategoryId !== "all") list = list.filter((e) => e.categoryId === state.selectedCategoryId);
  const q = state.search.trim().toLowerCase();
  if (q) list = list.filter((e) => `${e.title} ${e.username} ${e.url} ${e.notes} ${categoryById(e.categoryId)?.name || ""}`.toLowerCase().includes(q));
  list.sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base" }));
  return list;
}
function countForCategory(catId: string): number {
  if (!state.vault) return 0;
  if (catId === "all") return state.vault.entries.length;
  if (catId === "uncategorized") return state.vault.entries.filter((e) => !e.categoryId || !categoryById(e.categoryId)).length;
  return state.vault.entries.filter((e) => e.categoryId === catId).length;
}
function currentEntry(): VaultEntry | undefined {
  if (!state.vault || !state.selectedEntryId) return undefined;
  return state.vault.entries.find((e) => e.id === state.selectedEntryId);
}
function toast(message: string, tone: "success" | "error" | "info" = "info") {
  let root = document.querySelector(".toast-root");
  if (!root) { root = document.createElement("div"); root.className = "toast-root"; document.body.appendChild(root); }
  const el = document.createElement("div");
  el.className = `toast toast-${tone}`;
  el.textContent = message;
  root.appendChild(el);
  requestAnimationFrame(() => el.classList.add("show"));
  setTimeout(() => { el.classList.remove("show"); setTimeout(() => el.remove(), 200); }, 2600);
}
async function copyText(text: string, label = "Copied") {
  try { await navigator.clipboard.writeText(text); toast(`${label} to clipboard.`, "success"); }
  catch {
    const ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); toast(`${label} to clipboard.`, "success"); } catch { toast("Could not copy to clipboard.", "error"); }
    document.body.removeChild(ta);
  }
}
function passwordStrength(pw: string): { score: number; label: string; color: string } {
  if (!pw) return { score: 0, label: "Empty", color: "#d5dddc" };
  let score = 0;
  if (pw.length >= 8) score++; if (pw.length >= 12) score++; if (pw.length >= 16) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++; if (/\d/.test(pw)) score++; if (/[^A-Za-z0-9]/.test(pw)) score++;
  const level = pw.length < 8 ? 0 : score <= 2 ? 1 : score <= 3 ? 2 : score <= 4 ? 3 : 4;
  const map = [
    { label: "Very weak", color: "#d96a63" }, { label: "Weak", color: "#e39a5a" }, { label: "Fair", color: "#d4b35a" },
    { label: "Strong", color: "#7aa87a" }, { label: "Excellent", color: "#4f8a6a" },
  ] as const;
  return { score: level, ...map[level] };
}
function normalizeUrl(url: string): string {
  const u = url.trim(); if (!u) return ""; if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(u)) return u; return "https://" + u;
}
function displayHost(url: string): string { try { return domainFromUrl(url); } catch { return url; } }

const icons = {
  lock: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2.2"/><path d="M8 10V7a4 4 0 1 1 8 0v3"/></svg>`,
  unlock: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2.2"/><path d="M8 10V7a4 4 0 0 1 7.7-1.5"/></svg>`,
  search: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m16.5 16.5 3.5 3.5"/></svg>`,
  plus: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>`,
  key: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="8.5" cy="9.5" r="3.5"/><path d="M12 10h8v3h-2v2h-2v-2h-4"/></svg>`,
  copy: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="10" height="10" rx="2"/><path d="M7 15H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h7a2 2 0 0 1 2 2v1"/></svg>`,
  eye: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="2.7"/></svg>`,
  eyeOff: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18M10.7 6.3A11.5 11.5 0 0 1 12 6c6.5 0 10 6 10 6a16 16 0 0 1-3.8 4.4M9.5 9.6A2.7 2.7 0 0 0 12 14.7c.5 0 1-.1 1.4-.4M6.2 6.3C2.8 8.2 2 12 2 12s3.5 6 10 6c1.3 0 2.5-.2 3.6-.6"/></svg>`,
  edit: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20h4l10.2-10.2a1 1 0 0 0 0-1.4l-2.6-2.6a1 1 0 0 0-1.4 0L4 16v4Z"/><path d="m12.5 6.5 3 3"/></svg>`,
  trash: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 7h14M9 7V5h6v2M8 7l1 12h6l1-12"/></svg>`,
  close: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>`,
  settings: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 0 0-.1-1l2.1-1.6-1.8-3.1-2.4 1a7 7 0 0 0-1.7-1l-.3-2.6h-3.6l-.3 2.6a7 7 0 0 0-1.7 1l-2.4-1-1.8 3.1L5.1 11a7 7 0 0 0 0 2l-2.1 1.6 1.8 3.1 2.4-1c.5.4 1.1.8 1.7 1l.3 2.6h3.6l.3-2.6c.6-.2 1.2-.6 1.7-1l2.4 1 1.8-3.1L18.9 13c.1-.3.1-.7.1-1Z"/></svg>`,
  folder: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 7.5A1.5 1.5 0 0 1 4.5 6H9l2 2h8.5A1.5 1.5 0 0 1 21 9.5v8a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5v-10Z"/></svg>`,
  globe: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`,
  user: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 21a8 8 0 0 0-16 0"/><circle cx="12" cy="8" r="4"/></svg>`,
  note: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 4h9l3 3v13H6z"/><path d="M14 4v4h4M9 13h6M9 17h4"/></svg>`,
  spark: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l1.8 4.7L18.5 9.5l-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8L12 3Z"/><path d="M18.5 15l.9 2.1 2.1.9-2.1.9-.9 2.1-.9-2.1-2.1-.9 2.1-.9.9-2.1Z"/></svg>`,
  shield: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 20 6v5c0 5.25-3.4 8.74-8 10-4.6-1.26-8-4.75-8-10V6l8-3Z"/><path d="m9 12 2 2 4-5"/></svg>`,
  logout: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 21H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/></svg>`,
  refresh: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>`,
};
function icon(name: keyof typeof icons): string { return icons[name]; }

/* ─────────────────────────── Render ─────────────────────────── */
function render() {
  if (state.view === "loading") {
    app.innerHTML = `
      <div class="auth-shell">
        <div class="auth-card loading-card">
          <div class="brand-mark">${icon("shield")}</div>
          <h1>Atlante Vault</h1>
          <p class="muted">Loading your local vault…</p>
        </div>
      </div>`;
    return;
  }
  if (state.view === "setup" || state.view === "unlock") { renderAuth(); bindAuth(); return; }
  renderVault();
  bindVault();
  renderModal();
}

function renderAuth() {
  const isSetup = state.view === "setup";
  app.innerHTML = `
    <div class="auth-shell">
      <div class="auth-card">
        <div class="auth-header">
          <div class="brand-mark">${icon("shield")}</div>
          <div class="auth-eyebrow">Atlante Vault</div>
          <h1>${isSetup ? "Create your vault" : "Welcome back"}</h1>
          <p class="muted auth-sub">${isSetup
            ? "Choose a master password to protect your vault. This password is the only key — keep it safe, because it can't be recovered."
            : "Enter your master password to unlock your vault."}</p>
        </div>
        <form id="auth-form" class="auth-form" novalidate>
          <label class="field">
            <span class="field-label">Master password</span>
            <div class="input-wrap">
              <input id="auth-password" class="input has-trailing" type="password" autocomplete="${isSetup ? "new-password" : "current-password"}" placeholder="${isSetup ? "At least 8 characters" : "Enter your master password"}" autofocus />
              <button type="button" class="icon-btn input-action" id="auth-toggle" aria-label="Show password" title="Show password">${icon("eye")}</button>
            </div>
          </label>
          ${isSetup ? `
          <label class="field">
            <span class="field-label">Confirm master password</span>
            <div class="input-wrap"><input id="auth-confirm" class="input" type="password" autocomplete="new-password" placeholder="Type it again" /></div>
          </label>
          <div class="strength-block">
            <div class="strength-bar"><div class="strength-fill" id="strength-fill" style="width:0%"></div></div>
            <div class="strength-label faint" id="strength-label">Password strength</div>
          </div>` : ""}
          <div class="auth-error" id="auth-error" role="alert" aria-live="polite">${escapeHtml(state.authError)}</div>
          <button type="submit" class="btn btn-primary btn-full" id="auth-submit">${state.busy ? "Please wait…" : (isSetup ? "Create vault" : "Unlock vault")}</button>
        </form>
        <div class="auth-foot">
          <div class="trust-note">
            <span class="trust-icon">${icon("lock")}</span>
            <span>Local-only. Your data is encrypted on this device with Argon2id + XChaCha20-Poly1305.</span>
          </div>
        </div>
      </div>
      <div class="auth-meta">By Atlante Systems</div>
    </div>`;
}

function bindAuth() {
  const form = document.getElementById("auth-form") as HTMLFormElement;
  const pw = document.getElementById("auth-password") as HTMLInputElement;
  const confirm = document.getElementById("auth-confirm") as HTMLInputElement | null;
  const toggle = document.getElementById("auth-toggle") as HTMLButtonElement;
  const errorEl = document.getElementById("auth-error") as HTMLElement;

  toggle.addEventListener("click", () => {
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    if (confirm) confirm.type = show ? "text" : "password";
    toggle.innerHTML = show ? icon("eyeOff") : icon("eye");
    toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });

  if (confirm) {
    const fill = document.getElementById("strength-fill") as HTMLElement;
    const label = document.getElementById("strength-label") as HTMLElement;
    pw.addEventListener("input", () => {
      const s = passwordStrength(pw.value);
      fill.style.width = `${(s.score / 4) * 100}%`;
      fill.style.backgroundColor = s.color;
      label.textContent = pw.value ? `Password strength: ${s.label}` : "Password strength";
      label.style.color = pw.value ? s.color : "";
    });
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    state.authError = ""; errorEl.textContent = "";
    const password = pw.value;
    if (!password) { errorEl.textContent = "Please enter your master password."; return; }
    if (state.view === "setup") {
      if (password.length < 8) { errorEl.textContent = "Master password must be at least 8 characters."; return; }
      if (confirm && password !== confirm.value) { errorEl.textContent = "Passwords do not match."; return; }
      const submit = document.getElementById("auth-submit") as HTMLButtonElement;
      submit.disabled = true; submit.textContent = "Creating vault…";
      try {
        state.vault = await api.createVault(password);
        state.status = { exists: true, unlocked: true, path: state.status?.path || "" };
        state.view = "vault";
        toast("Vault created. You're all set.", "success");
        render();
      } catch (err) { errorEl.textContent = String(err); submit.disabled = false; submit.textContent = "Create vault"; }
    } else {
      const submit = document.getElementById("auth-submit") as HTMLButtonElement;
      submit.disabled = true; submit.textContent = "Unlocking…";
      try {
        state.vault = await api.unlockVault(password);
        state.status = { exists: true, unlocked: true, path: state.status?.path || "" };
        state.view = "vault";
        state.selectedEntryId = null;
        render();
      } catch (err) { errorEl.textContent = String(err); submit.disabled = false; submit.textContent = "Unlock vault"; }
    }
  });
}

function renderVault() {
  const v = state.vault!;
  const entries = entriesForCurrentView();
  const sel = currentEntry();
  const activeName = state.selectedCategoryId === "all"
    ? "All items"
    : state.selectedCategoryId === "uncategorized"
      ? "Uncategorized"
      : (categoryById(state.selectedCategoryId)?.name || "Category");

  app.innerHTML = `
    <div class="app-shell">
      <aside class="sidebar">
        <div class="sidebar-top">
          <div class="brand">
            <div class="brand-mark small">${icon("shield")}</div>
            <div class="brand-name">
              <span class="brand-title">Atlante Vault</span>
              <span class="brand-sub">Local & encrypted</span>
            </div>
          </div>
        </div>

        <nav class="nav-section" aria-label="Vault">
          <button class="nav-item ${state.selectedCategoryId === "all" ? "active" : ""}" data-nav="all">
            <span class="nav-icon">${icon("folder")}</span>
            <span class="nav-label">All items</span>
            <span class="nav-count">${countForCategory("all")}</span>
          </button>
          <button class="nav-item ${state.selectedCategoryId === "uncategorized" ? "active" : ""}" data-nav="uncategorized">
            <span class="nav-icon nav-icon-muted">${icon("note")}</span>
            <span class="nav-label">Uncategorized</span>
            <span class="nav-count">${countForCategory("uncategorized")}</span>
          </button>
        </nav>

        <div class="nav-section">
          <div class="section-head">
            <span class="section-title">Categories</span>
            <button class="icon-btn" id="btn-add-category" title="Add category" aria-label="Add category">${icon("plus")}</button>
          </div>
          <div class="category-list" id="category-list">
            ${v.categories.map((c) => `
              <button class="nav-item ${state.selectedCategoryId === c.id ? "active" : ""}" data-nav-cat="${escapeHtml(c.id)}">
                <span class="cat-dot" style="background:${escapeHtml(c.color)}"></span>
                <span class="nav-label">${escapeHtml(c.name)}</span>
                <span class="nav-count">${countForCategory(c.id)}</span>
              </button>
            `).join("")}
            ${v.categories.length === 0 ? `<div class="nav-empty">No categories yet.</div>` : ""}
          </div>
        </div>

        <div class="sidebar-spacer"></div>

        <div class="sidebar-footer">
          <button class="nav-item" id="btn-open-generator">
            <span class="nav-icon">${icon("spark")}</span>
            <span class="nav-label">Password generator</span>
          </button>
          <button class="nav-item" id="btn-open-settings">
            <span class="nav-icon">${icon("settings")}</span>
            <span class="nav-label">Settings</span>
          </button>
          <button class="nav-item" id="btn-lock">
            <span class="nav-icon">${icon("logout")}</span>
            <span class="nav-label">Lock vault</span>
          </button>
        </div>
      </aside>

      <main class="main">
        <header class="topbar">
          <div class="topbar-left">
            <div class="page-title-wrap">
              <h2 class="page-title">${escapeHtml(activeName)}</h2>
              <span class="page-count">${entries.length} ${entries.length === 1 ? "item" : "items"}</span>
            </div>
          </div>
          <div class="topbar-right">
            <div class="search-wrap">
              <span class="search-icon">${icon("search")}</span>
              <input id="search-input" class="search-input" type="search" placeholder="Search logins..." value="${escapeHtml(state.search)}" />
            </div>
            <button class="btn btn-primary" id="btn-new-entry">${icon("plus")} <span>New login</span></button>
          </div>
        </header>

        <div class="content-split">
          <section class="list-pane" aria-label="Saved logins">
            ${entries.length === 0 ? `
              <div class="empty-list">
                <div class="empty-icon">${icon(state.search ? "search" : "key")}</div>
                <div class="empty-title">${state.search ? "No matches" : "No logins here yet"}</div>
                <div class="empty-text muted">${state.search ? "Try a different search term." : "Add your first login to keep it safe and easy to find."}</div>
                ${!state.search ? `<button class="btn btn-secondary" id="btn-empty-add">Add a login</button>` : ""}
              </div>
            ` : `
              <div class="entry-list" id="entry-list">
                ${entries.map((e) => renderEntryRow(e, sel?.id === e.id)).join("")}
              </div>
            `}
          </section>

          <section class="detail-pane" aria-label="Login details">
            ${sel ? renderDetail(sel) : `
              <div class="empty-detail">
                <div class="empty-icon large">${icon("shield")}</div>
                <div class="empty-title">Your vault, at a glance</div>
                <div class="empty-text muted">Select a login to view its details, or create a new one. Everything stays encrypted on this device.</div>
              </div>
            `}
          </section>
        </div>
      </main>
    </div>
  `;
}

function renderEntryRow(e: VaultEntry, active: boolean): string {
  const cat = categoryById(e.categoryId);
  const subtitle = e.username || displayHost(e.url) || "No username";
  return `
    <button class="entry-row ${active ? "active" : ""}" data-entry-id="${escapeHtml(e.id)}">
      <div class="entry-avatar" style="background:${escapeHtml(cat?.color || "#8AA7A1")}22; color:${escapeHtml(cat?.color || "#5f7f79")}; border-color:${escapeHtml(cat?.color || "#8AA7A1")}44">
        <span>${escapeHtml(faviconLetter(e.title))}</span>
      </div>
      <div class="entry-row-body">
        <div class="entry-row-top">
          <span class="entry-title">${escapeHtml(e.title || "Untitled")}</span>
        </div>
        <div class="entry-sub">${escapeHtml(subtitle)}</div>
      </div>
      <div class="entry-row-meta">
        ${cat ? `<span class="pill" style="--pill:${escapeHtml(cat.color)}">${escapeHtml(cat.name)}</span>` : `<span class="pill pill-muted">Uncategorized</span>`}
      </div>
    </button>`;
}

function renderDetail(e: VaultEntry): string {
  const cat = categoryById(e.categoryId);
  const masked = "•".repeat(Math.min(Math.max(e.password.length, 10), 16));
  const pw = state.revealPassword ? escapeHtml(e.password) : masked;
  const safeUrl = e.url ? escapeHtml(normalizeUrl(e.url)) : "";
  return `
    <div class="detail-card">
      <div class="detail-header">
        <div class="detail-identity">
          <div class="detail-avatar" style="background:${escapeHtml(cat?.color || "#8AA7A1")}22; color:${escapeHtml(cat?.color || "#5f7f79")}; border-color:${escapeHtml(cat?.color || "#8AA7A1")}44">
            <span>${escapeHtml(faviconLetter(e.title))}</span>
          </div>
          <div class="detail-heading">
            <div class="detail-title-row">
              <h2 class="detail-title">${escapeHtml(e.title || "Untitled")}</h2>
            </div>
            <div class="detail-meta">
              ${cat ? `<span class="pill" style="--pill:${escapeHtml(cat.color)}">${escapeHtml(cat.name)}</span>` : `<span class="pill pill-muted">Uncategorized</span>`}
              ${e.url ? `<span class="detail-host muted">${escapeHtml(displayHost(e.url))}</span>` : ""}
            </div>
          </div>
        </div>
        <div class="detail-actions">
          <button class="btn btn-secondary btn-sm" id="btn-edit-entry">${icon("edit")}<span>Edit</span></button>
          <button class="btn btn-danger btn-sm" id="btn-delete-entry">${icon("trash")}<span>Delete</span></button>
        </div>
      </div>

      <div class="detail-fields">
        <div class="detail-field">
          <div class="detail-field-label">Username</div>
          <div class="detail-field-row">
            <div class="detail-field-value">${e.username ? escapeHtml(e.username) : '<span class="faint">—</span>'}</div>
            <div class="detail-field-actions">
              <button class="icon-btn" data-copy="username" title="Copy username" aria-label="Copy username" ${!e.username ? "disabled" : ""}>${icon("copy")}</button>
            </div>
          </div>
        </div>

        <div class="detail-field">
          <div class="detail-field-label">Password</div>
          <div class="detail-field-row">
            <div class="detail-field-value mono ${state.revealPassword ? "" : "masked"}" id="detail-password">${pw}</div>
            <div class="detail-field-actions">
              <button class="icon-btn" id="btn-toggle-reveal" title="${state.revealPassword ? "Hide password" : "Show password"}" aria-label="${state.revealPassword ? "Hide password" : "Show password"}">${state.revealPassword ? icon("eyeOff") : icon("eye")}</button>
              <button class="icon-btn" data-copy="password" title="Copy password" aria-label="Copy password" ${!e.password ? "disabled" : ""}>${icon("copy")}</button>
            </div>
          </div>
        </div>

        <div class="detail-field">
          <div class="detail-field-label">Website</div>
          <div class="detail-field-row">
            <div class="detail-field-value">${e.url ? `<span class="detail-url-text" title="${safeUrl}">${escapeHtml(e.url)}</span>` : '<span class="faint">—</span>'}</div>
            <div class="detail-field-actions">
              <button class="icon-btn" data-copy="url" title="Copy website" aria-label="Copy website" ${!e.url ? "disabled" : ""}>${icon("copy")}</button>
            </div>
          </div>
        </div>

        <div class="detail-field detail-field-notes">
          <div class="detail-field-label">Notes</div>
          <div class="detail-notes">${e.notes ? escapeHtml(e.notes) : '<span class="faint">No notes.</span>'}</div>
        </div>
      </div>

      <div class="detail-footer muted">
        <span>Created ${escapeHtml(formatDate(e.createdAt))}</span>
        <span class="dot-sep">•</span>
        <span>Updated ${escapeHtml(formatDate(e.updatedAt))}</span>
      </div>
    </div>`;
}

function bindVault() {
  // Navigation
  document.querySelectorAll<HTMLElement>("[data-nav]").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedCategoryId = el.getAttribute("data-nav")!;
      state.selectedEntryId = null;
      state.revealPassword = false;
      render();
    });
  });
  document.querySelectorAll<HTMLElement>("[data-nav-cat]").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedCategoryId = el.getAttribute("data-nav-cat")!;
      state.selectedEntryId = null;
      state.revealPassword = false;
      render();
    });
  });

  document.getElementById("btn-add-category")?.addEventListener("click", () => {
    state.modal = { kind: "category", mode: "create" };
    render();
  });

  // Category context actions via right-click / double? Keep simple: add small edit on active? 
  // We'll add edit/delete buttons in settings-like area. But easier: clicking a category selects it; add manage buttons in a tiny row.
  // Instead, add a "Manage categories" affordance: when a category is selected, show edit/delete in topbar area? 
  // Simpler: double-click category to edit. Also add context menu via button.
  document.querySelectorAll<HTMLElement>("[data-nav-cat]").forEach((el) => {
    el.addEventListener("dblclick", (e) => {
      e.preventDefault();
      const id = el.getAttribute("data-nav-cat")!;
      const cat = categoryById(id);
      if (cat) { state.modal = { kind: "category", mode: "edit", category: cat }; render(); }
    });
    el.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      const id = el.getAttribute("data-nav-cat")!;
      const cat = categoryById(id);
      if (cat) { state.modal = { kind: "category", mode: "edit", category: cat }; render(); }
    });
  });

  // Search
  const search = document.getElementById("search-input") as HTMLInputElement | null;
  if (search) {
    search.addEventListener("input", () => {
      state.search = search.value;
      // Re-render list/detail but keep focus in search.
      const activeId = state.selectedEntryId;
      renderVault();
      bindVault();
      renderModal();
      const s2 = document.getElementById("search-input") as HTMLInputElement | null;
      if (s2) { s2.focus(); s2.setSelectionRange(s2.value.length, s2.value.length); }
      // If selected entry no longer visible, keep it selected but it's fine.
      if (activeId && !currentEntry()) { state.selectedEntryId = null; }
    });
  }

  // New entry
  const openNew = () => { state.modal = { kind: "entry", mode: "create" }; render(); };
  document.getElementById("btn-new-entry")?.addEventListener("click", openNew);
  document.getElementById("btn-empty-add")?.addEventListener("click", openNew);

  // Entry selection
  document.querySelectorAll<HTMLElement>("[data-entry-id]").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedEntryId = el.getAttribute("data-entry-id");
      state.revealPassword = false;
      render();
    });
  });

  // Detail actions
  document.getElementById("btn-edit-entry")?.addEventListener("click", () => {
    const e = currentEntry(); if (!e) return;
    state.modal = { kind: "entry", mode: "edit", entryId: e.id };
    render();
  });
  document.getElementById("btn-delete-entry")?.addEventListener("click", () => {
    const e = currentEntry(); if (!e) return;
    state.modal = { kind: "delete-entry", entry: e };
    render();
  });
  document.getElementById("btn-toggle-reveal")?.addEventListener("click", () => {
    state.revealPassword = !state.revealPassword;
    render();
  });

  // Copy buttons
  document.querySelectorAll<HTMLElement>("[data-copy]").forEach((el) => {
    el.addEventListener("click", async () => {
      const entry = currentEntry(); if (!entry) return;
      const field = el.getAttribute("data-copy");
      if (field === "username") await copyText(entry.username, "Username");
      if (field === "password") await copyText(entry.password, "Password");
      if (field === "url") await copyText(entry.url, "Website");
    });
  });

  // Footer actions
  document.getElementById("btn-open-generator")?.addEventListener("click", async () => {
    state.modal = { kind: "generator" };
    await refreshGeneratedPassword();
    render();
  });
  document.getElementById("btn-open-settings")?.addEventListener("click", () => {
    state.modal = { kind: "settings" }; render();
  });
  document.getElementById("btn-lock")?.addEventListener("click", async () => {
    try {
      await api.lockVault();
      state.vault = null;
      state.selectedEntryId = null;
      state.search = "";
      state.revealPassword = false;
      state.modal = null;
      state.view = "unlock";
      state.authError = "";
      render();
    } catch (err) {
      toast(String(err), "error");
    }
  });
}

async function refreshGeneratedPassword() {
  try {
    state.genResult = await api.generatePassword(state.genOptions);
  } catch (err) {
    toast(String(err), "error");
  }
}

async function persistVault(vault: VaultData): Promise<boolean> {
  try {
    await api.saveVault(vault);
    return true;
  } catch (err) {
    toast(String(err), "error");
    return false;
  }
}

async function upsertEntryFromModal(mode: "create" | "edit", entryId?: string) {
  const title = (document.getElementById("f-title") as HTMLInputElement).value.trim();
  const username = (document.getElementById("f-username") as HTMLInputElement).value;
  const password = (document.getElementById("f-password") as HTMLInputElement).value;
  const url = (document.getElementById("f-url") as HTMLInputElement).value.trim();
  const notes = (document.getElementById("f-notes") as HTMLTextAreaElement).value;
  const categoryId = (document.getElementById("f-category") as HTMLSelectElement).value;
  const err = document.getElementById("entry-form-error") as HTMLElement;
  if (!title) { err.textContent = "A title is required (for example: \"Gmail\", \"Bank\", \"GitHub\")."; return; }
  if (!state.vault) return;

  const saveBtn = document.getElementById("btn-save-entry") as HTMLButtonElement | null;
  if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = "Saving..."; }

  const now = nowIso();
  const next: VaultData = structuredClone(state.vault);
  if (mode === "create") {
    const entry: VaultEntry = { id: uid(), title, username, password, url, notes, categoryId, createdAt: now, updatedAt: now };
    next.entries.push(entry);
    const ok = await persistVault(next);
    if (!ok) { if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = "Save login"; } return; }
    state.vault = next;
    state.selectedEntryId = entry.id;
    state.modal = null;
    state.revealPassword = false;
    toast("Login saved.", "success");
    render();
  } else {
    const e = next.entries.find((x) => x.id === entryId);
    if (!e) { if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = "Save changes"; } return; }
    e.title = title; e.username = username; e.password = password; e.url = url; e.notes = notes; e.categoryId = categoryId; e.updatedAt = now;
    const ok = await persistVault(next);
    if (!ok) { if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = "Save changes"; } return; }
    state.vault = next;
    state.selectedEntryId = e.id;
    state.modal = null;
    state.revealPassword = false;
    toast("Changes saved.", "success");
    render();
  }
}

async function deleteEntry(entryId: string) {
  if (!state.vault) return;
  const btn = document.getElementById("btn-confirm-delete-entry") as HTMLButtonElement | null;
  if (btn) { btn.disabled = true; btn.textContent = "Deleting..."; }
  const next: VaultData = structuredClone(state.vault);
  next.entries = next.entries.filter((e) => e.id !== entryId);
  const ok = await persistVault(next);
  if (!ok) { if (btn) { btn.disabled = false; btn.textContent = "Delete login"; } return; }
  state.vault = next;
  if (state.selectedEntryId === entryId) state.selectedEntryId = null;
  state.modal = null;
  toast("Login deleted.", "success");
  render();
}

async function upsertCategoryFromModal(mode: "create" | "edit", existing?: Category) {
  const name = (document.getElementById("c-name") as HTMLInputElement).value.trim();
  const color = (document.getElementById("c-color") as HTMLInputElement).value;
  const err = document.getElementById("cat-form-error") as HTMLElement;
  if (!name) { err.textContent = "Category name is required."; return; }
  if (!state.vault) return;

  const btn = document.getElementById("btn-save-category") as HTMLButtonElement | null;
  if (btn) { btn.disabled = true; btn.textContent = "Saving..."; }

  const next: VaultData = structuredClone(state.vault);
  if (mode === "create") {
    const cat: Category = { id: uid(), name, color, icon: "folder" };
    next.categories.push(cat);
  } else if (existing) {
    const c = next.categories.find((x) => x.id === existing.id);
    if (!c) { if (btn) { btn.disabled = false; btn.textContent = "Save changes"; } return; }
    c.name = name; c.color = color;
  }
  const ok = await persistVault(next);
  if (!ok) { if (btn) { btn.disabled = false; btn.textContent = mode === "create" ? "Create category" : "Save changes"; } return; }
  state.vault = next;
  state.modal = null;
  toast(mode === "create" ? "Category created." : "Category updated.", "success");
  render();
}

async function deleteCategory(cat: Category) {
  if (!state.vault) return;
  const btn = document.getElementById("btn-confirm-delete-category") as HTMLButtonElement | null;
  if (btn) { btn.disabled = true; btn.textContent = "Deleting..."; }
  const next: VaultData = structuredClone(state.vault);
  // Move entries to uncategorized.
  next.entries.forEach((e) => { if (e.categoryId === cat.id) e.categoryId = ""; });
  next.categories = next.categories.filter((c) => c.id !== cat.id);
  const ok = await persistVault(next);
  if (!ok) { if (btn) { btn.disabled = false; btn.textContent = "Delete category"; } return; }
  state.vault = next;
  if (state.selectedCategoryId === cat.id) state.selectedCategoryId = "all";
  state.modal = null;
  toast("Category deleted. Its logins were moved to Uncategorized.", "success");
  render();
}

function renderModal() {
  const existing = document.querySelector(".modal-overlay");
  if (existing) existing.remove();
  if (!state.modal) return;
  const m = state.modal;
  let content = "";
  let width = "modal-md";

  if (m.kind === "entry") {
    const editing = m.mode === "edit" ? state.vault?.entries.find((e) => e.id === m.entryId) : undefined;
    const e = editing || { title: "", username: "", password: "", url: "", notes: "", categoryId: state.selectedCategoryId !== "all" && state.selectedCategoryId !== "uncategorized" ? state.selectedCategoryId : "" };
    width = "modal-lg";
    content = `
      <div class="modal-header">
        <div>
          <h3 class="modal-title">${m.mode === "create" ? "Add a login" : "Edit login"}</h3>
          <p class="modal-sub muted">${m.mode === "create" ? "Save a password and its details in your vault." : "Update the details for this login."}</p>
        </div>
        <button class="icon-btn" data-modal-close aria-label="Close">${icon("close")}</button>
      </div>
      <div class="modal-body">
        <div class="form-grid">
          <label class="field field-span-2">
            <span class="field-label">Title <span class="req">*</span></span>
            <input id="f-title" class="input" type="text" placeholder="e.g. Gmail, GitHub, Bank" value="${escapeHtml(e.title)}" />
          </label>
          <label class="field">
            <span class="field-label">Username / email</span>
            <input id="f-username" class="input" type="text" placeholder="name@example.com" value="${escapeHtml(e.username)}" autocomplete="off" />
          </label>
          <label class="field">
            <span class="field-label">Category</span>
            <select id="f-category" class="input">
              <option value="" ${!e.categoryId ? "selected" : ""}>Uncategorized</option>
              ${(state.vault?.categories || []).map((c) => `<option value="${escapeHtml(c.id)}" ${e.categoryId === c.id ? "selected" : ""}>${escapeHtml(c.name)}</option>`).join("")}
            </select>
          </label>
          <label class="field field-span-2">
            <span class="field-label">Password</span>
            <div class="input-with-btn">
              <div class="input-wrap" style="flex:1">
                <input id="f-password" class="input has-trailing mono" type="password" placeholder="Enter or generate a password" value="${escapeHtml(e.password)}" autocomplete="off" />
                <button type="button" class="icon-btn input-action" id="f-toggle-pw" aria-label="Show password" title="Show password">${icon("eye")}</button>
              </div>
              <button type="button" class="btn btn-secondary" id="f-generate" title="Generate a password">${icon("spark")}<span>Generate</span></button>
            </div>
            <div class="strength-block compact" id="f-strength-block">
              <div class="strength-bar"><div class="strength-fill" id="f-strength-fill" style="width:0%"></div></div>
              <div class="strength-label faint" id="f-strength-label">Password strength</div>
            </div>
          </label>
          <label class="field field-span-2">
            <span class="field-label">Website</span>
            <input id="f-url" class="input" type="text" placeholder="https://example.com" value="${escapeHtml(e.url)}" />
          </label>
          <label class="field field-span-2">
            <span class="field-label">Notes</span>
            <textarea id="f-notes" class="input" rows="3" placeholder="Optional notes (recovery codes, security questions, etc.)">${escapeHtml(e.notes)}</textarea>
          </label>
        </div>
        <div class="form-error" id="entry-form-error" role="alert"></div>
      </div>
      <div class="modal-footer">
        <button class="btn btn-ghost" data-modal-close>Cancel</button>
        <button class="btn btn-primary" id="btn-save-entry">${m.mode === "create" ? "Save login" : "Save changes"}</button>
      </div>`;
  } else if (m.kind === "category") {
    const c = m.mode === "edit" ? m.category : undefined;
    content = `
      <div class="modal-header">
        <div>
          <h3 class="modal-title">${m.mode === "create" ? "New category" : "Edit category"}</h3>
          <p class="modal-sub muted">Categories help you organize your logins.</p>
        </div>
        <button class="icon-btn" data-modal-close aria-label="Close">${icon("close")}</button>
      </div>
      <div class="modal-body">
        <div class="form-grid">
          <label class="field field-span-2">
            <span class="field-label">Name <span class="req">*</span></span>
            <input id="c-name" class="input" type="text" placeholder="e.g. Personal, Finance, Work" value="${escapeHtml(c?.name || "")}" />
          </label>
          <label class="field">
            <span class="field-label">Color</span>
            <div class="color-row">
              <input id="c-color" class="color-input" type="color" value="${escapeHtml(c?.color || "#5B8DEF")}" />
              <span class="muted" id="c-color-label">${escapeHtml(c?.color || "#5B8DEF")}</span>
            </div>
          </label>
        </div>
        <div class="form-error" id="cat-form-error" role="alert"></div>
        ${m.mode === "edit" && c ? `
          <div class="danger-zone">
            <div>
              <div class="danger-zone-title">Delete this category</div>
              <div class="muted" style="font-size:13px">Logins in this category will be moved to Uncategorized.</div>
            </div>
            <button class="btn btn-danger btn-sm" id="btn-delete-category">Delete</button>
          </div>
        ` : ""}
      </div>
      <div class="modal-footer">
        <button class="btn btn-ghost" data-modal-close>Cancel</button>
        <button class="btn btn-primary" id="btn-save-category">${m.mode === "create" ? "Create category" : "Save changes"}</button>
      </div>`;
  } else if (m.kind === "delete-entry") {
    content = `
      <div class="modal-header">
        <div>
          <h3 class="modal-title">Delete login</h3>
          <p class="modal-sub muted">This action cannot be undone.</p>
        </div>
        <button class="icon-btn" data-modal-close aria-label="Close">${icon("close")}</button>
      </div>
      <div class="modal-body">
        <p>Are you sure you want to delete <strong>${escapeHtml(m.entry.title || "this login")}</strong>? The password and all its details will be removed from your vault.</p>
      </div>
      <div class="modal-footer">
        <button class="btn btn-ghost" data-modal-close>Cancel</button>
        <button class="btn btn-danger" id="btn-confirm-delete-entry">Delete login</button>
      </div>`;
  } else if (m.kind === "delete-category") {
    content = `
      <div class="modal-header">
        <div>
          <h3 class="modal-title">Delete category</h3>
          <p class="modal-sub muted">Logins in this category will not be deleted.</p>
        </div>
        <button class="icon-btn" data-modal-close aria-label="Close">${icon("close")}</button>
      </div>
      <div class="modal-body">
        <p>Delete the category <strong>${escapeHtml(m.category.name)}</strong>? Its logins will be moved to <em>Uncategorized</em>.</p>
      </div>
      <div class="modal-footer">
        <button class="btn btn-ghost" data-modal-close>Cancel</button>
        <button class="btn btn-danger" id="btn-confirm-delete-category">Delete category</button>
      </div>`;
  } else if (m.kind === "settings") {
    const v = state.vault!;
    content = `
      <div class="modal-header">
        <div>
          <h3 class="modal-title">Settings</h3>
          <p class="modal-sub muted">Manage your local vault.</p>
        </div>
        <button class="icon-btn" data-modal-close aria-label="Close">${icon("close")}</button>
      </div>
      <div class="modal-body">
        <div class="settings-group">
          <div class="settings-row">
            <div>
              <div class="settings-label">Vault storage</div>
              <div class="muted settings-value mono">${escapeHtml(state.status?.path || "Local app data")}</div>
            </div>
          </div>
          <div class="settings-row">
            <div>
              <div class="settings-label">Encryption</div>
              <div class="muted settings-value">Argon2id (key derivation) + XChaCha20-Poly1305 (authenticated encryption). Your vault is encrypted on this device.</div>
            </div>
          </div>
          <div class="settings-row">
            <div>
              <div class="settings-label">Items</div>
              <div class="muted settings-value">${v.entries.length} logins · ${v.categories.length} categories</div>
            </div>
          </div>
          <div class="settings-row">
            <div>
              <div class="settings-label">Appearance</div>
              <div class="muted settings-value">Choose a light or dark theme, or match your system.</div>
            </div>
            <div class="theme-options" role="group" aria-label="Theme">
              <button class="theme-option${state.theme === "light" ? " active" : ""}" data-theme-choice="light" aria-pressed="${state.theme === "light"}">Light</button>
              <button class="theme-option${state.theme === "dark" ? " active" : ""}" data-theme-choice="dark" aria-pressed="${state.theme === "dark"}">Dark</button>
              <button class="theme-option${state.theme === "system" ? " active" : ""}" data-theme-choice="system" aria-pressed="${state.theme === "system"}">System</button>
            </div>
          </div>
          <div class="settings-row">
            <div>
              <div class="settings-label">Master password</div>
              <div class="muted settings-value">Change the password used to unlock this vault.</div>
            </div>
            <button class="btn btn-secondary btn-sm" id="btn-open-change-password">Change password</button>
          </div>
        </div>
        <div class="settings-note">
          <span class="trust-icon">${icon("shield")}</span>
          <div>
            <div class="settings-label">Local-first by design</div>
            <div class="muted settings-value">Atlante Vault works offline and does not sync to the cloud. Keep backups of your device and remember your master password — it cannot be recovered.</div>
          </div>
        </div>
      </div>
      <div class="modal-footer">
        <button class="btn btn-primary" data-modal-close>Done</button>
      </div>`;
  } else if (m.kind === "change-password") {
    content = `
      <div class="modal-header">
        <div>
          <h3 class="modal-title">Change master password</h3>
          <p class="modal-sub muted">This re-encrypts your vault with a new password.</p>
        </div>
        <button class="icon-btn" data-modal-close aria-label="Close">${icon("close")}</button>
      </div>
      <div class="modal-body">
        <div class="form-grid">
          <label class="field field-span-2">
            <span class="field-label">Current password</span>
            <input id="cp-current" class="input" type="password" autocomplete="current-password" />
          </label>
          <label class="field field-span-2">
            <span class="field-label">New password</span>
            <input id="cp-new" class="input" type="password" autocomplete="new-password" placeholder="At least 8 characters" />
          </label>
          <label class="field field-span-2">
            <span class="field-label">Confirm new password</span>
            <input id="cp-confirm" class="input" type="password" autocomplete="new-password" />
          </label>
        </div>
        <div class="form-error" id="cp-error" role="alert"></div>
      </div>
      <div class="modal-footer">
        <button class="btn btn-ghost" data-modal-close>Cancel</button>
        <button class="btn btn-primary" id="btn-save-password-change">Update password</button>
      </div>`;
  } else if (m.kind === "generator") {
    const o = state.genOptions;
    const s = passwordStrength(state.genResult);
    content = `
      <div class="modal-header">
        <div>
          <h3 class="modal-title">Password generator</h3>
          <p class="modal-sub muted">Create a strong password. Everything happens locally on your device.</p>
        </div>
        <button class="icon-btn" data-modal-close aria-label="Close">${icon("close")}</button>
      </div>
      <div class="modal-body">
        <div class="generator-box">
          <div class="generator-output-wrap">
            <div class="generator-output mono" id="gen-output">${escapeHtml(state.genResult || "")}</div>
            <div class="generator-output-actions">
              <button class="icon-btn" id="btn-gen-refresh" title="Generate another" aria-label="Generate another">${icon("refresh")}</button>
              <button class="icon-btn" id="btn-gen-copy" title="Copy password" aria-label="Copy password">${icon("copy")}</button>
            </div>
          </div>
          <div class="strength-block compact">
            <div class="strength-bar"><div class="strength-fill" id="gen-strength-fill" style="width:${(s.score/4)*100}%; background:${s.color}"></div></div>
            <div class="strength-label faint" id="gen-strength-label" style="color:${state.genResult ? s.color : ""}">${state.genResult ? `Strength: ${s.label}` : "Password strength"}</div>
          </div>
        </div>

        <div class="generator-controls">
          <div class="field">
            <div class="range-head">
              <span class="field-label">Length</span>
              <span class="range-value" id="gen-length-label">${o.length}</span>
            </div>
            <input id="gen-length" class="range" type="range" min="8" max="64" value="${o.length}" />
          </div>
          <div class="checks-grid">
            <label class="check"><input type="checkbox" id="gen-upper" ${o.uppercase ? "checked" : ""} /><span>Uppercase (A-Z)</span></label>
            <label class="check"><input type="checkbox" id="gen-lower" ${o.lowercase ? "checked" : ""} /><span>Lowercase (a-z)</span></label>
            <label class="check"><input type="checkbox" id="gen-numbers" ${o.numbers ? "checked" : ""} /><span>Numbers (0-9)</span></label>
            <label class="check"><input type="checkbox" id="gen-symbols" ${o.symbols ? "checked" : ""} /><span>Symbols (!@#…)</span></label>
          </div>
          <div class="form-error" id="gen-error" role="alert"></div>
        </div>
      </div>
      <div class="modal-footer">
        <button class="btn btn-ghost" data-modal-close>Close</button>
        <button class="btn btn-primary" id="btn-gen-copy-primary">${icon("copy")}<span>Copy password</span></button>
      </div>`;
  }

  const overlay = document.createElement("div");
  overlay.className = "modal-overlay";
  overlay.innerHTML = `<div class="modal ${width}" role="dialog" aria-modal="true">${content}</div>`;
  overlay.addEventListener("click", (e) => {
    if (e.target === overlay) { state.modal = null; renderModal(); }
  });
  document.body.appendChild(overlay);
  bindModal();
}

function bindModal() {
  document.querySelectorAll<HTMLElement>("[data-modal-close]").forEach((el) => {
    el.addEventListener("click", () => { state.modal = null; renderModal(); });
  });
  const m = state.modal;
  if (!m) return;

  if (m.kind === "entry") {
    const pw = document.getElementById("f-password") as HTMLInputElement;
    const toggle = document.getElementById("f-toggle-pw") as HTMLButtonElement;
    const fill = document.getElementById("f-strength-fill") as HTMLElement;
    const label = document.getElementById("f-strength-label") as HTMLElement;
    const updateStrength = () => {
      const s = passwordStrength(pw.value);
      fill.style.width = `${(s.score / 4) * 100}%`;
      fill.style.backgroundColor = s.color;
      label.textContent = pw.value ? `Password strength: ${s.label}` : "Password strength";
      label.style.color = pw.value ? s.color : "";
    };
    updateStrength();
    pw.addEventListener("input", updateStrength);
    toggle.addEventListener("click", () => {
      const show = pw.type === "password";
      pw.type = show ? "text" : "password";
      toggle.innerHTML = show ? icon("eyeOff") : icon("eye");
    });
    document.getElementById("f-generate")?.addEventListener("click", async () => {
      try {
        const generated = await api.generatePassword(state.genOptions);
        pw.value = generated;
        pw.type = "text";
        toggle.innerHTML = icon("eyeOff");
        updateStrength();
      } catch (err) { toast(String(err), "error"); }
    });
    document.getElementById("btn-save-entry")?.addEventListener("click", () => upsertEntryFromModal(m.mode, m.entryId));
    (document.getElementById("f-title") as HTMLInputElement)?.focus();
  }

  if (m.kind === "category") {
    const color = document.getElementById("c-color") as HTMLInputElement;
    const colorLabel = document.getElementById("c-color-label") as HTMLElement;
    color?.addEventListener("input", () => { colorLabel.textContent = color.value; });
    document.getElementById("btn-save-category")?.addEventListener("click", () => upsertCategoryFromModal(m.mode, m.category));
    document.getElementById("btn-delete-category")?.addEventListener("click", () => {
      if (m.mode === "edit" && m.category) { state.modal = { kind: "delete-category", category: m.category }; renderModal(); render(); /* keep vault behind */ render(); }
    });
    (document.getElementById("c-name") as HTMLInputElement)?.focus();
  }

  if (m.kind === "delete-entry") {
    document.getElementById("btn-confirm-delete-entry")?.addEventListener("click", () => deleteEntry(m.entry.id));
  }
  if (m.kind === "delete-category") {
    document.getElementById("btn-confirm-delete-category")?.addEventListener("click", () => deleteCategory(m.category));
  }

  if (m.kind === "settings") {
    document.getElementById("btn-open-change-password")?.addEventListener("click", () => {
      state.modal = { kind: "change-password" }; render();
    });
    document.querySelectorAll<HTMLElement>("[data-theme-choice]").forEach((el) => {
      el.addEventListener("click", () => {
        const choice = el.dataset.themeChoice as ThemePref;
        state.theme = choice;
        localStorage.setItem(THEME_KEY, choice);
        applyTheme(choice);
        render();
      });
    });
  }

  if (m.kind === "change-password") {
    document.getElementById("btn-save-password-change")?.addEventListener("click", async () => {
      const current = (document.getElementById("cp-current") as HTMLInputElement).value;
      const next = (document.getElementById("cp-new") as HTMLInputElement).value;
      const confirm = (document.getElementById("cp-confirm") as HTMLInputElement).value;
      const err = document.getElementById("cp-error") as HTMLElement;
      err.textContent = "";
      if (!current || !next) { err.textContent = "Please fill in all fields."; return; }
      if (next.length < 8) { err.textContent = "New password must be at least 8 characters."; return; }
      if (next !== confirm) { err.textContent = "New passwords do not match."; return; }
      const btn = document.getElementById("btn-save-password-change") as HTMLButtonElement;
      btn.disabled = true; btn.textContent = "Updating…";
      try {
        await api.changeMasterPassword(current, next);
        state.modal = null;
        toast("Master password updated.", "success");
        render();
      } catch (e) { err.textContent = String(e); btn.disabled = false; btn.textContent = "Update password"; }
    });
  }

  if (m.kind === "generator") {
    const syncOptions = async () => {
      state.genOptions.length = Number((document.getElementById("gen-length") as HTMLInputElement).value);
      state.genOptions.uppercase = (document.getElementById("gen-upper") as HTMLInputElement).checked;
      state.genOptions.lowercase = (document.getElementById("gen-lower") as HTMLInputElement).checked;
      state.genOptions.numbers = (document.getElementById("gen-numbers") as HTMLInputElement).checked;
      state.genOptions.symbols = (document.getElementById("gen-symbols") as HTMLInputElement).checked;
      (document.getElementById("gen-length-label") as HTMLElement).textContent = String(state.genOptions.length);
      const err = document.getElementById("gen-error") as HTMLElement;
      err.textContent = "";
      if (!state.genOptions.uppercase && !state.genOptions.lowercase && !state.genOptions.numbers && !state.genOptions.symbols) {
        err.textContent = "Select at least one character type.";
        return;
      }
      try {
        state.genResult = await api.generatePassword(state.genOptions);
        const out = document.getElementById("gen-output") as HTMLElement;
        out.textContent = state.genResult;
        const s = passwordStrength(state.genResult);
        const fill = document.getElementById("gen-strength-fill") as HTMLElement;
        const label = document.getElementById("gen-strength-label") as HTMLElement;
        fill.style.width = `${(s.score/4)*100}%`; fill.style.backgroundColor = s.color;
        label.textContent = `Strength: ${s.label}`; label.style.color = s.color;
      } catch (e) { err.textContent = String(e); }
    };
    ["gen-length","gen-upper","gen-lower","gen-numbers","gen-symbols"].forEach((id) => {
      document.getElementById(id)?.addEventListener("input", syncOptions);
      document.getElementById(id)?.addEventListener("change", syncOptions);
    });
    document.getElementById("btn-gen-refresh")?.addEventListener("click", syncOptions);
    const doCopy = async () => { if (state.genResult) await copyText(state.genResult, "Password"); };
    document.getElementById("btn-gen-copy")?.addEventListener("click", doCopy);
    document.getElementById("btn-gen-copy-primary")?.addEventListener("click", doCopy);
  }
}

// Global escape handler
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && state.modal) { state.modal = null; renderModal(); }
});

/* ─────────────────────────── Boot ─────────────────────────── */
async function boot() {
  render();
  try {
    const status = await api.vaultStatus();
    state.status = status;
    if (!status.exists) {
      state.view = "setup";
    } else if (!status.unlocked) {
      state.view = "unlock";
    } else {
      state.vault = await api.getVault();
      state.view = "vault";
    }
  } catch (err) {
    // If running in plain browser (no Tauri), show a helpful message.
    console.error(err);
    app.innerHTML = `
      <div class="auth-shell">
        <div class="auth-card">
          <div class="brand-mark">${icon("shield")}</div>
          <div class="auth-eyebrow">Atlante Vault</div>
          <h1>Unable to start</h1>
          <p class="muted auth-sub">The secure vault backend is not available. This app is meant to run as a desktop app (Tauri).</p>
          <div class="auth-error" style="display:block">${escapeHtml(String(err))}</div>
          <p class="muted" style="font-size:13px;margin-top:16px">If you're developing, start it with <span class="mono">npm run tauri dev</span>.</p>
        </div>
      </div>`;
    return;
  }
  render();
}

boot();

