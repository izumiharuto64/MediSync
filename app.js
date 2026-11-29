/**
 * MediSync - miauth.html 専用フロントエンド・同期ロジック (app.js)
 * 使い方: miauth.html の </body> 直前に <script src="app.js"></script> を追加してください。
 */
(function () {
  'use strict';

  // --- 状態管理 ---
  let currentUser = null;
  let medications = [];
  let currentWeekStart = getMonday(new Date());
  let notificationsEnabled = false;
  let pendingMiAuth = null; // { host, sessionId }
  const notifiedTriggers = new Set();
  const HOUR_PX = 64;

  // --- ユーティリティ ---
  function getMonday(d) {
    const date = new Date(d);
    const day = date.getDay();
    const diff = date.getDate() - day + (day === 0 ? -6 : 1);
    date.setDate(diff);
    date.setHours(0, 0, 0, 0);
    return date;
  }

  function formatDateISO(date) {
    const y = date.getFullYear();
    const m = String(date.getMonth() + 1).padStart(2, '0');
    const d = String(date.getDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/[&<>"']/g, (m) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[m]));
  }

  function showToast(msg, isAlert = false) {
    let box = document.getElementById('toast-box');
    if (!box) {
      box = document.createElement('div');
      box.id = 'toast-box';
      box.className = 'fixed top-4 left-1/2 -translate-x-1/2 z-[70] flex flex-col gap-2 w-[90%] max-w-sm pointer-events-none';
      document.body.appendChild(box);
    }
    const toast = document.createElement('div');
    toast.className = `px-4 py-3 rounded-2xl border text-xs sm:text-sm font-medium shadow-2xl backdrop-blur-md transition-all duration-300 ${
      isAlert
        ? 'bg-proton-accent text-white border-pink-400'
        : 'bg-proton-surface/95 text-white border-proton-border'
    }`;
    toast.textContent = msg;
    box.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      setTimeout(() => toast.remove(), 300);
    }, 3200);
  }

  function generateUUID() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      const v = c === 'x' ? r : (r & 0x3) | 0x8;
      return v.toString(16);
    });
  }

  // --- アカウント別データ保存・同期 (クラウドKV + ローカルキャッシュ) ---
  // ※ 異なるブラウザ・端末間でも同じアカウントIDで復元できるよう共有KVエンドポイントとlocalStorageを併用
  const KV_BUCKET = 'medisync_v1_prod_9f8a2b';

  function getAccountStorageKey(handle) {
    return `${KV_BUCKET}_${handle.toLowerCase().replace(/[^a-z0-9]/g, '_')}`;
  }

  async function loadAccountMedications(handle) {
    const key = getAccountStorageKey(handle);
    // 1. まずローカルキャッシュを読み込み
    try {
      const localRaw = localStorage.getItem(key);
      if (localRaw) medications = JSON.parse(localRaw);
    } catch (_) {}

    // 2. クロスデバイス同期ストレージから最新データを取得
    try {
      const res = await fetch(`https://kvdb.io/A2x9kLmPqR7vN4wT8yZ1cB/${encodeURIComponent(key)}`, {
        method: 'GET',
        cache: 'no-store',
      });
      if (res.ok) {
        const remoteData = await res.json();
        if (Array.isArray(remoteData)) {
          medications = remoteData;
          localStorage.setItem(key, JSON.stringify(medications));
        }
      }
    } catch (_) {
      // オフラインやネットワーク制限時はローカルデータを使用
    }
  }

  async function saveAccountMedications(handle) {
    const key = getAccountStorageKey(handle);
    localStorage.setItem(key, JSON.stringify(medications));

    try {
      await fetch(`https://kvdb.io/A2x9kLmPqR7vN4wT8yZ1cB/${encodeURIComponent(key)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(medications),
      });
    } catch (_) {
      // ネットワークエラー時はローカル保存を維持
    }
  }

  // --- MiAuth ログイン処理 ---
  window.setHost = function (host) {
    const input = document.getElementById('misskey-host');
    if (input) input.value = host;
  };

  window.startMiAuth = function () {
    const hostInput = document.getElementById('misskey-host');
    let host = (hostInput ? hostInput.value : 'misskey.io').trim();
    host = host.replace(/^https?:\/\//, '').replace(/\/+$/, '');
    if (!host) {
      showToast('Misskeyサーバーのドメインを入力してください', true);
      return;
    }

    const sessionId = generateUUID();
    pendingMiAuth = { host, sessionId };
    sessionStorage.setItem('medisync_miauth_pending', JSON.stringify(pendingMiAuth));

    const appName = encodeURIComponent('MediSync 服薬管理');
    const permission = encodeURIComponent('read:account');
    let authUrl = `https://${host}/miauth/${sessionId}?name=${appName}&permission=${permission}`;

    if (window.location.protocol.startsWith('http')) {
      const cb = encodeURIComponent(window.location.href.split('?')[0]);
      authUrl += `&callback=${cb}`;
    }

    const verifyBox = document.getElementById('miauth-verify-box');
    if (verifyBox) verifyBox.classList.remove('hidden');

    // スマホブラウザのポップアップブロック回避のためユーザー操作内で同期的に開く
    const win = window.open(authUrl, '_blank', 'noopener,noreferrer');
    if (!win) {
      window.location.href = authUrl;
    } else {
      showToast(`${host} の認証ページを開きました`);
    }
  };

  window.verifyMiAuth = async function () {
    if (!pendingMiAuth) {
      const saved = sessionStorage.getItem('medisync_miauth_pending');
      if (saved) pendingMiAuth = JSON.parse(saved);
    }
    if (!pendingMiAuth) {
      showToast('認証セッションが見つかりません。もう一度ログインを押してください', true);
      return;
    }

    const btn = document.getElementById('miauth-check-btn');
    if (btn) {
      btn.disabled = true;
      btn.textContent = '認証を確認中...';
    }

    try {
      const { host, sessionId } = pendingMiAuth;
      const res = await fetch(`https://${host}/api/miauth/${encodeURIComponent(sessionId)}/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await res.json();

      if (data && data.ok && data.user) {
        const username = data.user.username;
        const handle = `@${username}@${host}`.toLowerCase();
        const userObj = {
          handle,
          name: data.user.name || username,
          avatarUrl: data.user.avatarUrl || '',
          instance: host,
        };
        sessionStorage.removeItem('medisync_miauth_pending');
        pendingMiAuth = null;
        await completeLogin(userObj);
        showToast(`${handle} でログインしました！`);
      } else {
        showToast('まだ許可が完了していません。Misskey画面で「アクセスを許可」を押してください', true);
      }
    } catch (err) {
      showToast('サーバーへの接続に失敗しました。ドメイン名を確認してください', true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = '認証完了を確認してログイン';
      }
    }
  };

  // --- デモ体験ログイン（インライン入力対応） ---
  window.demoLogin = function () {
    const existingInput = document.getElementById('demo-sync-id');
    if (existingInput) {
      const rawId = existingInput.value.trim().replace(/[^a-zA-Z0-9_-]/g, '');
      const syncId = rawId || 'demo-' + Math.random().toString(36).slice(2, 8);
      completeLogin({
        handle: `@${syncId}@demo.local`,
        name: `Demo (${syncId})`,
        avatarUrl: '',
        instance: 'demo.local',
      }).then(() => {
        showToast(`同期ID「${syncId}」で開始しました`);
      });
      return;
    }

    // miauth.html に直接入力欄が無い場合はボタン下にインライン入力欄を生成
    const demoBtn = document.querySelector('button[onclick="demoLogin()"]');
    if (demoBtn && demoBtn.parentElement) {
      const box = document.createElement('div');
      box.className = 'mt-3 flex gap-2 text-left';
      box.innerHTML = `
        <input id="demo-sync-id" type="text" placeholder="同期ID（空欄で自動発行）"
          class="flex-1 bg-proton-bg border border-proton-border rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-proton-accent">
        <button type="button" onclick="demoLogin()"
          class="bg-proton-purple text-white text-xs font-semibold px-4 py-2 rounded-xl whitespace-nowrap">
          開始
        </button>
      `;
      demoBtn.parentElement.appendChild(box);
      document.getElementById('demo-sync-id').focus();
    }
  };

  async function completeLogin(userObj) {
    currentUser = userObj;
    localStorage.setItem('medisync_current_user', JSON.stringify(userObj));

    const authScreen = document.getElementById('auth-screen');
    const appScreen = document.getElementById('app-screen');
    if (authScreen) authScreen.classList.add('hidden');
    if (appScreen) appScreen.classList.remove('hidden');

    buildMainUIIfNeeded();
    updateNotifIcons();
    await loadAccountMedications(userObj.handle);
    renderTimetable();
    scrollToNow();
  }

  // --- メイン画面のタイムテーブル & モーダル構築 ---
  function buildMainUIIfNeeded() {
    const appScreen = document.getElementById('app-screen');
    if (!appScreen) return;

    const header = appScreen.querySelector('header');
    if (header) {
      const rightArea = header.querySelector('.flex.items-center.gap-1\\.5');
      if (rightArea && !document.getElementById('week-nav-group')) {
        rightArea.innerHTML = `
          <div id="week-nav-group" class="flex items-center gap-1 mr-1">
            <button type="button" onclick="goToday()" class="px-2.5 py-1.5 rounded-xl bg-proton-surface hover:bg-proton-border text-xs font-medium text-gray-200 transition">今日</button>
            <button type="button" onclick="shiftWeek(-1)" class="p-1.5 rounded-xl hover:bg-proton-surface text-gray-300 transition" title="前の週">
              <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 19l-7-7 7-7"/></svg>
            </button>
            <button type="button" onclick="shiftWeek(1)" class="p-1.5 rounded-xl hover:bg-proton-surface text-gray-300 transition" title="次の週">
              <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"/></svg>
            </button>
          </div>
          <button type="button" id="header-notif-btn" onclick="toggleNotifications()" class="p-2 rounded-xl hover:bg-proton-surface text-proton-textMuted transition relative" title="ブラウザ通知のオン/オフ">
            <svg id="notif-icon-off" class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9"/>
              <line x1="3" y1="3" x2="21" y2="21" stroke="currentColor" stroke-width="2"/>
            </svg>
            <svg id="notif-icon-on" class="hidden w-5 h-5 text-proton-accent" fill="currentColor" viewBox="0 0 24 24">
              <path d="M12 22c1.1 0 2-.9 2-2h-4c0 1.1.9 2 2 2zm6-6v-5c0-3.07-1.63-5.64-4.5-6.32V4c0-.83-.67-1.5-1.5-1.5s-1.5.67-1.5 1.5v.68C7.64 5.36 6 7.92 6 11v5l-2 2v1h16v-1l-2-2z"/>
            </svg>
          </button>
          <button type="button" onclick="openSettingsModal()" class="w-8 h-8 rounded-xl bg-gradient-to-br from-proton-accent to-proton-purple flex items-center justify-center text-xs font-bold text-white overflow-hidden ml-1 shrink-0">
            ${currentUser && currentUser.avatarUrl
              ? `<img src="${escapeHtml(currentUser.avatarUrl)}" class="w-full h-full object-cover" />`
              : escapeHtml((currentUser?.name || 'M')[0].toUpperCase())}
          </button>
        `;
      }

      if (!document.getElementById('week-header-bar')) {
        const weekHeader = document.createElement('div');
        weekHeader.id = 'week-header-bar';
        weekHeader.className = 'grid grid-cols-[52px_repeat(7,1fr)] items-center pt-1 text-center';
        header.appendChild(weekHeader);
      }
    }

    if (!document.getElementById('timetable-scroll-area')) {
      appScreen.insertAdjacentHTML('beforeend', `
        <div id="timetable-scroll-area" class="flex-1 overflow-y-auto relative bg-proton-bg">
          <div class="grid grid-cols-[52px_1fr] min-h-[1536px] relative">
            <div id="time-labels-col" class="border-r border-proton-border text-[11px] text-proton-textMuted text-center select-none"></div>
            <div id="week-grid-cols" class="grid grid-cols-7 relative timetable-grid"></div>
            <div id="now-indicator" class="hidden absolute left-[52px] right-0 z-20 pointer-events-none flex items-center">
              <div class="w-2.5 h-2.5 rounded-full bg-proton-accent -ml-[5px]"></div>
              <div class="flex-1 h-[2px] bg-proton-accent"></div>
            </div>
          </div>
        </div>

        <button type="button" onclick="openMedEditor()" class="fixed bottom-6 right-5 z-30 w-14 h-14 rounded-full bg-proton-accent hover:bg-proton-accentHover text-white shadow-2xl shadow-proton-accent/30 flex items-center justify-center transition active:scale-95">
          <svg class="w-7 h-7" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 4v16m8-8H4"/>
          </svg>
        </button>

        <!-- 薬・サプリ登録モーダル -->
        <div id="med-editor-modal" class="hidden fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-end sm:items-center justify-center p-0 sm:p-4">
          <div class="w-full max-w-md bg-proton-surface border border-proton-border rounded-t-3xl sm:rounded-3xl p-6 shadow-2xl space-y-4">
            <div class="flex items-center justify-between">
              <h3 id="med-editor-title" class="text-lg font-bold">薬・サプリを追加</h3>
              <button type="button" onclick="closeMedEditor()" class="p-1.5 rounded-xl bg-proton-bg text-proton-textMuted hover:text-white">✕</button>
            </div>
            <form id="med-editor-form" onsubmit="submitMedForm(event)" class="space-y-4">
              <input type="hidden" id="edit-med-id">
              <div>
                <label class="block text-xs text-proton-textMuted mb-1">薬・サプリメント名 *</label>
                <input id="edit-med-name" type="text" required placeholder="例：ビタミンC、ロキソニン" class="w-full bg-proton-bg border border-proton-border rounded-2xl px-4 py-3 text-sm text-white focus:outline-none focus:border-proton-accent">
                <div class="flex flex-wrap gap-1.5 mt-2">
                  <button type="button" onclick="document.getElementById('edit-med-name').value='ビタミンC'" class="text-[11px] bg-proton-bg text-proton-textMuted hover:text-white px-2.5 py-1 rounded-lg border border-proton-border">ビタミンC</button>
                  <button type="button" onclick="document.getElementById('edit-med-name').value='マルチビタミン'" class="text-[11px] bg-proton-bg text-proton-textMuted hover:text-white px-2.5 py-1 rounded-lg border border-proton-border">マルチビタミン</button>
                  <button type="button" onclick="document.getElementById('edit-med-name').value='整腸剤'" class="text-[11px] bg-proton-bg text-proton-textMuted hover:text-white px-2.5 py-1 rounded-lg border border-proton-border">整腸剤</button>
                </div>
              </div>
              <div>
                <label class="block text-xs text-proton-textMuted mb-1">用量・メモ</label>
                <input id="edit-med-dosage" type="text" placeholder="例：1錠、食後" class="w-full bg-proton-bg border border-proton-border rounded-2xl px-4 py-3 text-sm text-white focus:outline-none focus:border-proton-accent">
              </div>
              <div class="grid grid-cols-2 gap-3">
                <div>
                  <label class="block text-xs text-proton-textMuted mb-1">日付 *</label>
                  <input id="edit-med-date" type="date" required class="w-full bg-proton-bg border border-proton-border rounded-2xl px-3 py-3 text-sm text-white focus:outline-none focus:border-proton-accent">
                </div>
                <div>
                  <label class="block text-xs text-proton-textMuted mb-1">時刻 *</label>
                  <input id="edit-med-time" type="time" required class="w-full bg-proton-bg border border-proton-border rounded-2xl px-3 py-3 text-sm text-white focus:outline-none focus:border-proton-accent">
                </div>
              </div>
              <div id="repeat-option-row">
                <label class="block text-xs text-proton-textMuted mb-1">登録パターン</label>
                <select id="edit-med-repeat" class="w-full bg-proton-bg border border-proton-border rounded-2xl px-4 py-3 text-sm text-white focus:outline-none focus:border-proton-accent">
                  <option value="single">この日のみ登録</option>
                  <option value="week">今週の毎日（月〜日）に一括登録</option>
                </select>
              </div>
              <div>
                <label class="block text-xs text-proton-textMuted mb-1.5">ラベルカラー</label>
                <div class="flex gap-3">
                  <label class="cursor-pointer"><input type="radio" name="medColor" value="#e33b67" checked class="sr-only peer"><span class="block w-7 h-7 rounded-full bg-[#e33b67] peer-checked:ring-2 ring-white ring-offset-2 ring-offset-proton-surface"></span></label>
                  <label class="cursor-pointer"><input type="radio" name="medColor" value="#6d4aff" class="sr-only peer"><span class="block w-7 h-7 rounded-full bg-[#6d4aff] peer-checked:ring-2 ring-white ring-offset-2 ring-offset-proton-surface"></span></label>
                  <label class="cursor-pointer"><input type="radio" name="medColor" value="#10b981" class="sr-only peer"><span class="block w-7 h-7 rounded-full bg-[#10b981] peer-checked:ring-2 ring-white ring-offset-2 ring-offset-proton-surface"></span></label>
                  <label class="cursor-pointer"><input type="radio" name="medColor" value="#f59e0b" class="sr-only peer"><span class="block w-7 h-7 rounded-full bg-[#f59e0b] peer-checked:ring-2 ring-white ring-offset-2 ring-offset-proton-surface"></span></label>
                </div>
              </div>
              <div id="taken-checkbox-row" class="hidden">
                <label class="flex items-center gap-3 p-3 rounded-2xl bg-proton-bg border border-proton-border cursor-pointer">
                  <input id="edit-med-taken" type="checkbox" class="w-5 h-5 accent-proton-accent">
                  <span class="text-sm">服用済みにする</span>
                </label>
              </div>
              <div class="flex gap-2 pt-2">
                <button id="delete-med-btn" type="button" onclick="removeMedItem()" class="hidden px-4 py-3 rounded-2xl bg-red-500/20 text-red-400 text-sm font-semibold">削除</button>
                <button type="submit" class="flex-1 bg-proton-accent hover:bg-proton-accentHover text-white font-semibold py-3 rounded-2xl transition">保存して同期</button>
              </div>
            </form>
          </div>
        </div>

        <!-- 設定・同期モーダル -->
        <div id="settings-modal" class="hidden fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div class="w-full max-w-md bg-proton-surface border border-proton-border rounded-3xl p-6 shadow-2xl space-y-5">
            <div class="flex items-center justify-between">
              <h3 class="text-lg font-bold">アカウント & 端末同期</h3>
              <button type="button" onclick="closeSettingsModal()" class="p-1.5 rounded-xl bg-proton-bg text-proton-textMuted hover:text-white">✕</button>
            </div>
            <div class="p-4 rounded-2xl bg-proton-bg border border-proton-border space-y-1">
              <div class="text-xs text-proton-accent font-semibold">同期アカウント</div>
              <div id="settings-account-name" class="text-base font-bold"></div>
              <div id="settings-account-handle" class="text-xs text-proton-textMuted break-all"></div>
            </div>
            <p class="text-xs text-proton-textMuted leading-relaxed">
              別のスマホやPCのブラウザから同じMisskeyアカウント（または同じ同期ID）でログインすると、登録した服薬タイムテーブルが自動的に同期されます。
            </p>
            <div class="flex items-center justify-between p-3.5 rounded-2xl bg-proton-bg border border-proton-border">
              <span class="text-sm font-medium">ブラウザ通知</span>
              <button type="button" onclick="toggleNotifications()" id="modal-notif-btn" class="px-3.5 py-1.5 rounded-xl bg-proton-surface border border-proton-border text-xs font-semibold">切替</button>
            </div>
            <button type="button" onclick="logoutUser()" class="w-full py-3 rounded-2xl bg-red-500/15 hover:bg-red-500/25 text-red-400 text-sm font-semibold transition">ログアウト</button>
          </div>
        </div>
      `);
    }
  }

  // --- タイムテーブル描画 ---
  function renderTimetable() {
    const weekHeader = document.getElementById('week-header-bar');
    const timeCol = document.getElementById('time-labels-col');
    const gridCols = document.getElementById('week-grid-cols');
    const monthLabel = document.getElementById('current-month-label');
    if (!weekHeader || !timeCol || !gridCols) return;

    const mid = new Date(currentWeekStart);
    mid.setDate(mid.getDate() + 3);
    if (monthLabel) monthLabel.textContent = `${mid.getFullYear()}年 ${mid.getMonth() + 1}月`;

    const daysJa = ['月', '火', '水', '木', '金', '土', '日'];
    const todayISO = formatDateISO(new Date());

    weekHeader.innerHTML = `<div class="text-[10px] text-proton-textMuted">GMT+9</div>`;
    gridCols.innerHTML = '';

    for (let i = 0; i < 7; i++) {
      const d = new Date(currentWeekStart);
      d.setDate(d.getDate() + i);
      const iso = formatDateISO(d);
      const isToday = iso === todayISO;

      weekHeader.insertAdjacentHTML('beforeend', `
        <div class="flex flex-col items-center py-1">
          <span class="text-[11px] ${isToday ? 'text-proton-accent font-bold' : 'text-proton-textMuted'}">${daysJa[i]}</span>
          <span class="w-7 h-7 mt-0.5 rounded-lg flex items-center justify-center text-sm font-bold ${isToday ? 'bg-proton-accent text-white' : 'text-gray-200'}">${d.getDate()}</span>
        </div>
      `);

      const col = document.createElement('div');
      col.className = 'relative border-r border-proton-border/60 last:border-r-0';
      for (let h = 0; h < 24; h++) {
        const slot = document.createElement('div');
        slot.className = 'h-[64px] hover:bg-white/[0.03] cursor-pointer transition';
        const hh = String(h).padStart(2, '0') + ':00';
        slot.onclick = () => openMedEditor(null, iso, hh);
        col.appendChild(slot);
      }

      const dayMeds = medications.filter((m) => m.date === iso);
      dayMeds.forEach((med) => {
        const [hh, mm] = med.time.split(':').map(Number);
        const top = (hh * 60 + (mm || 0)) * (HOUR_PX / 60);
        const card = document.createElement('div');
        card.style.top = `${top + 2}px`;
        card.style.height = '58px';
        card.style.backgroundColor = med.taken ? '#1c1b22' : `${med.color}2e`;
        card.style.borderLeft = `3px solid ${med.taken ? '#6b7280' : med.color}`;
        card.className = `absolute left-0.5 right-0.5 rounded-xl px-1.5 py-1 cursor-pointer overflow-hidden shadow flex flex-col justify-between border border-white/10 ${med.taken ? 'opacity-60' : ''}`;
        card.onclick = (e) => {
          e.stopPropagation();
          openMedEditor(med);
        };
        card.innerHTML = `
          <div class="flex items-center justify-between gap-1">
            <span class="text-[11px] font-bold truncate ${med.taken ? 'line-through text-gray-400' : 'text-white'}">${escapeHtml(med.name)}</span>
            <button type="button" onclick="toggleMedTaken(event, '${med.id}')" class="w-4 h-4 rounded flex items-center justify-center shrink-0 ${med.taken ? 'bg-emerald-500 text-white' : 'bg-black/40 border border-white/30 text-transparent'}">✓</button>
          </div>
          <div class="text-[9px] text-gray-300 truncate">${med.time} ${escapeHtml(med.dosage || '')}</div>
        `;
        col.appendChild(card);
      });

      gridCols.appendChild(col);
    }

    timeCol.innerHTML = '';
    for (let h = 0; h < 24; h++) {
      timeCol.insertAdjacentHTML('beforeend', `<div class="h-[64px] relative"><span class="block -mt-2">${h > 0 ? h + ':00' : ''}</span></div>`);
    }

    updateNowIndicator();
  }

  function updateNowIndicator() {
    const line = document.getElementById('now-indicator');
    if (!line) return;
    const now = new Date();
    const todayISO = formatDateISO(now);
    let inWeek = false;
    for (let i = 0; i < 7; i++) {
      const d = new Date(currentWeekStart);
      d.setDate(d.getDate() + i);
      if (formatDateISO(d) === todayISO) inWeek = true;
    }
    if (inWeek) {
      const mins = now.getHours() * 60 + now.getMinutes();
      line.style.top = `${mins * (HOUR_PX / 60)}px`;
      line.classList.remove('hidden');
    } else {
      line.classList.add('hidden');
    }
  }

  function scrollToNow() {
    const area = document.getElementById('timetable-scroll-area');
    if (area) {
      const now = new Date();
      area.scrollTop = Math.max(0, (now.getHours() - 2) * HOUR_PX);
    }
  }

  window.shiftWeek = function (delta) {
    currentWeekStart.setDate(currentWeekStart.getDate() + delta * 7);
    renderTimetable();
  };

  window.goToday = function () {
    currentWeekStart = getMonday(new Date());
    renderTimetable();
    scrollToNow();
  };

  // --- 薬・サプリ追加/編集/削除 ---
  window.openMedEditor = function (med = null, dateISO = null, timeStr = '08:00') {
    const modal = document.getElementById('med-editor-modal');
    if (!modal) return;
    document.getElementById('med-editor-title').textContent = med ? '服薬予定を編集' : '薬・サプリを追加';
    document.getElementById('edit-med-id').value = med ? med.id : '';
    document.getElementById('edit-med-name').value = med ? med.name : '';
    document.getElementById('edit-med-dosage').value = med ? med.dosage || '' : '';
    document.getElementById('edit-med-date').value = med ? med.date : dateISO || formatDateISO(new Date());
    document.getElementById('edit-med-time').value = med ? med.time : timeStr;
    document.getElementById('repeat-option-row').classList.toggle('hidden', !!med);
    document.getElementById('taken-checkbox-row').classList.toggle('hidden', !med);
    document.getElementById('delete-med-btn').classList.toggle('hidden', !med);
    document.getElementById('edit-med-taken').checked = med ? !!med.taken : false;

    const targetColor = med ? med.color : '#e33b67';
    document.querySelectorAll('input[name="medColor"]').forEach((r) => {
      r.checked = r.value === targetColor;
    });

    modal.classList.remove('hidden');
  };

  window.closeMedEditor = function () {
    const modal = document.getElementById('med-editor-modal');
    if (modal) modal.classList.add('hidden');
  };

  window.submitMedForm = async function (e) {
    e.preventDefault();
    if (!currentUser) return;

    const id = document.getElementById('edit-med-id').value;
    const name = document.getElementById('edit-med-name').value.trim();
    const dosage = document.getElementById('edit-med-dosage').value.trim();
    const date = document.getElementById('edit-med-date').value;
    const time = document.getElementById('edit-med-time').value;
    const repeat = document.getElementById('edit-med-repeat').value;
    const taken = document.getElementById('edit-med-taken').checked;
    const colorEl = document.querySelector('input[name="medColor"]:checked');
    const color = colorEl ? colorEl.value : '#e33b67';

    if (id) {
      const idx = medications.findIndex((m) => m.id === id);
      if (idx >= 0) {
        medications[idx] = { ...medications[idx], name, dosage, date, time, color, taken };
      }
    } else if (repeat === 'week') {
      for (let i = 0; i < 7; i++) {
        const d = new Date(currentWeekStart);
        d.setDate(d.getDate() + i);
        medications.push({
          id: 'med_' + generateUUID(),
          name,
          dosage,
          date: formatDateISO(d),
          time,
          color,
          taken: false,
        });
      }
    } else {
      medications.push({
        id: 'med_' + generateUUID(),
        name,
        dosage,
        date,
        time,
        color,
        taken: false,
      });
    }

    closeMedEditor();
    renderTimetable();
    await saveAccountMedications(currentUser.handle);
    showToast('保存・同期しました');
  };

  window.toggleMedTaken = async function (e, id) {
    e.stopPropagation();
    const target = medications.find((m) => m.id === id);
    if (!target || !currentUser) return;
    target.taken = !target.taken;
    renderTimetable();
    if (target.taken) showToast(`「${target.name}」を服用済みにしました`);
    await saveAccountMedications(currentUser.handle);
  };

  window.removeMedItem = async function () {
    const id = document.getElementById('edit-med-id').value;
    if (!id || !currentUser) return;
    medications = medications.filter((m) => m.id !== id);
    closeMedEditor();
    renderTimetable();
    await saveAccountMedications(currentUser.handle);
    showToast('予定を削除しました');
  };

  // --- 設定モーダル & ログアウト ---
  window.openSettingsModal = function () {
    if (currentUser) {
      const nameEl = document.getElementById('settings-account-name');
      const handleEl = document.getElementById('settings-account-handle');
      if (nameEl) nameEl.textContent = currentUser.name;
      if (handleEl) handleEl.textContent = currentUser.handle;
    }
    const modal = document.getElementById('settings-modal');
    if (modal) modal.classList.remove('hidden');
  };

  window.closeSettingsModal = function () {
    const modal = document.getElementById('settings-modal');
    if (modal) modal.classList.add('hidden');
  };

  window.logoutUser = function () {
    currentUser = null;
    medications = [];
    localStorage.removeItem('medisync_current_user');
    closeSettingsModal();
    const appScreen = document.getElementById('app-screen');
    const authScreen = document.getElementById('auth-screen');
    if (appScreen) appScreen.classList.add('hidden');
    if (authScreen) authScreen.classList.remove('hidden');
    showToast('ログアウトしました');
  };

  // --- ブラウザ通知オン/オフ ---
  window.toggleNotifications = async function () {
    if (!('Notification' in window)) {
      showToast('このブラウザは通知機能に対応していません', true);
      return;
    }
    if (notificationsEnabled) {
      notificationsEnabled = false;
      updateNotifIcons();
      showToast('ブラウザ通知をOFFにしました');
      return;
    }
    const perm = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
    if (perm === 'granted') {
      notificationsEnabled = true;
      updateNotifIcons();
      showToast('ブラウザ通知をONにしました');
    } else {
      showToast('ブラウザ設定から通知を許可してください', true);
    }
  };

  function updateNotifIcons() {
    const offIcon = document.getElementById('notif-icon-off');
    const onIcon = document.getElementById('notif-icon-on');
    const modalBtn = document.getElementById('modal-notif-btn');
    if (offIcon && onIcon) {
      offIcon.classList.toggle('hidden', notificationsEnabled);
      onIcon.classList.toggle('hidden', !notificationsEnabled);
    }
    if (modalBtn) {
      modalBtn.textContent = notificationsEnabled ? '通知ON（クリックでOFF）' : '通知OFF（クリックでON）';
    }
  }

  // --- 定期同期 & 服薬時刻通知チェック ---
  setInterval(async () => {
    updateNowIndicator();
    if (!currentUser) return;

    await loadAccountMedications(currentUser.handle);
    renderTimetable();

    const now = new Date();
    const todayISO = formatDateISO(now);
    const hhmm = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;

    medications.forEach((med) => {
      const key = `${med.id}_${todayISO}_${hhmm}`;
      if (!med.taken && med.date === todayISO && med.time === hhmm && !notifiedTriggers.has(key)) {
        notifiedTriggers.add(key);
        showToast(`💊 服薬の時間です: ${med.name} ${med.dosage ? '(' + med.dosage + ')' : ''}`, true);
        if (notificationsEnabled && 'Notification' in window && Notification.permission === 'granted') {
          new Notification(`💊 服薬の時間です: ${med.name}`, {
            body: `${med.time} - ${med.dosage || 'お薬・サプリを服用してください'}`,
          });
        }
      }
    });
  }, 15000);

  // --- 起動時の自動セッション復元 ---
  window.addEventListener('DOMContentLoaded', async () => {
    if ('Notification' in window && Notification.permission === 'granted') {
      notificationsEnabled = true;
    }

    const params = new URLSearchParams(window.location.search);
    const urlSession = params.get('session');
    if (urlSession) {
      window.history.replaceState({}, document.title, window.location.pathname);
      const saved = JSON.parse(sessionStorage.getItem('medisync_miauth_pending') || '{"host":"misskey.io"}');
      pendingMiAuth = { host: saved.host || 'misskey.io', sessionId: urlSession };
      await window.verifyMiAuth();
      return;
    }

    const savedUserRaw = localStorage.getItem('medisync_current_user');
    if (savedUserRaw) {
      try {
        await completeLogin(JSON.parse(savedUserRaw));
      } catch (_) {}
    }
  });
})();
