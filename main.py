#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MediSync - MiAuth連携 服薬タイムテーブル バックエンドサーバー (main.py)

特徴:
  - Python 標準ライブラリのみで動作 (追加インストール不要)
  - 日本 (JP) 以外からのアクセスを自動ブロック (403 Forbidden)
  - 同じディレクトリの `miauth.html` を UI として配信
  - MiAuth 認証のサーバーサイド検証 (CORS回避 & セッショントークン発行)
  - SQLite (`medisync.db`) によるアカウント別データの永続化と異なる端末・ブラウザ間同期

起動方法:
  python main.py
  ブラウザで http://localhost:8000 にアクセス
"""

import os
import re
import json
import uuid
import time
import ipaddress
import sqlite3
import urllib.request
import urllib.error
from http import cookies
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# ==============================================================================
# 設定定数
# ==============================================================================
HOST = os.environ.get("MEDISYNC_HOST", "0.0.0.0")
PORT = int(os.environ.get("MEDISYNC_PORT", "8000"))
DB_PATH = os.environ.get("MEDISYNC_DB", "medisync.db")
HTML_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "miauth.html")

# IPアドレス -> 国コードのキャッシュ (TTL: 24時間)
GEOIP_CACHE = {}
GEOIP_CACHE_TTL = 60 * 60 * 24


# ==============================================================================
# 日本限定アクセス制御 (GeoIP 判定)
# ==============================================================================
def is_private_or_local_ip(ip_str: str) -> bool:
    """ローカルループバックやプライベートIPかどうかを判定する"""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        return False


def get_country_code_by_ip(ip_str: str) -> str:
    """IPアドレスから2文字の国コード(ISO 3166-1 alpha-2)を取得する"""
    if is_private_or_local_ip(ip_str):
        return "JP"

    now = time.time()
    cached = GEOIP_CACHE.get(ip_str)
    if cached and cached[1] > now:
        return cached[0]

    # 外部GeoIP APIで国コードを照会 (標準ライブラリのみ使用)
    url = f"http://ip-api.com/json/{urllib.parse.quote(ip_str)}?fields=status,countryCode"
    req = urllib.request.Request(url, headers={"User-Agent": "MediSync-GeoGuard/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") == "success":
                code = str(data.get("countryCode", "")).upper()
                GEOIP_CACHE[ip_str] = (code, now + GEOIP_CACHE_TTL)
                return code
    except Exception as e:
        print(f"[GeoGuard] IP判定エラー ({ip_str}): {e}")

    return "UNKNOWN"


# ==============================================================================
# SQLite データベース管理
# ==============================================================================
def init_db():
    """データベースと必要なテーブルを初期化する"""
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        # アカウントテーブル (MiAuthまたはデモIDで識別)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS accounts (
                account_id TEXT PRIMARY KEY,
                handle TEXT NOT NULL,
                name TEXT NOT NULL,
                avatar_url TEXT DEFAULT '',
                instance TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
        """)

        # ブラウザセッション管理テーブル
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_token TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (account_id) REFERENCES accounts(account_id)
            )
        """)

        # 服薬・サプリスケジュールテーブル
        cur.execute("""
            CREATE TABLE IF NOT EXISTS medications (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                name TEXT NOT NULL,
                dosage TEXT DEFAULT '',
                date TEXT NOT NULL,
                time TEXT NOT NULL,
                color TEXT DEFAULT '#e33b67',
                taken INTEGER DEFAULT 0,
                updated_at INTEGER NOT NULL,
                FOREIGN KEY (account_id) REFERENCES accounts(account_id)
            )
        """)
        conn.commit()
    finally:
        conn.close()


def get_db():
    """Rowファクトリ付きのSQLite接続を返す"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ==============================================================================
# miauth.html に接続するフロントエンド同期・タイムテーブルスクリプト
# ==============================================================================
CLIENT_BRIDGE_SCRIPT = r"""
<script>
/**
 * main.py バックエンド連携 & タイムテーブルUI制御スクリプト
 * miauth.html の既存DOM要素・関数名とシームレスに統合されます。
 */
(function() {
  let currentUser = null;
  let medications = [];
  let currentWeekStart = getMonday(new Date());
  let notificationsEnabled = false;
  let pendingAuth = null; // { host, sessionId }
  const notifiedTriggerSet = new Set();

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
    return String(str).replace(/[&<>"']/g, m => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
  }

  function showToast(msg, isAlert = false) {
    let container = document.getElementById('toast-box');
    if (!container) {
      container = document.createElement('div');
      container.id = 'toast-box';
      container.className = 'fixed top-4 left-1/2 -translate-x-1/2 z-[70] flex flex-col gap-2 w-[90%] max-w-sm pointer-events-none';
      document.body.appendChild(container);
    }
    const el = document.createElement('div');
    el.className = `px-4 py-3 rounded-2xl border text-xs sm:text-sm font-medium shadow-2xl backdrop-blur-md transition-all duration-300 ${
      isAlert
        ? 'bg-proton-accent text-white border-pink-400'
        : 'bg-proton-surface/95 text-white border-proton-border'
    }`;
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      setTimeout(() => el.remove(), 300);
    }, 3200);
  }

  async function apiRequest(url, options = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'サーバー通信エラーが発生しました');
    }
    return data;
  }

  // --- MiAuth 認証フロー (miauth.html のボタンハンドラ実装) ---
  window.setHost = function(host) {
    const input = document.getElementById('misskey-host');
    if (input) input.value = host;
  };

  window.startMiAuth = async function() {
    const hostInput = document.getElementById('misskey-host');
    let host = (hostInput ? hostInput.value : 'misskey.io').trim();
    host = host.replace(/^https?:\/\//, '').replace(/\/+$/, '');
    if (!host) {
      showToast('Misskeyサーバーのドメインを入力してください', true);
      return;
    }

    try {
      const callbackUrl = window.location.origin + window.location.pathname;
      const res = await apiRequest('/api/miauth/start', {
        method: 'POST',
        body: JSON.stringify({ host, callback: callbackUrl })
      });

      pendingAuth = { host: res.host, sessionId: res.sessionId };
      sessionStorage.setItem('medisync_pending_auth', JSON.stringify(pendingAuth));

      const verifyBox = document.getElementById('miauth-verify-box');
      if (verifyBox) verifyBox.classList.remove('hidden');

      window.open(res.authUrl, '_blank', 'noopener,noreferrer');
      showToast(`${res.host} のMiAuth認証画面を開きました`);
    } catch (err) {
      showToast(err.message, true);
    }
  };

  window.verifyMiAuth = async function() {
    if (!pendingAuth) {
      const saved = sessionStorage.getItem('medisync_pending_auth');
      if (saved) pendingAuth = JSON.parse(saved);
    }
    if (!pendingAuth) {
      showToast('認証セッションが見つかりません。最初からやり直してください', true);
      return;
    }

    const btn = document.getElementById('miauth-check-btn');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'サーバーと照合中...';
    }

    try {
      const data = await apiRequest('/api/miauth/check', {
        method: 'POST',
        body: JSON.stringify(pendingAuth)
      });
      sessionStorage.removeItem('medisync_pending_auth');
      pendingAuth = null;
      await enterApp(data.account);
      showToast(`${data.account.handle} でログイン・同期しました`);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = '認証完了を確認してログイン';
      }
    }
  };

  window.demoLogin = async function() {
    const existingId = prompt(
      'デモ同期IDを入力してください（空欄のままOKを押すと新しい同期IDを発行します。別端末で同じIDを入力すると同期できます）:',
      ''
    );
    if (existingId === null) return;

    try {
      const data = await apiRequest('/api/demo-login', {
        method: 'POST',
        body: JSON.stringify({ syncId: existingId.trim() })
      });
      await enterApp(data.account);
      showToast(`同期ID「${data.account.handle}」でログインしました`);
    } catch (err) {
      showToast(err.message, true);
    }
  };

  // --- メイン画面初期化 ＆ タイムテーブルUI動的構築 ---
  async function enterApp(account) {
    currentUser = account;
    document.getElementById('auth-screen').classList.add('hidden');
    const appScreen = document.getElementById('app-screen');
    appScreen.classList.remove('hidden');

    ensureAppMainScaffold();
    updateNotificationIconState();
    await syncMedicationsFromServer();
    renderWeekTimetable();
    scrollToCurrentHour();
  }

  function ensureAppMainScaffold() {
    const appScreen = document.getElementById('app-screen');
    const header = appScreen.querySelector('header');

    // ヘッダー右側のボタン群が途中で切れている場合に補完
    const headerRight = header.querySelector('.flex.items-center.gap-1\\.5');
    if (headerRight && !document.getElementById('header-week-controls')) {
      headerRight.innerHTML = `
        <div id="header-week-controls" class="flex items-center gap-1 mr-1">
          <button onclick="goToday()" class="px-2.5 py-1.5 rounded-xl bg-proton-surface hover:bg-proton-border text-xs font-medium text-gray-200 transition">今日</button>
          <button onclick="shiftWeek(-1)" class="p-1.5 rounded-xl hover:bg-proton-surface text-gray-300 transition" title="前週">
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 19l-7-7 7-7"/></svg>
          </button>
          <button onclick="shiftWeek(1)" class="p-1.5 rounded-xl hover:bg-proton-surface text-gray-300 transition" title="次週">
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"/></svg>
          </button>
        </div>
        <button id="header-notif-btn" onclick="toggleNotifications()" class="p-2 rounded-xl hover:bg-proton-surface text-proton-textMuted transition relative" title="ブラウザ通知のオン/オフ">
          <svg id="notif-icon-off" class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9"/>
            <line x1="3" y1="3" x2="21" y2="21" stroke="currentColor" stroke-width="2"/>
          </svg>
          <svg id="notif-icon-on" class="hidden w-5 h-5 text-proton-accent" fill="currentColor" viewBox="0 0 24 24">
            <path d="M12 22c1.1 0 2-.9 2-2h-4c0 1.1.9 2 2 2zm6-6v-5c0-3.07-1.63-5.64-4.5-6.32V4c0-.83-.67-1.5-1.5-1.5s-1.5.67-1.5 1.5v.68C7.64 5.36 6 7.92 6 11v5l-2 2v1h16v-1l-2-2z"/>
          </svg>
        </button>
        <button onclick="openSettingsModal()" class="w-8 h-8 rounded-xl bg-gradient-to-br from-proton-accent to-proton-purple flex items-center justify-center text-xs font-bold text-white overflow-hidden ml-1">
          ${currentUser && currentUser.avatarUrl
            ? `<img src="${escapeHtml(currentUser.avatarUrl)}" class="w-full h-full object-cover" />`
            : escapeHtml((currentUser?.name || 'M')[0].toUpperCase())}
        </button>
      `;
    }

    // 曜日ヘッダー行を追加
    if (!document.getElementById('week-header-bar')) {
      const weekHeader = document.createElement('div');
      weekHeader.id = 'week-header-bar';
      weekHeader.className = 'grid grid-cols-[52px_repeat(7,1fr)] items-center pt-1 text-center';
      header.appendChild(weekHeader);
    }

    // メインタイムテーブル領域とモーダル群を追加
    if (!document.getElementById('timetable-scroll-area')) {
      const bodyHtml = `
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

        <!-- 右下フローティング追加ボタン -->
        <button onclick="openMedEditor()" class="fixed bottom-6 right-5 z-30 w-14 h-14 rounded-full bg-proton-accent hover:bg-proton-accentHover text-white shadow-2xl shadow-proton-accent/30 flex items-center justify-center transition active:scale-95">
          <svg class="w-7 h-7" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 4v16m8-8H4"/>
          </svg>
        </button>

        <!-- 薬・サプリ登録/編集モーダル -->
        <div id="med-editor-modal" class="hidden fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-end sm:items-center justify-center p-0 sm:p-4">
          <div class="w-full max-w-md bg-proton-surface border border-proton-border rounded-t-3xl sm:rounded-3xl p-6 shadow-2xl space-y-4">
            <div class="flex items-center justify-between">
              <h3 id="med-editor-title" class="text-lg font-bold">薬・サプリを追加</h3>
              <button onclick="closeMedEditor()" class="p-1.5 rounded-xl bg-proton-bg text-proton-textMuted hover:text-white">✕</button>
            </div>
            <form id="med-editor-form" onsubmit="submitMedForm(event)" class="space-y-4">
              <input type="hidden" id="edit-med-id">
              <div>
                <label class="block text-xs text-proton-textMuted mb-1">薬・サプリメント名 *</label>
                <input id="edit-med-name" type="text" required placeholder="例：ビタミンC、ロキソニン" class="w-full bg-proton-bg border border-proton-border rounded-2xl px-4 py-3 text-sm text-white focus:outline-none focus:border-proton-accent">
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
                <label class="block text-xs text-proton-textMuted mb-1">登録方法</label>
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

        <!-- 設定・アカウント同期モーダル -->
        <div id="settings-modal" class="hidden fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div class="w-full max-w-md bg-proton-surface border border-proton-border rounded-3xl p-6 shadow-2xl space-y-5">
            <div class="flex items-center justify-between">
              <h3 class="text-lg font-bold">アカウント & 端末同期</h3>
              <button onclick="closeSettingsModal()" class="p-1.5 rounded-xl bg-proton-bg text-proton-textMuted hover:text-white">✕</button>
            </div>
            <div class="p-4 rounded-2xl bg-proton-bg border border-proton-border space-y-1">
              <div class="text-xs text-proton-accent font-semibold">MiAuth / クラウド同期アカウント</div>
              <div id="settings-account-name" class="text-base font-bold"></div>
              <div id="settings-account-handle" class="text-xs text-proton-textMuted break-all"></div>
            </div>
            <p class="text-xs text-proton-textMuted leading-relaxed">
              別のスマホやPCのブラウザから同じMisskeyアカウント（または同じ同期ID）でログインすると、登録した服薬タイムテーブルが自動的に同期されます。
            </p>
            <div class="flex items-center justify-between p-3.5 rounded-2xl bg-proton-bg border border-proton-border">
              <span class="text-sm font-medium">ブラウザ通知</span>
              <button onclick="toggleNotifications()" id="modal-notif-btn" class="px-3.5 py-1.5 rounded-xl bg-proton-surface border border-proton-border text-xs font-semibold">切替</button>
            </div>
            <button onclick="logoutUser()" class="w-full py-3 rounded-2xl bg-red-500/15 hover:bg-red-500/25 text-red-400 text-sm font-semibold transition">ログアウト</button>
          </div>
        </div>
      `;
      appScreen.insertAdjacentHTML('beforeend', bodyHtml);
    }
  }

  // --- データ同期 API ---
  async function syncMedicationsFromServer() {
    if (!currentUser) return;
    try {
      const data = await apiRequest('/api/medications');
      medications = data.medications || [];
      renderWeekTimetable();
    } catch (err) {
      console.error('Sync error:', err);
    }
  }

  // --- タイムテーブル描画 (1時間 = 64px) ---
  const HOUR_PX = 64;

  function renderWeekTimetable() {
    const weekHeader = document.getElementById('week-header-bar');
    const timeCol = document.getElementById('time-labels-col');
    const gridCols = document.getElementById('week-grid-cols');
    const monthLabel = document.getElementById('current-month-label');
    if (!weekHeader || !timeCol || !gridCols) return;

    const mid = new Date(currentWeekStart);
    mid.setDate(mid.getDate() + 3);
    monthLabel.textContent = `${mid.getFullYear()}年 ${mid.getMonth() + 1}月`;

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

      // その日の服薬カード描画
      const dayMeds = medications.filter(m => m.date === iso);
      dayMeds.forEach(med => {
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
    let inCurrentWeek = false;
    for (let i = 0; i < 7; i++) {
      const d = new Date(currentWeekStart);
      d.setDate(d.getDate() + i);
      if (formatDateISO(d) === todayISO) inCurrentWeek = true;
    }
    if (inCurrentWeek) {
      const mins = now.getHours() * 60 + now.getMinutes();
      line.style.top = `${mins * (HOUR_PX / 60)}px`;
      line.classList.remove('hidden');
    } else {
      line.classList.add('hidden');
    }
  }

  function scrollToCurrentHour() {
    const area = document.getElementById('timetable-scroll-area');
    if (area) {
      const now = new Date();
      area.scrollTop = Math.max(0, (now.getHours() - 2) * HOUR_PX);
    }
  }

  window.shiftWeek = function(delta) {
    currentWeekStart.setDate(currentWeekStart.getDate() + delta * 7);
    renderWeekTimetable();
  };

  window.goToday = function() {
    currentWeekStart = getMonday(new Date());
    renderWeekTimetable();
    scrollToCurrentHour();
  };

  // --- 薬・サプリ追加/編集/削除 ---
  window.openMedEditor = function(med = null, dateISO = null, timeStr = '08:00') {
    const modal = document.getElementById('med-editor-modal');
    document.getElementById('med-editor-title').textContent = med ? '服薬予定を編集' : '薬・サプリを追加';
    document.getElementById('edit-med-id').value = med ? med.id : '';
    document.getElementById('edit-med-name').value = med ? med.name : '';
    document.getElementById('edit-med-dosage').value = med ? (med.dosage || '') : '';
    document.getElementById('edit-med-date').value = med ? med.date : (dateISO || formatDateISO(new Date()));
    document.getElementById('edit-med-time').value = med ? med.time : timeStr;
    document.getElementById('repeat-option-row').classList.toggle('hidden', !!med);
    document.getElementById('taken-checkbox-row').classList.toggle('hidden', !med);
    document.getElementById('delete-med-btn').classList.toggle('hidden', !med);
    document.getElementById('edit-med-taken').checked = med ? !!med.taken : false;

    const targetColor = med ? med.color : '#e33b67';
    document.querySelectorAll('input[name="medColor"]').forEach(r => {
      r.checked = (r.value === targetColor);
    });

    modal.classList.remove('hidden');
  };

  window.closeMedEditor = function() {
    document.getElementById('med-editor-modal').classList.add('hidden');
  };

  window.submitMedForm = async function(e) {
    e.preventDefault();
    const id = document.getElementById('edit-med-id').value;
    const name = document.getElementById('edit-med-name').value.trim();
    const dosage = document.getElementById('edit-med-dosage').value.trim();
    const date = document.getElementById('edit-med-date').value;
    const time = document.getElementById('edit-med-time').value;
    const repeat = document.getElementById('edit-med-repeat').value;
    const taken = document.getElementById('edit-med-taken').checked;
    const colorEl = document.querySelector('input[name="medColor"]:checked');
    const color = colorEl ? colorEl.value : '#e33b67';

    const items = [];
    if (id) {
      items.push({ id, name, dosage, date, time, color, taken });
    } else if (repeat === 'week') {
      for (let i = 0; i < 7; i++) {
        const d = new Date(currentWeekStart);
        d.setDate(d.getDate() + i);
        items.push({ name, dosage, date: formatDateISO(d), time, color, taken: false });
      }
    } else {
      items.push({ name, dosage, date, time, color, taken: false });
    }

    try {
      const data = await apiRequest('/api/medications', {
        method: 'POST',
        body: JSON.stringify({ items })
      });
      medications = data.medications || [];
      closeMedEditor();
      renderWeekTimetable();
      showToast('サーバーに保存・同期しました');
    } catch (err) {
      showToast(err.message, true);
    }
  };

  window.toggleMedTaken = async function(e, id) {
    e.stopPropagation();
    const target = medications.find(m => m.id === id);
    if (!target) return;
    try {
      const data = await apiRequest('/api/medications', {
        method: 'POST',
        body: JSON.stringify({ items: [{ ...target, taken: !target.taken }] })
      });
      medications = data.medications || [];
      renderWeekTimetable();
      if (!target.taken) showToast(`「${target.name}」を服用済みにしました`);
    } catch (err) {
      showToast(err.message, true);
    }
  };

  window.removeMedItem = async function() {
    const id = document.getElementById('edit-med-id').value;
    if (!id) return;
    try {
      const data = await apiRequest(`/api/medications?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
      medications = data.medications || [];
      closeMedEditor();
      renderWeekTimetable();
      showToast('予定を削除しました');
    } catch (err) {
      showToast(err.message, true);
    }
  };

  // --- 設定モーダル & ログアウト ---
  window.openSettingsModal = function() {
    if (currentUser) {
      document.getElementById('settings-account-name').textContent = currentUser.name;
      document.getElementById('settings-account-handle').textContent = currentUser.handle;
    }
    document.getElementById('settings-modal').classList.remove('hidden');
  };

  window.closeSettingsModal = function() {
    document.getElementById('settings-modal').classList.add('hidden');
  };

  window.logoutUser = async function() {
    await apiRequest('/api/logout', { method: 'POST' });
    currentUser = null;
    medications = [];
    closeSettingsModal();
    document.getElementById('app-screen').classList.add('hidden');
    document.getElementById('auth-screen').classList.remove('hidden');
    showToast('ログアウトしました');
  };

  // --- ブラウザ通知オン/オフ ---
  window.toggleNotifications = async function() {
    if (!('Notification' in window)) {
      showToast('このブラウザは通知機能に対応していません', true);
      return;
    }
    if (notificationsEnabled) {
      notificationsEnabled = false;
      updateNotificationIconState();
      showToast('ブラウザ通知をOFFにしました');
      return;
    }
    const perm = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
    if (perm === 'granted') {
      notificationsEnabled = true;
      updateNotificationIconState();
      showToast('ブラウザ通知をONにしました');
    } else {
      showToast('ブラウザの通知許可が有効になっていません', true);
    }
  };

  function updateNotificationIconState() {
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

  // --- 定期同期ポーリング & 時刻通知チェック ---
  setInterval(async () => {
    updateNowIndicator();
    if (!currentUser) return;

    // 他端末の変更を取り込む
    await syncMedicationsFromServer();

    const now = new Date();
    const todayISO = formatDateISO(now);
    const hhmm = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;

    medications.forEach(med => {
      const key = `${med.id}_${todayISO}_${hhmm}`;
      if (!med.taken && med.date === todayISO && med.time === hhmm && !notifiedTriggerSet.has(key)) {
        notifiedTriggerSet.add(key);
        showToast(`💊 服薬の時間です: ${med.name} ${med.dosage ? '(' + med.dosage + ')' : ''}`, true);
        if (notificationsEnabled && 'Notification' in window && Notification.permission === 'granted') {
          new Notification(`💊 服薬の時間です: ${med.name}`, {
            body: `${med.time} - ${med.dosage || 'お薬・サプリを服用してください'}`
          });
        }
      }
    });
  }, 15000);

  // --- ページ読込時の自動セッション復元 ---
  window.addEventListener('DOMContentLoaded', async () => {
    if ('Notification' in window && Notification.permission === 'granted') {
      notificationsEnabled = true;
    }

    // URLに ?session= が付いて戻ってきた場合は自動検証
    const params = new URLSearchParams(window.location.search);
    const urlSession = params.get('session');
    if (urlSession) {
      window.history.replaceState({}, document.title, window.location.pathname);
      const saved = JSON.parse(sessionStorage.getItem('medisync_pending_auth') || '{"host":"misskey.io"}');
      pendingAuth = { host: saved.host || 'misskey.io', sessionId: urlSession };
      await window.verifyMiAuth();
      return;
    }

    // 既存Cookieセッションがあれば即ログイン
    try {
      const me = await apiRequest('/api/me');
      if (me && me.account) {
        await enterApp(me.account);
      }
    } catch (_) {
      // 未ログイン時はログイン画面のまま
    }
  });
})();
</script>
"""


# ==============================================================================
# HTTP リクエストハンドラ (UI配信 & REST API)
# ==============================================================================
class MediSyncRequestHandler(BaseHTTPRequestHandler):
    """miauth.html の配信と MiAuth / 服薬同期 API を処理するハンドラ"""

    def log_message(self, format, *args):
        # アクセスログを簡潔に出力
        print(f"[{self.log_date_time_string()}] {self.address_string()} - {format % args}")

    def _get_client_ip(self) -> str:
        """リバースプロキシやCDNヘッダーを考慮してクライアントのIPアドレスを取得する"""
        cf_ip = self.headers.get("CF-Connecting-IP")
        if cf_ip:
            return cf_ip.strip()
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _enforce_japan_only(self) -> bool:
        """日本(JP)からのアクセスかどうかを検証し、海外からの場合は403を返してFalseを返す"""
        # Cloudflare / CloudFront 等の国コードヘッダーがある場合は優先利用
        header_country = (
            self.headers.get("CF-IPCountry")
            or self.headers.get("CloudFront-Viewer-Country")
            or self.headers.get("X-Country-Code")
        )
        if header_country:
            country = header_country.strip().upper()
        else:
            client_ip = self._get_client_ip()
            country = get_country_code_by_ip(client_ip)

        if country == "JP":
            return True

        client_ip = self._get_client_ip()
        print(f"[GeoGuard] 海外アクセスを拒否しました: IP={client_ip}, Country={country}, Path={self.path}")

        if self.path.startswith("/api/"):
            self._send_json(403, {"error": "Access denied: This service is only available in Japan."})
        else:
            html_body = (
                "<!DOCTYPE html><html lang='ja'><head><meta charset='UTF-8'><title>403 Forbidden</title></head>"
                "<body style='background:#141318;color:#fff;font-family:sans-serif;display:flex;align-items:center;"
                "justify-content:center;height:100vh;margin:0;text-align:center;'>"
                "<div><h1>403 Forbidden</h1><p>このサービスは日本国内からのみアクセス可能です。<br>"
                "Access from outside Japan is restricted.</p></div></body></html>"
            ).encode("utf-8")
            self.send_response(403)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_body)))
            self.end_headers()
            self.wfile.write(html_body)
        return False

    def _send_json(self, status_code: int, payload: dict, set_cookie: str = None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw else {}

    def _get_authenticated_account(self):
        """Cookie の session_token からログイン中のアカウント行を取得する"""
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        jar.load(raw_cookie)
        if "medisync_session" not in jar:
            return None

        token = jar["medisync_session"].value
        now = int(time.time())
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("""
                SELECT a.* FROM sessions s
                JOIN accounts a ON s.account_id = a.account_id
                WHERE s.session_token = ? AND s.expires_at > ?
            """, (token, now))
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def _create_session_for_account(self, account_id: str, handle: str, name: str, avatar_url: str, instance: str) -> str:
        """アカウントをUPSERTし、有効期限30日のセッショントークンを発行する"""
        now = int(time.time())
        expires = now + 60 * 60 * 24 * 30
        token = uuid.uuid4().hex + uuid.uuid4().hex

        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO accounts (account_id, handle, name, avatar_url, instance, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET
                    handle = excluded.handle,
                    name = excluded.name,
                    avatar_url = excluded.avatar_url,
                    instance = excluded.instance
            """, (account_id, handle, name, avatar_url, instance, now))

            cur.execute("""
                INSERT INTO sessions (session_token, account_id, expires_at)
                VALUES (?, ?, ?)
            """, (token, account_id, expires))
            conn.commit()
        finally:
            conn.close()

        return f"medisync_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={60 * 60 * 24 * 30}"

    def _list_medications(self, account_id: str) -> list:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute("""
                SELECT id, name, dosage, date, time, color, taken, updated_at
                FROM medications
                WHERE account_id = ?
                ORDER BY date ASC, time ASC
            """, (account_id,))
            rows = cur.fetchall()
            result = []
            for r in rows:
                item = dict(r)
                item["taken"] = bool(item["taken"])
                result.append(item)
            return result
        finally:
            conn.close()

    # --------------------------------------------------------------------------
    # GET リクエスト処理
    # --------------------------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # robots.txt はクローラー拒否応答のためジオブロック前に返す
        if path == "/robots.txt":
            robots_body = b"User-agent: *\nDisallow: /\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(robots_body)))
            self.end_headers()
            self.wfile.write(robots_body)
            return

        # 日本以外からのアクセスを禁止
        if not self._enforce_japan_only():
            return

        # 1. ログイン状態確認 API
        if path == "/api/me":
            account = self._get_authenticated_account()
            if not account:
                self._send_json(401, {"error": "未ログインです"})
                return
            self._send_json(200, {
                "account": {
                    "accountId": account["account_id"],
                    "handle": account["handle"],
                    "name": account["name"],
                    "avatarUrl": account["avatar_url"],
                    "instance": account["instance"],
                }
            })
            return

        # 2. 服薬スケジュール一覧取得 API
        if path == "/api/medications":
            account = self._get_authenticated_account()
            if not account:
                self._send_json(401, {"error": "ログインが必要です"})
                return
            meds = self._list_medications(account["account_id"])
            self._send_json(200, {"medications": meds})
            return

        # 3. UI (miauth.html) 配信
        if path in ("/", "/index.html", "/miauth.html"):
            if not os.path.exists(HTML_FILE):
                self._send_json(500, {"error": "miauth.html が同じフォルダに見つかりません"})
                return

            with open(HTML_FILE, "r", encoding="utf-8") as f:
                html_content = f.read()

            # miauth.html の末尾にバックエンド連携スクリプトを注入
            if "</body>" in html_content:
                html_content = html_content.replace("</body>", f"{CLIENT_BRIDGE_SCRIPT}\n</body>")
            else:
                html_content += CLIENT_BRIDGE_SCRIPT

            encoded = html_content.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return

        self._send_json(404, {"error": "Not Found"})

    # --------------------------------------------------------------------------
    # POST リクエスト処理
    # --------------------------------------------------------------------------
    def do_POST(self):
        # 日本以外からのアクセスを禁止
        if not self._enforce_japan_only():
            return

        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except Exception:
            self._send_json(400, {"error": "不正なJSONリクエストです"})
            return

        # 1. MiAuth 認証セッション生成
        if path == "/api/miauth/start":
            raw_host = str(body.get("host", "misskey.io")).strip()
            host = re.sub(r"^https?://", "", raw_host).rstrip("/")
            if not re.match(r"^[a-zA-Z0-9.-]+(:\d+)?$", host):
                self._send_json(400, {"error": "有効なMisskeyサーバーアドレスを指定してください"})
                return

            session_id = str(uuid.uuid4())
            callback = body.get("callback", "")
            app_name = urllib.parse.quote("MediSync 服薬管理")
            perm = urllib.parse.quote("read:account")
            auth_url = f"https://{host}/miauth/{session_id}?name={app_name}&permission={perm}"
            if callback:
                auth_url += f"&callback={urllib.parse.quote(callback, safe='')}"

            self._send_json(200, {
                "host": host,
                "sessionId": session_id,
                "authUrl": auth_url
            })
            return

        # 2. MiAuth 認証完了チェック (サーバー間通信でMisskey APIへ照会)
        if path == "/api/miauth/check":
            raw_host = str(body.get("host", "")).strip()
            host = re.sub(r"^https?://", "", raw_host).rstrip("/")
            session_id = str(body.get("sessionId", "")).strip()

            if not host or not session_id:
                self._send_json(400, {"error": "host と sessionId が必要です"})
                return

            check_url = f"https://{host}/api/miauth/{urllib.parse.quote(session_id)}/check"
            req = urllib.request.Request(
                check_url,
                data=b"{}",
                headers={"Content-Type": "application/json", "User-Agent": "MediSync/1.0"},
                method="POST"
            )

            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp_data = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                self._send_json(502, {"error": f"Misskeyサーバーエラー (HTTP {e.code})"})
                return
            except Exception as e:
                self._send_json(502, {"error": f"Misskeyサーバーへ接続できませんでした: {e}"})
                return

            if not resp_data.get("ok") or "user" not in resp_data:
                self._send_json(401, {"error": "認証がまだ完了していません。Misskey画面で許可を押してから再度お試しください。"})
                return

            user = resp_data["user"]
            username = user.get("username", "unknown")
            display_name = user.get("name") or username
            avatar_url = user.get("avatarUrl") or ""
            handle = f"@{username}@{host}".lower()
            account_id = f"miauth:{handle}"

            cookie_str = self._create_session_for_account(account_id, handle, display_name, avatar_url, host)
            self._send_json(200, {
                "account": {
                    "accountId": account_id,
                    "handle": handle,
                    "name": display_name,
                    "avatarUrl": avatar_url,
                    "instance": host
                }
            }, set_cookie=cookie_str)
            return

        # 3. デモ体験用同期IDログイン
        if path == "/api/demo-login":
            sync_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(body.get("syncId", "")))
            if not sync_id:
                sync_id = "demo-" + uuid.uuid4().hex[:8]
            handle = f"@{sync_id}@demo.local"
            account_id = f"demo:{sync_id.lower()}"
            cookie_str = self._create_session_for_account(account_id, handle, f"Demo ({sync_id})", "", "demo.local")
            self._send_json(200, {
                "account": {
                    "accountId": account_id,
                    "handle": handle,
                    "name": f"Demo ({sync_id})",
                    "avatarUrl": "",
                    "instance": "demo.local"
                }
            }, set_cookie=cookie_str)
            return

        # 4. 服薬・サプリ登録 / 更新 API
        if path == "/api/medications":
            account = self._get_authenticated_account()
            if not account:
                self._send_json(401, {"error": "ログインが必要です"})
                return

            items = body.get("items", [])
            if not isinstance(items, list) or not items:
                self._send_json(400, {"error": "登録データが空です"})
                return

            now = int(time.time())
            conn = get_db()
            try:
                cur = conn.cursor()
                for item in items:
                    med_id = str(item.get("id") or f"med_{uuid.uuid4().hex[:12]}")
                    name = str(item.get("name", "")).strip()
                    dosage = str(item.get("dosage", "")).strip()
                    date_str = str(item.get("date", "")).strip()
                    time_str = str(item.get("time", "")).strip()
                    color = str(item.get("color", "#e33b67")).strip()
                    taken = 1 if item.get("taken") else 0

                    if not name or not date_str or not time_str:
                        continue

                    cur.execute("""
                        INSERT INTO medications (id, account_id, name, dosage, date, time, color, taken, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            name = excluded.name,
                            dosage = excluded.dosage,
                            date = excluded.date,
                            time = excluded.time,
                            color = excluded.color,
                            taken = excluded.taken,
                            updated_at = excluded.updated_at
                        WHERE medications.account_id = excluded.account_id
                    """, (med_id, account["account_id"], name, dosage, date_str, time_str, color, taken, now))
                conn.commit()
            finally:
                conn.close()

            meds = self._list_medications(account["account_id"])
            self._send_json(200, {"medications": meds})
            return

        # 5. ログアウト API
        if path == "/api/logout":
            raw_cookie = self.headers.get("Cookie", "")
            if raw_cookie:
                jar = cookies.SimpleCookie()
                jar.load(raw_cookie)
                if "medisync_session" in jar:
                    token = jar["medisync_session"].value
                    conn = get_db()
                    try:
                        conn.execute("DELETE FROM sessions WHERE session_token = ?", (token,))
                        conn.commit()
                    finally:
                        conn.close()

            expired_cookie = "medisync_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            self._send_json(200, {"ok": True}, set_cookie=expired_cookie)
            return

        self._send_json(404, {"error": "Not Found"})

    # --------------------------------------------------------------------------
    # DELETE リクエスト処理 (服薬予定削除)
    # --------------------------------------------------------------------------
    def do_DELETE(self):
        # 日本以外からのアクセスを禁止
        if not self._enforce_japan_only():
            return

        parsed = urlparse(self.path)
        if parsed.path != "/api/medications":
            self._send_json(404, {"error": "Not Found"})
            return

        account = self._get_authenticated_account()
        if not account:
            self._send_json(401, {"error": "ログインが必要です"})
            return

        qs = parse_qs(parsed.query)
        med_id = qs.get("id", [""])[0]
        if not med_id:
            self._send_json(400, {"error": "削除対象の id が指定されていません"})
            return

        conn = get_db()
        try:
            conn.execute(
                "DELETE FROM medications WHERE id = ? AND account_id = ?",
                (med_id, account["account_id"])
            )
            conn.commit()
        finally:
            conn.close()

        meds = self._list_medications(account["account_id"])
        self._send_json(200, {"medications": meds})


# ==============================================================================
# エントリーポイント
# ==============================================================================
def main():
    init_db()
    server = HTTPServer((HOST, PORT), MediSyncRequestHandler)
    print("============================================================")
    print(f" MediSync サーバーを起動しました: http://localhost:{PORT}")
    print(f" アクセス制限: 日本国内 (JP) のみ許可")
    print(f" UIファイル: {HTML_FILE}")
    print(f" データベース: {os.path.abspath(DB_PATH)}")
    print(" 終了するには Ctrl+C を押してください")
    print("============================================================")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nサーバーを停止しました。")
        server.server_close()


if __name__ == "__main__":
    main()
