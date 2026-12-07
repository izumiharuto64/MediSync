"""
MediSync — ウェブ服薬管理 バックエンドサーバー (FastAPI)

主な機能:
1. GDPR適用国（EU/EEA）からのアクセス禁止ミドルウェア・エンドポイント（HTTP 451 Unavailable For Legal Reasons）
2. MiAuth 認証セッションの開始・検証・ログアウト
3. アカウント単位での服薬スケジュール（「その一回」／「繰り返す」）および服薬ログの保存・取得・セッション間同期
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import quote

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# =============================================================================
# 1. 定数・GDPR地域マスター定義
# =============================================================================

# GDPR適用対象（EU加盟国 + EEA：ノルウェー、アイスランド、リヒテンシュタイン）
GDPR_COUNTRY_CODES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
    "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
    "PL", "PT", "RO", "SK", "SI", "ES", "SE",
    "NO", "IS", "LI",
}

# タイムゾーン文字列からGDPR適用地域を推定するためのマッピング
GDPR_TIMEZONE_PREFIXES = (
    "Europe/Vienna",
    "Europe/Brussels",
    "Europe/Sofia",
    "Europe/Zagreb",
    "Europe/Nicosia",
    "Europe/Prague",
    "Europe/Copenhagen",
    "Europe/Tallinn",
    "Europe/Helsinki",
    "Europe/Mariehamn",
    "Europe/Paris",
    "Europe/Berlin",
    "Europe/Busingen",
    "Europe/Athens",
    "Europe/Budapest",
    "Europe/Dublin",
    "Europe/Rome",
    "Europe/Riga",
    "Europe/Vilnius",
    "Europe/Luxembourg",
    "Europe/Malta",
    "Europe/Amsterdam",
    "Europe/Warsaw",
    "Europe/Lisbon",
    "Europe/Bucharest",
    "Europe/Bratislava",
    "Europe/Ljubljana",
    "Europe/Madrid",
    "Europe/Stockholm",
    "Europe/Oslo",
    "Atlantic/Reykjavik",
    "Europe/Vaduz",
)

DATA_DIR = Path(os.environ.get("MEDISYNC_DATA_DIR", "./medisync_data"))
DATA_FILE = DATA_DIR / "store.json"


# =============================================================================
# 2. Pydantic スキーマ定義
# =============================================================================

class MiAuthStartRequest(BaseModel):
    """MiAuth 認証セッション開始リクエスト"""
    host: str = Field(..., min_length=1, max_length=253, description="Misskeyインスタンスホスト名 (例: misskey.io)")
    username: str = Field(..., min_length=1, max_length=100, description="Misskeyユーザー名")
    permission: str = Field(default="read:account", max_length=200, description="要求権限")


class MiAuthApproveRequest(BaseModel):
    """MiAuth 認証承認コールバックリクエスト"""
    session_token: str = Field(..., min_length=4, max_length=200)
    host: Optional[str] = None
    username: Optional[str] = None


class MedicationSchedule(BaseModel):
    """服薬スケジュール（「その一回」または「繰り返す」）"""
    id: str = Field(..., min_length=1, max_length=100)
    name: str = Field(..., min_length=1, max_length=200)
    dosage: str = Field(default="1錠", max_length=100)
    dateStr: str = Field(..., min_length=8, max_length=20, description="開始日または単発対象日 (YYYY-MM-DD)")
    time: str = Field(default="08:00", min_length=3, max_length=10, description="服薬時刻 (HH:MM)")
    repeatMode: Literal["once", "repeat"] = Field(default="once")
    repeatFrequency: Literal["daily", "weekly", "custom_days"] = Field(default="daily")
    repeatDays: List[int] = Field(default_factory=lambda: [1, 2, 3, 4, 5, 6, 0])
    colorId: Literal["rose", "purple", "teal", "amber"] = Field(default="rose")
    notes: str = Field(default="", max_length=500)


class IntakeLogEntry(BaseModel):
    """日付ごとの服薬記録ステータス"""
    status: Literal["pending", "taken", "skipped"] = "pending"
    updatedAt: Optional[int] = None


class AccountSyncPayload(BaseModel):
    """アカウント単位の服薬データ同期ペイロード"""
    medications: List[MedicationSchedule] = Field(default_factory=list)
    intakeLogs: Dict[str, IntakeLogEntry] = Field(default_factory=dict)
    updatedAt: Optional[int] = None


# =============================================================================
# 3. 永続化ストア管理（スレッドセーフ）
# =============================================================================

class MediSyncStore:
    """JSONファイル＋メモリキャッシュによるセッション・アカウントデータストア"""

    def __init__(self, file_path: Path) -> None:
        self.file_path = file_path
        self.lock = threading.RLock()
        self.data: Dict[str, Any] = {
            "pending_miauth": {},   # session_token -> pending auth info
            "sessions": {},         # bearer_token -> session info
            "accounts": {},         # handle ("@user@host") -> { medications, intakeLogs, updatedAt, revision }
        }
        self._load_from_disk()

    def _load_from_disk(self) -> None:
        with self.lock:
            try:
                self.file_path.parent.mkdir(parents=True, exist_ok=True)
                if self.file_path.exists():
                    raw = self.file_path.read_text(encoding="utf-8")
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        self.data["pending_miauth"] = parsed.get("pending_miauth", {})
                        self.data["sessions"] = parsed.get("sessions", {})
                        self.data["accounts"] = parsed.get("accounts", {})
            except Exception as exc:
                print(f"[MediSync Store] Failed to load data file: {exc}")

    def _save_to_disk(self) -> None:
        with self.lock:
            try:
                self.file_path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = self.file_path.with_suffix(".tmp")
                tmp_path.write_text(
                    json.dumps(self.data, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                tmp_path.replace(self.file_path)
            except Exception as exc:
                print(f"[MediSync Store] Failed to save data file: {exc}")

    @staticmethod
    def normalize_handle(username: str, host: str) -> str:
        clean_user = username.strip().lstrip("@").lower()
        clean_host = host.strip().lower().removeprefix("https://").removeprefix("http://").rstrip("/")
        return f"@{clean_user}@{clean_host}"

    def _default_account_record(self, handle: str) -> Dict[str, Any]:
        now_ms = int(time.time() * 1000)
        return {
            "handle": handle,
            "medications": [
                {
                    "id": "med_sample_1",
                    "name": "アムロジピン 5mg",
                    "dosage": "1錠",
                    "dateStr": "2026-12-07",
                    "time": "08:00",
                    "repeatMode": "repeat",
                    "repeatFrequency": "daily",
                    "repeatDays": [1, 2, 3, 4, 5, 6, 0],
                    "colorId": "purple",
                    "notes": "朝食後に水で服用",
                },
                {
                    "id": "med_sample_2",
                    "name": "ビタミンD3 + 亜鉛",
                    "dosage": "1粒",
                    "dateStr": "2026-12-07",
                    "time": "21:30",
                    "repeatMode": "repeat",
                    "repeatFrequency": "daily",
                    "repeatDays": [1, 2, 3, 4, 5, 6, 0],
                    "colorId": "rose",
                    "notes": "就寝前ルーティン",
                },
            ],
            "intakeLogs": {},
            "updatedAt": now_ms,
            "revision": 1,
        }

    def create_miauth_session(self, host: str, username: str, permission: str) -> Dict[str, Any]:
        with self.lock:
            clean_host = host.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
            clean_user = username.strip().lstrip("@")
            handle = self.normalize_handle(clean_user, clean_host)
            session_token = f"miauth-{secrets.token_urlsafe(12)}"
            now_ms = int(time.time() * 1000)
            auth_url = (
                f"https://{clean_host}/miauth/{quote(session_token)}"
                f"?name=MediSync&permission={quote(permission)}"
            )
            record = {
                "sessionToken": session_token,
                "host": clean_host,
                "username": clean_user,
                "handle": handle,
                "permission": permission,
                "authUrl": auth_url,
                "createdAt": now_ms,
                "approved": False,
            }
            self.data["pending_miauth"][session_token] = record
            self._save_to_disk()
            return record

    def approve_miauth_session(
        self,
        session_token: str,
        fallback_host: Optional[str] = None,
        fallback_username: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.lock:
            pending = self.data["pending_miauth"].get(session_token)
            if pending:
                host = pending["host"]
                username = pending["username"]
                handle = pending["handle"]
                pending["approved"] = True
            else:
                if not fallback_host or not fallback_username:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="指定されたMiAuthセッションが見つかりません。",
                    )
                host = fallback_host.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
                username = fallback_username.strip().lstrip("@")
                handle = self.normalize_handle(username, host)

            now_ms = int(time.time() * 1000)
            access_token = f"ms_sess_{secrets.token_urlsafe(24)}"
            session_info = {
                "accessToken": access_token,
                "sessionToken": session_token,
                "host": host,
                "username": username,
                "handle": handle,
                "loggedInAt": now_ms,
            }
            self.data["sessions"][access_token] = session_info

            if handle not in self.data["accounts"]:
                self.data["accounts"][handle] = self._default_account_record(handle)

            self._save_to_disk()
            return {
                "session": session_info,
                "accountData": self.data["accounts"][handle],
            }

    def get_session_by_token(self, token: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            return self.data["sessions"].get(token)

    def revoke_session(self, token: str) -> None:
        with self.lock:
            if token in self.data["sessions"]:
                del self.data["sessions"][token]
                self._save_to_disk()

    def get_account_data(self, handle: str) -> Dict[str, Any]:
        with self.lock:
            norm_handle = handle.strip().lower()
            if norm_handle not in self.data["accounts"]:
                self.data["accounts"][norm_handle] = self._default_account_record(norm_handle)
                self._save_to_disk()
            return self.data["accounts"][norm_handle]

    def save_account_data(self, handle: str, payload: AccountSyncPayload) -> Dict[str, Any]:
        with self.lock:
            norm_handle = handle.strip().lower()
            current = self.data["accounts"].get(norm_handle) or self._default_account_record(norm_handle)
            now_ms = int(time.time() * 1000)
            logs_dict = {
                k: v.model_dump() for k, v in (payload.intakeLogs or {}).items()
            }
            updated_record = {
                "handle": norm_handle,
                "medications": [m.model_dump() for m in payload.medications],
                "intakeLogs": logs_dict,
                "updatedAt": payload.updatedAt or now_ms,
                "revision": int(current.get("revision", 0)) + 1,
            }
            self.data["accounts"][norm_handle] = updated_record
            self._save_to_disk()
            return updated_record


store = MediSyncStore(DATA_FILE)


# =============================================================================
# 4. GDPR 適用国判定ヘルパー
# =============================================================================

def evaluate_gdpr_region(
    country_code: Optional[str] = None,
    timezone_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    リクエストヘッダやクエリパラメータから地域を判定し、GDPR適用国かどうかを返す。
    GDPR適用国（EU/EEA）の場合はアクセス禁止（is_gdpr=True）となる。
    """
    code = (country_code or "").strip().upper()
    tz = (timezone_name or "").strip()

    if code in GDPR_COUNTRY_CODES:
        return {
            "countryCode": code,
            "timezone": tz or None,
            "isGdpr": True,
            "reason": f"GDPR適用地域 ({code}) からのアクセスは禁止されています。",
        }

    if tz and any(tz.startswith(prefix) for prefix in GDPR_TIMEZONE_PREFIXES):
        return {
            "countryCode": code or "EU",
            "timezone": tz,
            "isGdpr": True,
            "reason": f"GDPR適用タイムゾーン ({tz}) からのアクセスは禁止されています。",
        }

    return {
        "countryCode": code or "JP",
        "timezone": tz or "Asia/Tokyo",
        "isGdpr": False,
        "reason": None,
    }


def extract_region_from_request(request: Request) -> Dict[str, Any]:
    """リクエストのヘッダ・クエリから国コード／タイムゾーンを抽出してGDPR判定を行う"""
    country_header = (
        request.headers.get("X-Country-Code")
        or request.headers.get("CF-IPCountry")
        or request.headers.get("X-Geo-Country")
        or request.query_params.get("country")
    )
    tz_header = (
        request.headers.get("X-Timezone")
        or request.query_params.get("timezone")
    )
    return evaluate_gdpr_region(country_header, tz_header)


# =============================================================================
# 5. FastAPI アプリケーション＆認証依存関係
# =============================================================================

app = FastAPI(
    title="MediSync Backend API",
    description="MiAuth認証・アカウントセッション同期・GDPR適用国アクセス制御を備えたウェブ服薬管理API",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def gdpr_access_control_middleware(request: Request, call_next):
    """
    全エンドポイントに対してGDPR適用国からのアクセス禁止を強制するミドルウェア。
    GDPR適用国と判定された場合は HTTP 451 Unavailable For Legal Reasons を返す。
    """
    region_info = extract_region_from_request(request)
    request.state.region_info = region_info
    if region_info["isGdpr"]:
        return JSONResponse(
            status_code=status.HTTP_451_UNAVAILABLE_FOR_LEGAL_REASONS,
            content={
                "error": "GDPR_ACCESS_FORBIDDEN",
                "message": "GDPR適用国からのアクセスは禁止されています。",
                "detail": region_info,
            },
        )
    return await call_next(request)


def get_current_session(
    authorization: Optional[str] = Header(default=None),
    x_miauth_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    """Authorization: Bearer <token> または X-MiAuth-Token からログインセッションを取得する"""
    token: Optional[str] = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif x_miauth_token:
        token = x_miauth_token.strip()

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MiAuthセッションが未認証です。ログインしてください。",
        )

    session = store.get_session_by_token(token)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="セッションが無効または期限切れです。再ログインしてください。",
        )
    return session


# =============================================================================
# 6. エンドポイント定義
# =============================================================================

@app.get("/health")
def health_check(request: Request) -> Dict[str, Any]:
    """ヘルスチェックおよび現在の地域判定ステータス返却"""
    return {
        "status": "ok",
        "service": "MediSync Backend",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "region": getattr(request.state, "region_info", {"isGdpr": False}),
    }


@app.get("/api/region/check")
def check_region_endpoint(
    request: Request,
    country: Optional[str] = Query(default=None),
    timezone: Optional[str] = Query(default=None),
) -> Dict[str, Any]:
    """指定された国コード・タイムゾーンのGDPR適用判定を返す"""
    header_info = getattr(request.state, "region_info", {})
    effective_country = country or header_info.get("countryCode")
    effective_tz = timezone or header_info.get("timezone")
    result = evaluate_gdpr_region(effective_country, effective_tz)
    return {
        "allowed": not result["isGdpr"],
        **result,
    }


@app.post("/api/auth/miauth/start")
def start_miauth(req: MiAuthStartRequest) -> Dict[str, Any]:
    """MiAuth 認証セッションを開始し、認証URLとセッションIDを発行する"""
    record = store.create_miauth_session(
        host=req.host,
        username=req.username,
        permission=req.permission,
    )
    return {
        "ok": True,
        **record,
    }


@app.post("/api/auth/miauth/approve")
def approve_miauth(req: MiAuthApproveRequest) -> Dict[str, Any]:
    """MiAuth 認証を承認し、アカウントセッションと同期済みの服薬データを返す"""
    approved = store.approve_miauth_session(
        session_token=req.session_token,
        fallback_host=req.host,
        fallback_username=req.username,
    )
    return {
        "ok": True,
        "accessToken": approved["session"]["accessToken"],
        "session": approved["session"],
        "accountData": approved["accountData"],
    }


@app.get("/api/auth/session")
def get_auth_session(session: Dict[str, Any] = Depends(get_current_session)) -> Dict[str, Any]:
    """現在のログインセッション情報と最新アカウント同期データを取得する"""
    account_data = store.get_account_data(session["handle"])
    return {
        "ok": True,
        "session": session,
        "accountData": account_data,
    }


@app.post("/api/auth/logout")
def logout_auth(
    request: Request,
    session: Dict[str, Any] = Depends(get_current_session),
) -> Dict[str, Any]:
    """現在のセッションを無効化（ログアウト）する"""
    auth_header = request.headers.get("Authorization", "")
    token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else (request.headers.get("X-MiAuth-Token") or "")
    if token:
        store.revoke_session(token)
    return {
        "ok": True,
        "message": "ログアウトしました。",
    }


@app.get("/api/sync/account")
def pull_account_sync(session: Dict[str, Any] = Depends(get_current_session)) -> Dict[str, Any]:
    """ログイン中アカウントの服薬スケジュール・服薬ログを取得する（別セッション／別タブ同期用）"""
    account_data = store.get_account_data(session["handle"])
    return {
        "ok": True,
        "handle": session["handle"],
        "accountData": account_data,
    }


@app.put("/api/sync/account")
def push_account_sync(
    payload: AccountSyncPayload,
    session: Dict[str, Any] = Depends(get_current_session),
) -> Dict[str, Any]:
    """ログイン中アカウントの服薬スケジュール・服薬ログを保存し、最新リビジョンを返す"""
    saved = store.save_account_data(session["handle"], payload)
    return {
        "ok": True,
        "handle": session["handle"],
        "accountData": saved,
    }


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
