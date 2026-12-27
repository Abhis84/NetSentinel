"""REST API router for the full Wireshark 4.x Companion Utilities, Stats, Profiles & Extensibility suite."""

from __future__ import annotations

import base64
import json
import re
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select, update
from sqlalchemy.orm import Session

from backend.capture import wireshark_engine as ws_eng
from backend.capture import wireshark_suite as suite
from backend.capture.pcap_analyzer import analyze_pcap_file
from backend.capture.sharkd_client import SharkdError, sharkd_pool
from backend.config import settings
from backend.database import get_db
from backend.models import (
    CaptureSession,
    ConfigProfile,
    DecryptionKey,
    LuaScript,
    PacketBookmark,
    SavedFilter,
    UATEntry,
)

router = APIRouter(prefix="/api/suite", tags=["wireshark-suite"])


# --- Request Schemas ---

class SavedFilterIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    expression: str = Field(..., min_length=1, max_length=2000)
    is_macro: bool = False
    description: str = ""


class DecryptionKeyIn(BaseModel):
    protocol: str = Field(..., max_length=32)
    name: str = Field(..., max_length=120)
    key_type: str = Field(..., max_length=48)
    key_value: str = Field(..., min_length=1)
    enabled: bool = True
    notes: str = ""


class ProfileIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    parent_name: str | None = None
    settings_json: str = "{}"
    auto_switch_rule: str = ""


class UATEntryIn(BaseModel):
    table_name: str = Field(..., max_length=80)
    key: str = Field(..., max_length=120)
    value: str
    enabled: bool = True
    comment: str = ""


class LuaScriptIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = ""
    code: str = Field(..., min_length=1)


class EditcapRequest(BaseModel):
    session_id: int
    operation: str  # strip_metadata | dedup | time_shift | slice | compress_gz
    param: str = ""


class MergecapRequest(BaseModel):
    session_ids: list[int]


class Text2PcapRequest(BaseModel):
    name: str = "Imported Hex Dump"
    hex_dump: str
    dummy_proto: str = "eth"


class JsoncPayload(BaseModel):
    content: str


class GeoLookupRequest(BaseModel):
    ips: list[str]


def _resolve_pcap(db: Session, session_id: int | None) -> tuple[CaptureSession, Path]:
    if session_id is None:
        sess = db.scalar(
            select(CaptureSession)
            .where(CaptureSession.pcap_path.is_not(None))
            .order_by(desc(CaptureSession.started_at))
        )
    else:
        sess = db.get(CaptureSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="No capture session with a PCAP file found.")
    try:
        return sess, ws_eng.resolve_session_pcap(sess.pcap_path)
    except Exception as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# --- 1. Companion CLI Inventory, Process Attribution, GeoIP ---

@router.get("/cli-inventory")
def cli_inventory():
    return suite.get_cli_inventory()


@router.get("/processes")
def host_processes():
    return {"items": suite.get_host_process_map()}


@router.post("/geoip")
def geoip_lookup(payload: GeoLookupRequest):
    return suite.run_mmdbresolve(payload.ips)


# --- 2. capinfos / editcap / mergecap / reordercap / text2pcap ---

@router.get("/capinfos/{session_id}")
def capinfos(session_id: int, db: Session = Depends(get_db)):
    _sess, pcap = _resolve_pcap(db, session_id)
    return suite.run_capinfos(pcap)


@router.post("/editcap")
def editcap_op(payload: EditcapRequest, db: Session = Depends(get_db)):
    sess, pcap = _resolve_pcap(db, payload.session_id)
    try:
        out_path, out_name = suite.run_editcap(pcap, payload.operation, payload.param)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if out_name.endswith(".gz"):
        return FileResponse(path=str(out_path), filename=out_name, media_type="application/gzip")
    new_sess, stats = analyze_pcap_file(db, out_path, f"editcap ({payload.operation}): {sess.name}", "upload")
    return {"session_id": new_sess.id, "file_name": out_name, "stats": stats}


@router.post("/mergecap")
def mergecap_op(payload: MergecapRequest, db: Session = Depends(get_db)):
    paths = [_resolve_pcap(db, sid)[1] for sid in payload.session_ids]
    try:
        out_path, out_name = suite.run_mergecap(paths)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    new_sess, stats = analyze_pcap_file(db, out_path, f"Merged ({len(paths)} captures)", "upload")
    return {"session_id": new_sess.id, "file_name": out_name, "stats": stats}


@router.post("/reordercap/{session_id}")
def reordercap_op(session_id: int, db: Session = Depends(get_db)):
    sess, pcap = _resolve_pcap(db, session_id)
    try:
        out_path, out_name = suite.run_reordercap(pcap)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    new_sess, stats = analyze_pcap_file(db, out_path, f"Reordered: {sess.name}", "upload")
    return {"session_id": new_sess.id, "file_name": out_name, "stats": stats}


@router.post("/text2pcap")
def text2pcap_op(payload: Text2PcapRequest, db: Session = Depends(get_db)):
    try:
        out_path, out_name = suite.run_text2pcap(payload.hex_dump, payload.dummy_proto)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    new_sess, stats = analyze_pcap_file(db, out_path, f"text2pcap: {payload.name}", "upload")
    return {"session_id": new_sess.id, "file_name": out_name, "stats": stats}


# --- 3. Graphing, Stats Modules, Packet Diagram, Find, Export ---

@router.get("/io-graph")
def io_graph(
    session_id: int | None = Query(default=None),
    interval: float = Query(default=1.0, ge=0.1, le=60.0),
    filter: str = Query(default=""),
    sma: int = Query(default=3, ge=2, le=15),
    ewma: float = Query(default=0.35, ge=0.05, le=0.95),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    return {"session_id": sess.id, **suite.get_io_graph(pcap, interval, filter, sma, ewma)}


@router.get("/plots")
def plots(
    session_id: int | None = Query(default=None),
    stream_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    return {"session_id": sess.id, **suite.get_scatter_and_tcp_graph(pcap, stream_id)}


@router.get("/stats/catalog")
def stats_catalog():
    return {
        "modules": [
            {"key": k, "label": v["label"], "category": v["category"], "tap": v["tap"]}
            for k, v in suite.STAT_MODULES.items()
        ]
    }


@router.get("/stats/{module_key}")
def run_stat_module(
    module_key: str,
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    try:
        return {"session_id": sess.id, **suite.get_stat_module(pcap, module_key)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/diagram/{frame_number}")
def packet_diagram(
    frame_number: int,
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    data = ws_eng.dissect_frame(pcap, frame_number)
    return {
        "session_id": sess.id,
        "frame_number": frame_number,
        "diagram": suite.build_packet_diagram(data["layers"]),
    }


@router.get("/checksums")
def checksums(session_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    sess, pcap = _resolve_pcap(db, session_id)
    return {"session_id": sess.id, "checksums": suite.checksum_status_summary(pcap)}


@router.get("/find")
def find_packet(
    session_id: int | None = Query(default=None),
    search_type: str = Query(default="display_filter"),  # display_filter | string | hex | frame
    q: str = Query(default=""),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    return {"session_id": sess.id, **suite.find_packets(pcap, search_type, q)}


@router.get("/export-packets")
def export_packets(
    format: str = Query(default="json"),
    session_id: int | None = Query(default=None),
    filter: str = Query(default=""),
    db: Session = Depends(get_db),
):
    _sess, pcap = _resolve_pcap(db, session_id)
    try:
        out_path, out_name, mime = suite.export_packets_format(pcap, format, filter)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return FileResponse(path=str(out_path), filename=out_name, media_type=mime)


@router.get("/export-objects")
def export_objects(
    protocol: str = Query(default="http"),
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    try:
        return {"session_id": sess.id, **suite.export_objects_summary(pcap, protocol)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- 4. Saved Filters & Macros ---

@router.get("/filters")
def list_filters(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(SavedFilter).order_by(SavedFilter.name)).all())
    return {
        "items": [
            {"id": r.id, "name": r.name, "expression": r.expression, "is_macro": r.is_macro, "description": r.description}
            for r in rows
        ]
    }


@router.post("/filters")
def save_filter(payload: SavedFilterIn, db: Session = Depends(get_db)):
    obj = SavedFilter(**payload.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return {"id": obj.id, "name": obj.name, "expression": obj.expression, "is_macro": obj.is_macro, "description": obj.description}


@router.delete("/filters/{filter_id}")
def delete_filter(filter_id: int, db: Session = Depends(get_db)):
    obj = db.get(SavedFilter, filter_id)
    if not obj:
        raise HTTPException(status_code=404, detail="Filter not found.")
    db.delete(obj)
    db.commit()
    return {"deleted": filter_id}


# --- 5. Decryption Key Management ---

@router.get("/decryption-keys")
def list_keys(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(DecryptionKey).order_by(DecryptionKey.protocol, DecryptionKey.name)).all())
    return {
        "items": [
            {
                "id": r.id,
                "protocol": r.protocol,
                "name": r.name,
                "key_type": r.key_type,
                "key_value_masked": (r.key_value[:4] + "••••" + r.key_value[-2:]) if len(r.key_value) > 8 else "••••••",
                "enabled": r.enabled,
                "notes": r.notes,
            }
            for r in rows
        ]
    }


@router.post("/decryption-keys")
def add_key(payload: DecryptionKeyIn, db: Session = Depends(get_db)):
    obj = DecryptionKey(**payload.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return {"id": obj.id, "protocol": obj.protocol, "name": obj.name, "enabled": obj.enabled}


@router.delete("/decryption-keys/{key_id}")
def delete_key(key_id: int, db: Session = Depends(get_db)):
    obj = db.get(DecryptionKey, key_id)
    if not obj:
        raise HTTPException(status_code=404, detail="Key not found.")
    db.delete(obj)
    db.commit()
    return {"deleted": key_id}


# --- 6. JSONC Coloring Rules & Theme Config ---

@router.get("/coloring-rules")
def get_coloring_rules():
    path = suite.get_coloring_rules_file()
    raw = path.read_text(encoding="utf-8")
    return {"content": raw, "rules": suite.parse_jsonc(raw)}


@router.put("/coloring-rules")
def save_coloring_rules(payload: JsoncPayload):
    try:
        parsed = suite.parse_jsonc(payload.content)
        if not isinstance(parsed, list):
            raise ValueError("Coloring rules must be a JSONC array.")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSONC: {exc}") from exc
    suite.get_coloring_rules_file().write_text(payload.content, encoding="utf-8")
    return {"saved": True, "rules": parsed}


@router.get("/theme")
def get_theme_config():
    path = suite.get_theme_file()
    raw = path.read_text(encoding="utf-8")
    return {"content": raw, "theme": suite.parse_jsonc(raw)}


@router.put("/theme")
def save_theme_config(payload: JsoncPayload):
    try:
        parsed = suite.parse_jsonc(payload.content)
        if not isinstance(parsed, dict):
            raise ValueError("Theme config must be a JSONC object.")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSONC: {exc}") from exc
    suite.get_theme_file().write_text(payload.content, encoding="utf-8")
    return {"saved": True, "theme": parsed}


# --- 7. Configuration Profiles & User Accessible Tables (UAT) ---

@router.get("/profiles")
def list_profiles(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(ConfigProfile).order_by(ConfigProfile.name)).all())
    return {
        "items": [
            {
                "id": r.id,
                "name": r.name,
                "parent_name": r.parent_name,
                "settings": json.loads(r.settings_json or "{}"),
                "is_active": r.is_active,
                "auto_switch_rule": r.auto_switch_rule,
            }
            for r in rows
        ]
    }


@router.post("/profiles")
def create_profile(payload: ProfileIn, db: Session = Depends(get_db)):
    try:
        json.loads(payload.settings_json)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid settings_json: {exc}") from exc
    obj = ConfigProfile(**payload.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return {"id": obj.id, "name": obj.name, "parent_name": obj.parent_name}


@router.post("/profiles/{profile_id}/activate")
def activate_profile(profile_id: int, db: Session = Depends(get_db)):
    obj = db.get(ConfigProfile, profile_id)
    if not obj:
        raise HTTPException(status_code=404, detail="Profile not found.")
    db.execute(update(ConfigProfile).values(is_active=False))
    obj.is_active = True
    db.commit()
    return {"active": obj.name}


@router.get("/uat")
def list_uat(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(UATEntry).order_by(UATEntry.table_name, UATEntry.key)).all())
    return {
        "items": [
            {"id": r.id, "table_name": r.table_name, "key": r.key, "value": r.value, "enabled": r.enabled, "comment": r.comment}
            for r in rows
        ]
    }


@router.post("/uat")
def add_uat(payload: UATEntryIn, db: Session = Depends(get_db)):
    obj = UATEntry(**payload.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return {"id": obj.id, "table_name": obj.table_name, "key": obj.key}


@router.delete("/uat/{entry_id}")
def delete_uat(entry_id: int, db: Session = Depends(get_db)):
    obj = db.get(UATEntry, entry_id)
    if not obj:
        raise HTTPException(status_code=404, detail="UAT entry not found.")
    db.delete(obj)
    db.commit()
    return {"deleted": entry_id}


# --- 8. Lua Dissector Scripts & Runner ---

@router.get("/lua")
def list_lua(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(LuaScript).order_by(LuaScript.name)).all())
    items = []
    for r in rows:
        p = (settings.lua_scripts_path / r.file_name).resolve()
        code = p.read_text(encoding="utf-8") if p.is_file() else ""
        items.append({"id": r.id, "name": r.name, "file_name": r.file_name, "description": r.description, "enabled": r.enabled, "code": code})
    return {"items": items}


@router.post("/lua")
def save_lua(payload: LuaScriptIn, db: Session = Depends(get_db)):
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", payload.name.lower())[:50] or "script"
    fname = f"{safe_slug}.lua"
    target = (settings.lua_scripts_path / fname).resolve()
    target.write_text(payload.code, encoding="utf-8")
    existing = db.scalar(select(LuaScript).where(LuaScript.name == payload.name))
    if existing:
        existing.file_name = fname
        existing.description = payload.description
        db.commit()
        db.refresh(existing)
        return {"id": existing.id, "name": existing.name, "file_name": fname}
    obj = LuaScript(name=payload.name, file_name=fname, description=payload.description, enabled=True)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return {"id": obj.id, "name": obj.name, "file_name": fname}


@router.post("/lua/{script_id}/run")
def run_lua(script_id: int, session_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    script = db.get(LuaScript, script_id)
    if not script:
        raise HTTPException(status_code=404, detail="Lua script not found.")
    script_path = (settings.lua_scripts_path / script.file_name).resolve()
    if not script_path.is_file():
        raise HTTPException(status_code=404, detail="Lua script file missing on disk.")
    _sess, pcap = _resolve_pcap(db, session_id)
    return suite.run_lua_script(script_path, pcap)


# --- 9. Phase 2 Persistent sharkd Routes (Keys Upload, Follow, EO/RTP, Graphs, Conf, Plugins) ---

def _active_sharkd_prefs(db: Session, session_id: int | None = None) -> dict[str, str]:
    """Return decryption prefs strictly for the specified session_id or explicitly pinned profile keys."""
    stmt = select(DecryptionKey).where(DecryptionKey.enabled.is_(True))
    if session_id is not None:
        stmt = stmt.where((DecryptionKey.session_id == session_id) | (DecryptionKey.pin_to_profile.is_(True)))
    else:
        stmt = stmt.where(DecryptionKey.pin_to_profile.is_(True))
    keys = list(db.scalars(stmt).all())
    prefs: dict[str, str] = {}
    for k in keys:
        proto = (k.protocol or "").lower()
        ktype = (k.key_type or "").lower()
        val = (k.key_value or "").strip()
        if not val:
            continue
        if proto == "tls" and ktype == "keylog_file":
            prefs["tls.keylog_file"] = val
        elif proto == "wlan" and ktype in ("wpa-pwd", "wpa-psk", "wep"):
            prefs["wlan.enable_decryption"] = "TRUE"
        elif proto == "kerberos" and ktype == "keytab":
            prefs["kerberos.file"] = val
    return prefs


@router.post("/keys")
async def upload_key_file(
    protocol: str = Form(...),
    name: str = Form(...),
    key_type: str = Form(default="keylog_file"),
    session_id: int | None = Form(default=None),
    pin_to_profile: bool = Form(default=False),
    auto_clear_on_session_end: bool = Form(default=True),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Store SSLKEYLOGFILE, RSA private key, or PSK file inside restricted data/keys/ (0600)."""
    data = await file.read(5 * 1024 * 1024)
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded key file is empty.")
    safe_stem = re.sub(r"[^a-zA-Z0-9_-]", "_", Path(file.filename or "key").stem)[:40] or "key"
    dest = (settings.keys_path / f"{safe_stem}_{uuid.uuid4().hex[:8]}.key").resolve()
    if dest.parent != settings.keys_path.resolve():
        raise HTTPException(status_code=400, detail="Invalid key path.")
    dest.write_bytes(data)
    try:
        dest.chmod(0o600)
    except OSError:
        pass
    obj = DecryptionKey(
        session_id=session_id,
        pin_to_profile=bool(pin_to_profile),
        auto_clear_on_session_end=bool(auto_clear_on_session_end),
        protocol=protocol.lower().strip(),
        name=name.strip()[:120],
        key_type=key_type.strip()[:48],
        key_value=str(dest),
        enabled=True,
        notes=f"Uploaded key file: {Path(file.filename or '').name} (bytes={len(data)})",
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return {
        "id": obj.id,
        "session_id": obj.session_id,
        "pin_to_profile": obj.pin_to_profile,
        "auto_clear_on_session_end": obj.auto_clear_on_session_end,
        "protocol": obj.protocol,
        "name": obj.name,
        "stored_path": dest.name,
        "enabled": obj.enabled,
    }


@router.get("/keys/session/{session_id}/status")
def session_decryption_status(session_id: int, db: Session = Depends(get_db)):
    prefs = _active_sharkd_prefs(db, session_id)
    has_key = "tls.keylog_file" in prefs or "wlan.enable_decryption" in prefs
    return {
        "session_id": session_id,
        "badge": "Decrypted (Key Attached)" if has_key else "Encrypted (Metadata Only)",
        "decryption": {
            "enabled": has_key,
            "keylog_path": Path(prefs["tls.keylog_file"]).name if "tls.keylog_file" in prefs else None,
            "redact_sensitive_headers": settings.decryption_redact_sensitive_headers,
            "auto_clear_on_session_end": settings.decryption_auto_clear_on_session_end,
        },
    }


@router.post("/keys/session/{session_id}/clear")
def clear_session_keys(session_id: int, db: Session = Depends(get_db)):
    """Delete all non-pinned decryption keys and .key files attached to a session."""
    rows = list(
        db.scalars(
            select(DecryptionKey).where(
                DecryptionKey.session_id == session_id,
                DecryptionKey.pin_to_profile.is_(False),
            )
        ).all()
    )
    removed = 0
    for r in rows:
        p = Path(r.key_value)
        try:
            if p.is_file() and p.resolve().is_relative_to(settings.keys_path.resolve()):
                p.unlink(missing_ok=True)
        except OSError:
            pass
        db.delete(r)
        removed += 1
    db.commit()
    return {
        "session_id": session_id,
        "removed_keys": removed,
        "badge": "Encrypted (Metadata Only)",
    }


@router.get("/follow")
def sharkd_follow(
    session_id: int | None = Query(default=None),
    follow: str = Query(default="HTTP"),  # TCP | UDP | TLS | HTTP | HTTP2 | HTTP3
    filter: str = Query(default="tcp.stream==0"),
    mode: str = Query(default="ascii"),  # ascii | utf8 | hex
    redact: bool = Query(default=True),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    prefs = _active_sharkd_prefs(db, sess.id)
    try:
        sd = sharkd_pool.get_session(pcap, conf_prefs=prefs)
        raw = sd.follow(follow.upper(), filter)
    except SharkdError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    payloads = []
    for p in raw.get("payloads", [])[:200]:
        b64 = p.get("d", "")
        raw_bytes = base64.b64decode(b64) if b64 else b""
        if mode == "hex":
            text = " ".join(f"{b:02x}" for b in raw_bytes)
        elif mode == "utf8":
            text = raw_bytes.decode("utf-8", errors="replace")
            if redact:
                text = suite.redact_sensitive_headers(text, True)
        else:
            text = "".join(chr(b) if 32 <= b <= 126 or b in (9, 10, 13) else "." for b in raw_bytes)
            if redact:
                text = suite.redact_sensitive_headers(text, True)
        payloads.append({
            "frame": p.get("n"),
            "direction": "server" if p.get("s") else "client",
            "bytes": len(raw_bytes),
            "content": text,
            "redacted": bool(redact and mode != "hex"),
        })
    return {
        "session_id": sess.id,
        "follow": follow.upper(),
        "filter": filter,
        "mode": mode,
        "redact_sensitive_headers": bool(redact),
        "client": f"{raw.get('chost', '')}:{raw.get('cport', '')}",
        "server": f"{raw.get('shost', '')}:{raw.get('sport', '')}",
        "cbytes": raw.get("cbytes", 0),
        "sbytes": raw.get("sbytes", 0),
        "payloads": payloads,
    }


@router.get("/tap/{tap_name:path}")
def sharkd_tap(
    tap_name: str,
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    if not re.match(r"^[a-zA-Z0-9_:.,=-]+$", tap_name):
        raise HTTPException(status_code=400, detail="Invalid tap specifier.")
    try:
        sd = sharkd_pool.get_session(pcap, conf_prefs=_active_sharkd_prefs(db))
        return {"session_id": sess.id, "tap": tap_name, "result": sd.tap([tap_name])}
    except SharkdError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/download")
def sharkd_download(
    token: str = Query(..., min_length=1, max_length=256),
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    _sess, pcap = _resolve_pcap(db, session_id)
    try:
        sd = sharkd_pool.get_session(pcap, conf_prefs=_active_sharkd_prefs(db))
        res = sd.download(token)
    except SharkdError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    data_b64 = res.get("data", "")
    raw_bytes = base64.b64decode(data_b64) if data_b64 else b""
    mime = res.get("mime", "application/octet-stream")
    fname = Path(res.get("file", f"object_{token.replace(':', '_')}.bin")).name
    return Response(content=raw_bytes, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@router.get("/sharkd/iograph")
def sharkd_iograph(
    session_id: int | None = Query(default=None),
    interval: float = Query(default=1.0, ge=0.1, le=60.0),
    graph0: str = Query(default="packets"),
    filter0: str = Query(default=""),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    sd = sharkd_pool.get_session(pcap)
    return {"session_id": sess.id, **sd.iograph(interval=interval, graphs=[graph0], filters=[filter0] if filter0 else None)}


@router.get("/sharkd/intervals")
def sharkd_intervals(
    session_id: int | None = Query(default=None),
    interval: int = Query(default=1000, ge=10, le=60000),
    filter: str = Query(default=""),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    sd = sharkd_pool.get_session(pcap)
    return {"session_id": sess.id, **sd.intervals(interval=interval, display_filter=filter or None)}


@router.get("/sharkd/conf")
def sharkd_dumpconf(
    pref: str | None = Query(default=None),
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    sess, pcap = _resolve_pcap(db, session_id)
    sd = sharkd_pool.get_session(pcap)
    return {"session_id": sess.id, **sd.dumpconf(pref)}


class ConfUpdate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    value: str = Field(..., max_length=512)
    session_id: int | None = None


@router.post("/sharkd/conf")
def sharkd_setconf(payload: ConfUpdate, db: Session = Depends(get_db)):
    sess, pcap = _resolve_pcap(db, payload.session_id)
    sd = sharkd_pool.get_session(pcap)
    return {"session_id": sess.id, **sd.setconf(payload.name, payload.value)}


@router.get("/plugins")
def list_plugins():
    items = [
        {"name": f.name, "size_bytes": f.stat().st_size}
        for f in sorted(settings.plugins_path.glob("*.lua"))
        if f.is_file()
    ]
    return {"plugin_dir": str(settings.plugins_path), "items": items}


@router.post("/plugins")
async def upload_plugin(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".lua"):
        raise HTTPException(status_code=400, detail="Only .lua dissector files are allowed.")
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", Path(file.filename).name)
    dest = (settings.plugins_path / safe_name).resolve()
    if dest.parent != settings.plugins_path.resolve():
        raise HTTPException(status_code=400, detail="Invalid plugin filename.")
    content = await file.read(1024 * 1024)
    dest.write_bytes(content)
    return {"uploaded": safe_name, "size_bytes": len(content), "plugin_dir": str(settings.plugins_path)}
