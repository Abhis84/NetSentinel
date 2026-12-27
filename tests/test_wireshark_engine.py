"""Integration tests for Wireshark-parity deep analysis endpoints powered by TShark."""

from __future__ import annotations

from pathlib import Path


def test_wireshark_full_suite(client):
    pcap_path = Path("data/samples/mixed_attack_lab.pcap")
    with pcap_path.open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": ("mixed_attack_lab.pcap", fh, "application/octet-stream")})
    assert up.status_code == 200
    sid = up.json()["session_id"]

    # Sessions list
    sess_res = client.get("/api/wireshark/sessions")
    assert sess_res.status_code == 200
    assert any(s["id"] == sid for s in sess_res.json()["items"])

    # Display filter: SYN-only packets
    syn_res = client.get(f"/api/wireshark/packets?session_id={sid}&filter=tcp.flags.syn%20%3D%3D%201%20%26%26%20tcp.flags.ack%20%3D%3D%200")
    assert syn_res.status_code == 200
    assert syn_res.json()["error"] is None
    assert syn_res.json()["total"] > 100
    assert syn_res.json()["items"][0]["color_rule"] == "syn"

    # Invalid display filter returns structured error without 500
    bad_res = client.get(f"/api/wireshark/packets?session_id={sid}&filter=not_a_real_field%20%3D%3D%201")
    assert bad_res.status_code == 200
    assert bad_res.json()["error"] is not None

    # Dissection tree + Hex/ASCII bytes
    frame = client.get(f"/api/wireshark/frame/1?session_id={sid}")
    assert frame.status_code == 200
    fdata = frame.json()
    assert len(fdata["layers"]) >= 3
    assert len(fdata["hex_lines"]) >= 3

    # Follow TCP Stream #0 (ASCII & Hex)
    st_ascii = client.get(f"/api/wireshark/stream?session_id={sid}&proto=tcp&stream_id=0&mode=ascii")
    assert st_ascii.status_code == 200
    combined = "\n".join(c["content"] for c in st_ascii.json()["chunks"])
    assert "GET /status HTTP/1.1" in combined

    st_hex = client.get(f"/api/wireshark/stream?session_id={sid}&proto=tcp&stream_id=0&mode=hex")
    assert st_hex.status_code == 200
    assert st_hex.json()["chunk_count"] >= 1

    # Expert Info
    exp = client.get(f"/api/wireshark/expert?session_id={sid}")
    assert exp.status_code == 200
    assert exp.json()["counts"]["Warns"] >= 1

    # Protocol Hierarchy
    phs = client.get(f"/api/wireshark/protocol-hierarchy?session_id={sid}")
    assert phs.status_code == 200
    protos = {item["protocol"] for item in phs.json()["items"]}
    assert {"eth", "ip", "tcp", "udp", "dns"}.issubset(protos)

    # Conversations & Endpoints
    conv = client.get(f"/api/wireshark/conversations?session_id={sid}&proto=tcp")
    assert conv.status_code == 200
    assert len(conv.json()["items"]) >= 5

    eps = client.get(f"/api/wireshark/endpoints?session_id={sid}&proto=ip")
    assert eps.status_code == 200
    assert len(eps.json()["items"]) >= 5

    # Extracted Objects (HTTP + DNS)
    obj = client.get(f"/api/wireshark/objects?session_id={sid}")
    assert obj.status_code == 200
    assert len(obj.json()["http_requests"]) >= 1
    assert len(obj.json()["dns_queries"]) >= 5

    # Bookmarks CRUD
    bm = client.post(
        f"/api/wireshark/bookmarks/{sid}",
        json={"frame_number": 1, "label": "Suspicious", "comment": "Initial SYN", "color": "amber"},
    )
    assert bm.status_code == 200
    bm_id = bm.json()["id"]
    listed = client.get(f"/api/wireshark/bookmarks/{sid}")
    assert len(listed.json()["items"]) == 1
    assert client.delete(f"/api/wireshark/bookmarks/{bm_id}").status_code == 200

    # Raw PCAP download
    dl = client.get(f"/api/wireshark/download/{sid}")
    assert dl.status_code == 200
    assert len(dl.content) > 10000


def test_sharkd_persistent_pool_latency_and_quirks(client):
    import time

    pcap_path = Path("data/samples/mixed_attack_lab.pcap")
    with pcap_path.open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": ("mixed_attack_lab.pcap", fh, "application/octet-stream")})
    assert up.status_code == 200
    sid = up.json()["session_id"]

    # Warm sharkd session
    st = client.get(f"/api/wireshark/status/{sid}")
    assert st.status_code == 200
    assert st.json()["engine"] == "sharkd"
    assert st.json()["frames"] == 1229

    # Warm filter latency check (should be well under 200ms)
    t0 = time.perf_counter()
    pkts = client.get(f"/api/wireshark/packets?session_id={sid}&engine=sharkd&filter=tcp.flags.syn%3D%3D1&limit=50")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert pkts.status_code == 200
    assert pkts.json()["engine"] == "sharkd"
    assert len(pkts.json()["items"]) == 50
    assert elapsed_ms < 250.0, f"sharkd filtered query too slow: {elapsed_ms:.1f}ms"

    # skip=0 quirk handled cleanly & offset pagination works
    page2 = client.get(f"/api/wireshark/packets?session_id={sid}&engine=sharkd&offset=10&limit=5")
    assert page2.status_code == 200
    assert page2.json()["items"][0]["frame_number"] == 11

    # frame quirk: include_bytes=false omits bytes
    f_no_bytes = client.get(f"/api/wireshark/frame/1?session_id={sid}&include_bytes=false")
    assert f_no_bytes.status_code == 200
    assert f_no_bytes.json()["bytes_base64"] is None
    assert f_no_bytes.json()["layers"][0]["byte_offset"] == 0
    assert f_no_bytes.json()["layers"][0]["byte_length"] == 54

    # Live syntax check & autocomplete across 3,000+ dissectors
    chk_ok = client.get(f"/api/wireshark/check?session_id={sid}&filter=tls.handshake.type%3D%3D1")
    assert chk_ok.status_code == 200 and chk_ok.json()["valid"] is True
    chk_bad = client.get(f"/api/wireshark/check?session_id={sid}&filter=nonexistent.xyz%3D%3D1")
    assert chk_bad.status_code == 200 and chk_bad.json()["valid"] is False

    ac = client.get(f"/api/wireshark/complete?session_id={sid}&field=tls.handshake")
    assert ac.status_code == 200
    assert any(item["f"] == "tls.handshake" for item in ac.json()["items"])

    # In-session comment via sharkd setcomment
    cm = client.post(f"/api/wireshark/frame/1/comment?session_id={sid}&comment=Suspicious%20SYN")
    assert cm.status_code == 200

    # Pool stats reflect loaded session
    pool = client.get("/api/wireshark/pool")
    assert pool.status_code == 200
    assert pool.json()["active_sessions"] >= 1
