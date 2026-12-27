"""Tests for the Wireshark 4.x companion suite (/api/suite/*)."""

from __future__ import annotations

from pathlib import Path


def test_suite_cli_and_tools_end_to_end(client):
    # CLI inventory reports all 11 Wireshark companion binaries installed on host
    inv = client.get("/api/suite/cli-inventory")
    assert inv.status_code == 200
    assert inv.json()["total_count"] == 11
    assert inv.json()["available_count"] >= 9

    # Upload sample PCAP
    with Path("data/samples/mixed_attack_lab.pcap").open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": ("mixed_attack_lab.pcap", fh, "application/octet-stream")})
    assert up.status_code == 200
    sid = up.json()["session_id"]

    # capinfos & captype
    ci = client.get(f"/api/suite/capinfos/{sid}")
    assert ci.status_code == 200
    assert "mixed_attack_lab" in ci.json()["raw"] or "Packet size" in ci.json()["raw"]

    # editcap strip_metadata & reordercap
    ed = client.post("/api/suite/editcap", json={"session_id": sid, "operation": "strip_metadata"})
    assert ed.status_code == 200
    sid2 = ed.json()["session_id"]

    ro = client.post(f"/api/suite/reordercap/{sid2}")
    assert ro.status_code == 200

    # mergecap
    mg = client.post("/api/suite/mergecap", json={"session_ids": [sid, sid2]})
    assert mg.status_code == 200

    # text2pcap import
    hex_txt = (
        "0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00\n"
        "0010  00 28 00 01 00 00 40 06 a5 fb c0 a8 0a 0e 0a 0a\n"
        "0020  00 14 88 c1 00 50 00 00 03 e8 00 00 00 00 50 02\n"
        "0030  20 00 0e d5 00 00"
    )
    t2p = client.post("/api/suite/text2pcap", json={"name": "test_hex", "hex_dump": hex_txt, "dummy_proto": "eth"})
    assert t2p.status_code == 200
    assert t2p.json()["stats"]["packets"] >= 1

    # I/O Graph (SMA & EWMA), Plots, Diagram, Checksums, Find, Export
    io_res = client.get(f"/api/suite/io-graph?session_id={sid}&interval=1")
    assert io_res.status_code == 200
    assert len(io_res.json()["points"]) >= 1
    assert "sma" in io_res.json()["points"][0]
    assert "ewma" in io_res.json()["points"][0]

    plots = client.get(f"/api/suite/plots?session_id={sid}")
    assert plots.status_code == 200
    assert len(plots.json()["scatter"]) >= 10

    diag = client.get(f"/api/suite/diagram/1?session_id={sid}")
    assert diag.status_code == 200
    assert len(diag.json()["diagram"]) >= 2

    cs = client.get(f"/api/suite/checksums?session_id={sid}")
    assert cs.status_code == 200

    found = client.get(f"/api/suite/find?session_id={sid}&search_type=string&q=HTTP")
    assert found.status_code == 200
    assert found.json()["count"] >= 1

    exp_pdml = client.get(f"/api/suite/export-packets?format=pdml&session_id={sid}&filter=frame.number%3C%3D3")
    assert exp_pdml.status_code == 200
    assert b"<pdml" in exp_pdml.content

    exp_csv = client.get(f"/api/suite/export-packets?format=csv&session_id={sid}&filter=frame.number%3C%3D5")
    assert exp_csv.status_code == 200

    # JSONC coloring rules & theme config
    cr = client.get("/api/suite/coloring-rules")
    assert cr.status_code == 200
    assert len(cr.json()["rules"]) >= 5

    # Saved filters, decryption keys, profiles, UAT
    assert client.post("/api/suite/filters", json={"name": "syn_only", "expression": "tcp.flags.syn==1", "is_macro": False}).status_code == 200
    assert client.post("/api/suite/decryption-keys", json={"protocol": "tls", "name": "lab", "key_type": "keylog_file", "key_value": "/tmp/key.log"}).status_code == 200
    assert client.post("/api/suite/profiles", json={"name": "SOC_Profile", "parent_name": "Default", "settings_json": "{}"}).status_code == 200
    assert client.post("/api/suite/uat", json={"table_name": "decode_as", "key": "tcp.port==8443", "value": "tls"}).status_code == 200
    assert client.get("/api/suite/stats/dhcp?session_id=" + str(sid)).status_code == 200


def test_phase2_keys_follow_taps_plugins_and_pcap_edit(client):
    with Path("data/samples/mixed_attack_lab.pcap").open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": ("mixed_attack_lab.pcap", fh, "application/octet-stream")})
    assert up.status_code == 200
    sid = up.json()["session_id"]

    # 1. Keylog upload -> restricted data/keys/ -> applied via sharkd setconf before load
    fake_keylog = b"CLIENT_RANDOM 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    kup = client.post(
        "/api/suite/keys",
        data={"protocol": "tls", "name": "test_keylog", "key_type": "keylog_file", "session_id": str(sid)},
        files={"file": ("sslkey.log", fake_keylog, "text/plain")},
    )
    assert kup.status_code == 200
    stored_key_name = kup.json()["stored_path"]
    assert (Path("data/keys") / stored_key_name).is_file()

    # Verify sharkd dumpconf reflects keylog_file pref
    conf = client.get(f"/api/suite/sharkd/conf?pref=tls.keylog_file&session_id={sid}")
    assert conf.status_code == 200
    assert "tls.keylog_file" in str(conf.json())

    # Clean up uploaded test key file
    (Path("data/keys") / stored_key_name).unlink(missing_ok=True)

    # 2. sharkd Follow HTTP stream (Base64 decoded)
    fol = client.get(f"/api/suite/follow?session_id={sid}&follow=HTTP&filter=tcp.stream%3D%3D0&mode=ascii")
    assert fol.status_code == 200
    assert any("GET /status HTTP/1.1" in p["content"] for p in fol.json()["payloads"])

    # 3. sharkd taps (expert, eo:http) & iograph & intervals
    tap_exp = client.get(f"/api/suite/tap/expert?session_id={sid}")
    assert tap_exp.status_code == 200
    assert "taps" in tap_exp.json()["result"]

    tap_eo = client.get(f"/api/suite/tap/eo:http?session_id={sid}")
    assert tap_eo.status_code == 200

    iog = client.get(f"/api/suite/sharkd/iograph?session_id={sid}&interval=5")
    assert iog.status_code == 200

    itv = client.get(f"/api/suite/sharkd/intervals?session_id={sid}&interval=1000")
    assert itv.status_code == 200

    # 4. Lua plugin upload to data/plugins/
    pup = client.post(
        "/api/suite/plugins",
        files={"file": ("test_proto.lua", b"-- sample plugin\n", "text/plain")},
    )
    assert pup.status_code == 200
    plug_list = client.get("/api/suite/plugins")
    assert any(p["name"] == "test_proto.lua" for p in plug_list.json()["items"])
    (Path("data/plugins") / "test_proto.lua").unlink(missing_ok=True)

    # 5. Persistent comment (sharkd setcomment + editcap -a save to new .pcapng)
    cm = client.post(
        f"/api/pcap/{sid}/comment",
        json={"frame_number": 1, "comment": "Persistent lab annotation", "persist_to_pcap": True},
    )
    assert cm.status_code == 200
    assert cm.json()["sharkd_updated"] is True
    assert cm.json()["saved_file"].endswith(".pcapng")

    # 6. editcap slice, dedup, snaplen & mergecap
    sl = client.post(f"/api/pcap/{sid}/edit", json={"operation": "slice", "range": "1-25"})
    assert sl.status_code == 200
    assert sl.json()["stats"]["packets"] == 25
    sid_slice = sl.json()["session_id"]

    mg = client.post("/api/pcap/merge", json={"session_ids": [sid, sid_slice]})
    assert mg.status_code == 200
    assert mg.json()["stats"]["packets"] == 1254
