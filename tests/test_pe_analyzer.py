"""core.pe_analyzer ve core.cli için çevrimdışı birim ve entegrasyon testleri."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from core import config
from core.pe_analyzer import analyze_pe_file


def _build_minimal_pe(
    *,
    is_dll: bool = False,
    machine: int = 0x014C,
    timestamp: int = 1704067200,
    subsystem: int = 2,
    has_security_dir: bool = False,
    is_dotnet: bool = False,
    with_imports_and_exports: bool = False,
    payload: bytes = b"",
) -> bytes:
    """Testler için zararsız, geçerli minimal bir PE32 dosyası bayt dizisi üretir."""
    e_lfanew = 0x80
    dos_header = bytearray(e_lfanew)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, e_lfanew)

    pe_sig = b"PE\x00\x00"
    characteristics = 0x2102 if is_dll else 0x0102
    coff_header = struct.pack(
        "<HHIIIHH",
        machine,          # Machine
        1,                # NumberOfSections
        timestamp,        # TimeDateStamp
        0,                # PointerToSymbolTable
        0,                # NumberOfSymbols
        224,              # SizeOfOptionalHeader (PE32)
        characteristics,  # Characteristics
    )

    # Optional Header (96 byte standard/Windows + 128 byte DataDirectory = 224 byte)
    opt_header = bytearray(224)
    struct.pack_into("<H", opt_header, 0, 0x010B)   # Magic: PE32
    struct.pack_into("<I", opt_header, 28, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt_header, 32, 0x1000)  # BaseOfCode
    struct.pack_into("<I", opt_header, 36, 0x2000)  # BaseOfData
    struct.pack_into("<I", opt_header, 40, 0x400000)  # ImageBase
    struct.pack_into("<I", opt_header, 44, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt_header, 48, 0x200)   # FileAlignment
    struct.pack_into("<H", opt_header, 52, 6)       # MajorOperatingSystemVersion
    struct.pack_into("<H", opt_header, 60, 6)       # MajorSubsystemVersion
    struct.pack_into("<I", opt_header, 68, 0x2000)  # SizeOfImage
    struct.pack_into("<I", opt_header, 72, 0x200)   # SizeOfHeaders
    struct.pack_into("<H", opt_header, 76, 0)       # CheckSum (offset 64 is CheckSum, 68 is Subsystem!)
    # Not: PE32 Optional Header'da Subsystem offset 68, NumberOfRvaAndSizes offset 92'dir.
    # Yukarıdaki offsetleri düzeltip kesin yerlerine yazalım:
    opt_header = bytearray(224)
    struct.pack_into("<H", opt_header, 0, 0x010B)     # Magic: PE32
    struct.pack_into("<I", opt_header, 16, 0x1000)    # AddressOfEntryPoint
    struct.pack_into("<I", opt_header, 28, 0x400000)  # ImageBase
    struct.pack_into("<I", opt_header, 32, 0x1000)    # SectionAlignment
    struct.pack_into("<I", opt_header, 36, 0x200)     # FileAlignment
    struct.pack_into("<H", opt_header, 48, 6)         # MajorSubsystemVersion
    struct.pack_into("<I", opt_header, 56, 0x2000)    # SizeOfImage
    struct.pack_into("<I", opt_header, 60, 0x200)     # SizeOfHeaders
    struct.pack_into("<H", opt_header, 68, subsystem) # Subsystem
    struct.pack_into("<I", opt_header, 92, 16)        # NumberOfRvaAndSizes

    if has_security_dir:
        # Index 4 (Security Directory) -> offset 96 + 4*8 = 128
        struct.pack_into("<II", opt_header, 128, 0x400, 16)
    if is_dotnet:
        # Index 14 (COM Descriptor / CLR) -> offset 96 + 14*8 = 208
        struct.pack_into("<II", opt_header, 208, 0x1050, 72)

    if with_imports_and_exports:
        # Section RVA = 0x1000. Import/Delay/Export tablolarını 0x1000..0x1200 arasına yerleştiriyoruz.
        sec_buf = bytearray(0x200)
        # 1) Normal Import Directory (offset 0x00, size 40) -> DataDir[1]
        struct.pack_into("<IIIII", sec_buf, 0x00, 0x1028, 0, 0, 0x1050, 0x1034)
        # INT (0x28): named (0x1040), ordinal 42 (0x8000002A), null
        struct.pack_into("<III", sec_buf, 0x28, 0x1040, 0x8000002A, 0)
        # IAT (0x34)
        struct.pack_into("<III", sec_buf, 0x34, 0x1040, 0x8000002A, 0)
        # IMAGE_IMPORT_BY_NAME (0x40): Hint=0, Name="GetTickCount"
        sec_buf[0x42 : 0x42 + 13] = b"GetTickCount\x00"
        # DLL Name (0x50)
        sec_buf[0x50 : 0x50 + 13] = b"KERNEL32.dll\x00"
        struct.pack_into("<II", opt_header, 96 + 1 * 8, 0x1000, 40)

        # 2) Delay Import Descriptor (offset 0x80, size 64) -> DataDir[13]
        # ImgDelayDescr: grAttrs=1, szName=0x10C0, phmod=0, pIAT=0x10D0, pINT=0x10E0
        struct.pack_into("<IIIIIIII", sec_buf, 0x80, 1, 0x10C0, 0, 0x10D0, 0x10E0, 0, 0, 0)
        sec_buf[0xC0 : 0xC0 + 11] = b"USER32.dll\x00"
        struct.pack_into("<II", sec_buf, 0xD0, 0x10F0, 0)
        struct.pack_into("<II", sec_buf, 0xE0, 0x10F0, 0)
        sec_buf[0xF2 : 0xF2 + 12] = b"MessageBoxW\x00"
        struct.pack_into("<II", opt_header, 96 + 13 * 8, 0x1080, 64)

        # 3) Export Directory (offset 0x120, size 40) -> DataDir[0]
        # IMAGE_EXPORT_DIRECTORY: Name=0x1154, Base=1, NumFuncs=1, NumNames=1,
        # AddressOfFunctions=0x1148, AddressOfNames=0x114C, AddressOfNameOrdinals=0x1150
        struct.pack_into(
            "<IIHHIIIIIII",
            sec_buf,
            0x120,
            0, 0, 0, 0,
            0x1154, 1, 1, 1,
            0x1148, 0x114C, 0x1150,
        )
        struct.pack_into("<I", sec_buf, 0x148, 0x1000)  # Exported RVA
        struct.pack_into("<I", sec_buf, 0x14C, 0x1160)  # Name RVA
        struct.pack_into("<H", sec_buf, 0x150, 0)       # Name ordinal
        sec_buf[0x154 : 0x154 + 9] = b"test.dll\x00"
        sec_buf[0x160 : 0x160 + 13] = b"ExportedFunc\x00"
        struct.pack_into("<II", opt_header, 96 + 0 * 8, 0x1120, 0x60)

        payload = bytes(sec_buf) + payload

    raw_size = max(0x200, ((len(payload) + 0x1FF) // 0x200) * 0x200)
    section_header = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        max(0x100, len(payload)),  # VirtualSize
        0x1000,                    # VirtualAddress
        raw_size,                  # SizeOfRawData
        0x200,                     # PointerToRawData
        0, 0, 0, 0,
        0x60000020,                # CODE | EXECUTE | READ
    )

    headers = bytes(dos_header) + pe_sig + coff_header + bytes(opt_header) + section_header
    headers_padded = headers.ljust(0x200, b"\x00")
    section_data = payload.ljust(raw_size, b"\x00")
    return headers_padded + section_data


def test_valid_pe_exe_and_iocs(tmp_path: Path) -> None:
    payload = (
        b"https://example.org/test\x00"
        b"192.0.2.42\x00"
        b"HKEY_LOCAL_MACHINE\\Software\\TestApp\x00"
        + "C:\\Windows\\System32\\notepad.exe".encode("utf-16le")
        + b"\x00\x00"
    )
    exe_path = tmp_path / "sample.exe"
    exe_path.write_bytes(_build_minimal_pe(payload=payload))

    res = analyze_pe_file(exe_path)

    assert res["schema_version"] == config.SCHEMA_VERSION
    assert res["status"] == "ok"
    assert res["error"] is None
    assert res["file"]["name"] == "sample.exe"
    assert res["file"]["type"] == "EXE"
    assert res["pe"]["architecture"] == "x86"
    assert res["pe"]["compile_time_utc"] == "2024-01-01T00:00:00Z"
    assert res["pe"]["subsystem"] == "WINDOWS_GUI"
    assert res["pe"]["has_signature"] is False
    assert res["pe"]["is_dotnet"] is False
    assert res["pe"]["analysis_scope"] == "full"

    assert len(res["sections"]) == 1
    sec = res["sections"][0]
    assert sec["id"] == "SEC-001"
    assert sec["name"] == ".text"
    assert sec["permissions"] == ["R", "X"]

    assert len(res["strings"]["ascii"]) >= 3
    assert len(res["strings"]["utf16"]) >= 1
    assert res["strings"]["urls"][0]["value"] == "https://example.org/test"
    assert res["strings"]["urls"][0]["id"].startswith("IOC-")
    assert res["strings"]["urls"][0]["string_id"].startswith("STR-")
    assert res["strings"]["ips"][0]["value"] == "192.0.2.42"
    assert "HKEY_LOCAL_MACHINE\\Software\\TestApp" in [
        r["value"] for r in res["strings"]["registry_paths"]
    ]
    assert "C:\\Windows\\System32\\notepad.exe" in [
        p["value"] for p in res["strings"]["file_paths"]
    ]


def test_dll_signature_note_and_zero_timestamp(tmp_path: Path) -> None:
    dll_path = tmp_path / "lib.dll"
    dll_path.write_bytes(
        _build_minimal_pe(is_dll=True, timestamp=0, has_security_dir=True)
    )

    res = analyze_pe_file(dll_path)

    assert res["status"] == "ok"
    assert res["file"]["type"] == "DLL"
    assert res["pe"]["compile_time_utc"] is None
    assert res["pe"]["has_signature"] is True
    assert "doğrulanmadı" in res["pe"]["signature_note"].lower()
    assert any("doğrulanmadı" in w.lower() for w in res["warnings"])


def test_dotnet_marked_limited_analysis(tmp_path: Path) -> None:
    dotnet_path = tmp_path / "app.exe"
    dotnet_path.write_bytes(_build_minimal_pe(is_dotnet=True))

    res = analyze_pe_file(dotnet_path)

    assert res["status"] == "partial"
    assert res["pe"]["is_dotnet"] is True
    assert res["pe"]["analysis_scope"] == "limited"
    assert any(".net" in w.lower() and "sınırlı" in w.lower() for w in res["warnings"])


def test_non_pe_and_corrupt_file_do_not_crash(tmp_path: Path) -> None:
    txt_path = tmp_path / "not_a_pe.txt"
    txt_path.write_text("Merhaba dünya", encoding="utf-8")

    res = analyze_pe_file(txt_path)
    assert res["status"] == "error"
    assert res["error"]["code"] == "INVALID_PE"
    assert res["pe"] is None
    assert res["sections"] == []
    assert res["file"]["type"] == "other"

    corrupt_path = tmp_path / "corrupt.exe"
    corrupt_path.write_bytes(b"MZ" + b"\xff" * 60)
    res_corrupt = analyze_pe_file(corrupt_path)
    assert res_corrupt["status"] == "error"
    assert res_corrupt["pe"] is None


def test_missing_file_returns_error(tmp_path: Path) -> None:
    res = analyze_pe_file(tmp_path / "yok.exe")
    assert res["status"] == "error"
    assert res["error"]["code"] == "FILE_NOT_FOUND"
    assert res["pe"] is None


def test_file_size_limit_enforced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big_file = tmp_path / "big.exe"
    big_file.write_bytes(_build_minimal_pe())
    monkeypatch.setattr("core.pe_analyzer.MAX_FILE_SIZE_BYTES", 100)

    res = analyze_pe_file(big_file)
    assert res["status"] == "error"
    assert res["error"]["code"] == "FILE_TOO_LARGE"
    assert any("sınır" in w.lower() for w in res["warnings"])


def test_string_clipping_and_pre_clip_ioc_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("core.pe_analyzer.MAX_ASCII_STRINGS", 2)
    monkeypatch.setattr("core.pe_analyzer.MAX_STRING_LENGTH", 20)

    long_str = "A" * 40
    payload = (
        f"{long_str}\x00".encode("ascii")
        + b"filler1\x00"
        + b"https://after-limit.example.com/path\x00"
    )
    pe_path = tmp_path / "strings.exe"
    pe_path.write_bytes(_build_minimal_pe(payload=payload))

    res = analyze_pe_file(pe_path)

    assert res["status"] == "partial"
    assert res["limits"]["ascii_strings"]["total"] >= 3
    assert res["limits"]["ascii_strings"]["shown"] >= 2
    assert res["limits"]["ascii_strings"]["truncated"] is True
    assert any(
        item["truncated"] and len(item["value"]) == 20
        for item in res["strings"]["ascii"]
    )
    # URL kırpılan string'ler arasında olmasına rağmen IOC listesinde bulunmalı
    # ve string_id'si çıktıda yer alan string'lerden birini göstermeli
    url_iocs = [
        u for u in res["strings"]["urls"]
        if u["value"] == "https://after-limit.example.com/path"
    ]
    assert len(url_iocs) == 1
    shown_ids = {
        s["id"] for s in (res["strings"]["ascii"] + res["strings"]["utf16"])
    }
    for category in ("urls", "ips", "registry_paths", "file_paths"):
        for ioc in res["strings"][category]:
            assert ioc["string_id"] in shown_ids
    assert any("kırpıldı" in w.lower() for w in res["warnings"])


def test_ordinal_delay_imports_and_exports(tmp_path: Path) -> None:
    dll_path = tmp_path / "tables.dll"
    dll_path.write_bytes(_build_minimal_pe(is_dll=True, with_imports_and_exports=True))

    res = analyze_pe_file(dll_path)

    assert res["status"] == "ok"
    assert res["file"]["type"] == "DLL"

    # Normal + ordinal import kontrolü
    normal_imp = [i for i in res["imports"] if not i["is_delayed"]]
    assert len(normal_imp) == 1
    assert normal_imp[0]["dll"] == "KERNEL32.dll"
    funcs = normal_imp[0]["functions"]
    assert funcs[0]["id"] == "IMP-001"
    assert funcs[0]["name"] == "GetTickCount"
    assert funcs[1]["id"] == "IMP-002"
    assert funcs[1]["name"] is None
    assert funcs[1]["ordinal"] == 42

    # Delay import kontrolü
    delay_imp = [i for i in res["imports"] if i["is_delayed"]]
    assert len(delay_imp) == 1
    assert delay_imp[0]["dll"] == "USER32.dll"
    assert delay_imp[0]["functions"][0]["id"] == "IMP-003"
    assert delay_imp[0]["functions"][0]["name"] == "MessageBoxW"

    # Export kontrolü
    assert len(res["exports"]) == 1
    exp = res["exports"][0]
    assert exp["id"] == "EXP-001"
    assert exp["name"] == "ExportedFunc"
    assert exp["ordinal"] == 1
    assert exp["rva"] == "0x00001000"


def test_cli_entrypoints(tmp_path: Path) -> None:
    pe_path = tmp_path / "cli_test.exe"
    pe_path.write_bytes(_build_minimal_pe())

    # 1) python -m core.cli analyze <dosya>
    proc1 = subprocess.run(
        [sys.executable, "-m", "core.cli", "analyze", str(pe_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0
    data1 = json.loads(proc1.stdout)
    assert data1["status"] == "ok"

    # 2) .venv/bin/analyze <dosya>
    analyze_bin = Path(sys.executable).parent / "analyze"
    proc2 = subprocess.run(
        [str(analyze_bin), str(pe_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0
    data2 = json.loads(proc2.stdout)
    assert data2["status"] == "ok"


def test_large_overlay_marks_partial_and_undetermined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("core.pe_analyzer.OVERLAY_SIGNIFICANT_MIN_BYTES", 2048)
    monkeypatch.setattr("core.pe_analyzer.OVERLAY_SIGNIFICANT_RATIO", 0.50)
    monkeypatch.setattr("core.pe_analyzer.PACKING_MIN_IMPORT_COUNT", -1)

    base_pe = _build_minimal_pe()
    overlay_payload = bytes((i * 73) % 256 for i in range(4096))
    pe_path = tmp_path / "installer_like.exe"
    pe_path.write_bytes(base_pe + overlay_payload)

    res = analyze_pe_file(pe_path)

    overlay = res["pe"]["overlay"]
    assert overlay["present"] is True
    assert overlay["size_bytes"] == 4096
    assert overlay["ratio"] > 0.50
    assert overlay["significant"] is True
    assert res["status"] == "partial"
    assert res["risk"] == "belirlenemedi"
    assert any(r["rule"] == "UNSCANNED_OVERLAY" for r in res["risk_reasons"])
    assert any("yara ham dosyayı tarar" in w.lower() for w in res["warnings"])


def test_security_directory_excluded_from_overlay(tmp_path: Path) -> None:
    import pefile

    base_pe = bytearray(_build_minimal_pe(has_security_dir=False))
    sig_offset = len(base_pe)
    sig_blob = bytes((i * 37) % 256 for i in range(8192))
    pe_tmp = pefile.PE(data=bytes(base_pe), fast_load=True)
    sec_entry_offset = pe_tmp.OPTIONAL_HEADER.DATA_DIRECTORY[4].__file_offset__
    pe_tmp.close()
    struct.pack_into("<II", base_pe, sec_entry_offset, sig_offset, len(sig_blob))

    pe_path = tmp_path / "signed_only.exe"
    pe_path.write_bytes(bytes(base_pe) + sig_blob)

    res = analyze_pe_file(pe_path)

    assert res["pe"]["has_signature"] is True
    assert res["pe"]["overlay"]["present"] is False
    assert res["pe"]["overlay"]["size_bytes"] == 0
    assert res["pe"]["overlay"]["significant"] is False


def test_dotnet_apphost_detection_marks_limited_and_undetermined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("core.pe_analyzer.PACKING_MIN_IMPORT_COUNT", -1)
    marker_payload = b"hostfxr.dll\x00Microsoft.NETCore.App\x00MyApp.dll\x00"
    pe_path = tmp_path / "MyApp.exe"
    pe_path.write_bytes(_build_minimal_pe(payload=marker_payload))

    res = analyze_pe_file(pe_path)

    assert res["pe"]["is_dotnet"] is False
    assert res["pe"]["is_dotnet_apphost"] is True
    assert res["pe"]["dotnet_apphost_target"] == "MyApp.dll"
    assert res["pe"]["analysis_scope"] == "limited"
    assert res["status"] == "partial"
    assert res["risk"] == "belirlenemedi"
    assert any(r["rule"] == "INCOMPLETE_ANALYSIS" for r in res["risk_reasons"])
    assert any("apphost" in w.lower() for w in res["warnings"])


def test_compressed_resource_and_risk_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.ai_reporter import evaluate_risk

    fake_res = {
        "schema_version": "1.4.0",
        "status": "partial",
        "file": {"name": "res_test.exe", "size_bytes": 1000, "type": "EXE"},
        "pe": {
            "is_dotnet": False,
            "is_dotnet_apphost": False,
            "analysis_scope": "full",
            "packing_suspicion": {"suspected": False, "reasons": []},
            "overlay": {"present": False, "size_bytes": 0, "ratio": 0.0, "significant": False},
            "compressed_resources": {
                "present": True,
                "total_size_bytes": 700,
                "ratio": 0.70,
                "significant": True,
                "entries": [{"path": "10/101", "size_bytes": 700, "ratio": 0.70, "entropy": 7.9}],
            },
        },
        "capabilities": [],
        "yara_matches": [],
        "tools": {"capa": {"status": "ok"}, "yara": {"status": "ok"}},
    }
    risk, reasons = evaluate_risk(fake_res)
    assert risk == "belirlenemedi"
    assert any(r["rule"] == "UNSCANNED_COMPRESSED_RESOURCE" for r in reasons)

    # yüksek ve şüpheli kuralları önceliğini korur
    fake_res["pe"]["packing_suspicion"] = {"suspected": True, "reasons": ["Yüksek entropi"]}
    risk_susp, _ = evaluate_risk(fake_res)
    assert risk_susp == "şüpheli"

    fake_res["yara_matches"] = [{"id": "YARA-001", "rule": "MAL_Test", "tags": [], "meta": {}}]
    risk_high, _ = evaluate_risk(fake_res)
    assert risk_high == "yüksek"
