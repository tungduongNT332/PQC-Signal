"""
benchmark.py — Đo lường hiệu năng ML-DSA-65 (PQC-FileSigner)
=================================================================
Script dành cho người sở hữu mã nguồn, không hiển thị trên giao diện.

Chạy:
    python benchmark.py [--rounds N] [--output DIR]

Kết quả xuất ra:
    results/benchmark_<timestamp>.json
    results/benchmark_<timestamp>.txt
"""

import argparse
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone

# Đảm bảo import được từ thư mục gốc dự án
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from pqcrypto.sign import ml_dsa_65
    from importlib.metadata import version as pkg_version, PackageNotFoundError
except ImportError as e:
    print(f"[LỖI] Không thể import pqcrypto: {e}")
    print("Hãy chắc chắn đã cài đặt: pip install pqcrypto")
    sys.exit(1)

# ──────────────────────────────────────────── Cấu hình kích thước dữ liệu
DATA_SIZES = {
    "1 KB":  1 * 1024,
    "1 MB":  1 * 1024 * 1024,
    "1 GB":  1 * 1024 * 1024 * 1024,
}

SEPARATOR = "=" * 72
SEP_THIN  = "-" * 72


# ──────────────────────────────────────────── Tiện ích

def ms(ns: float) -> float:
    """Đổi nanosecond → millisecond."""
    return ns / 1_000_000


def fmt_ms(val: float) -> str:
    return f"{val:.4f} ms"


def _pqcrypto_version() -> str:
    try:
        return pkg_version("pqcrypto")
    except PackageNotFoundError:
        return "unknown"


# ──────────────────────────────────────────── Các hàm đo

def measure_keygen(rounds: int) -> dict:
    """Đo thời gian sinh cặp khóa qua nhiều vòng lặp."""
    durations = []
    pk_size = sk_size = 0

    print(f"  [keygen] Đang đo {rounds} vòng...", end="", flush=True)
    for _ in range(rounds):
        t0 = time.perf_counter_ns()
        pk, sk = ml_dsa_65.generate_keypair()
        t1 = time.perf_counter_ns()
        durations.append(ms(t1 - t0))

    pk_size = len(pk)
    sk_size = len(sk)
    print(f" xong.")

    return {
        "rounds": rounds,
        "public_key_size_bytes":  pk_size,
        "private_key_size_bytes": sk_size,
        "keygen_ms_avg": round(statistics.mean(durations),   4),
        "keygen_ms_min": round(min(durations),                4),
        "keygen_ms_max": round(max(durations),                4),
        "keygen_ms_stdev": round(statistics.stdev(durations) if rounds > 1 else 0.0, 4),
        "keygen_ms_all":   [round(d, 4) for d in durations],
        # Giữ lại cặp khóa cuối để dùng tiếp
        "_pk": pk,
        "_sk": sk,
    }


def measure_sign(pk: bytes, sk: bytes, rounds: int) -> dict:
    """Đo tốc độ ký với nhiều kích thước dữ liệu."""
    results = {}

    for label, size in DATA_SIZES.items():
        data = os.urandom(size)
        durations = []
        sig = None

        print(f"  [sign][{label}] Đang đo {rounds} vòng...", end="", flush=True)
        for _ in range(rounds):
            t0 = time.perf_counter_ns()
            sig = ml_dsa_65.sign(sk, data)
            t1 = time.perf_counter_ns()
            durations.append(ms(t1 - t0))
        print(" xong.")

        results[label] = {
            "data_size_bytes":    size,
            "signature_size_bytes": len(sig),
            "sign_ms_avg":  round(statistics.mean(durations),   4),
            "sign_ms_min":  round(min(durations),                4),
            "sign_ms_max":  round(max(durations),                4),
            "sign_ms_stdev": round(statistics.stdev(durations) if rounds > 1 else 0.0, 4),
            "sign_ms_all":  [round(d, 4) for d in durations],
            # Giữ sig cuối để đo verify
            "_sig":  sig,
            "_data": data,
        }

    return results


def measure_verify(pk: bytes, sign_results: dict, rounds: int) -> dict:
    """Đo tốc độ xác thực với nhiều kích thước dữ liệu."""
    results = {}

    for label, sdata in sign_results.items():
        sig  = sdata["_sig"]
        data = sdata["_data"]
        durations = []

        print(f"  [verify][{label}] Đang đo {rounds} vòng...", end="", flush=True)
        for _ in range(rounds):
            t0 = time.perf_counter_ns()
            ml_dsa_65.verify(pk, data, sig)
            t1 = time.perf_counter_ns()
            durations.append(ms(t1 - t0))
        print(" xong.")

        results[label] = {
            "verify_ms_avg":  round(statistics.mean(durations),   4),
            "verify_ms_min":  round(min(durations),                4),
            "verify_ms_max":  round(max(durations),                4),
            "verify_ms_stdev": round(statistics.stdev(durations) if rounds > 1 else 0.0, 4),
            "verify_ms_all":  [round(d, 4) for d in durations],
        }

    return results


# ──────────────────────────────────────────── Tạo báo cáo văn bản

def build_txt_report(result: dict) -> str:
    lines = [
        "BAO CAO DO LUONG HIEU NANG ML-DSA-65 — PQC-FileSigner",
        SEPARATOR,
        f"Thoi gian do (UTC): {result['generated_at_utc']}",
        f"He dieu hanh: {result['system']['os']}",
        f"Kien truc CPU: {result['system']['machine']}",
        f"Python: {result['system']['python']}",
        f"pqcrypto version: {result['system']['pqcrypto_version']}",
        f"Thuat toan: {result['algorithm']}",
        f"So vong lap: {result['rounds']}",
        "",
        "1. KICH THUOC KHOA",
        SEP_THIN,
        f"  Khoa cong khai (Public Key):  {result['keygen']['public_key_size_bytes']:>8} bytes",
        f"  Khoa bi mat  (Private Key):   {result['keygen']['private_key_size_bytes']:>8} bytes",
        "",
        "2. SINH KHOA (Key Generation)",
        SEP_THIN,
        f"  Trung binh (avg): {fmt_ms(result['keygen']['keygen_ms_avg'])}",
        f"  Nhanh nhat (min): {fmt_ms(result['keygen']['keygen_ms_min'])}",
        f"  Cham nhat  (max): {fmt_ms(result['keygen']['keygen_ms_max'])}",
        f"  Do lech chuan  :  {fmt_ms(result['keygen']['keygen_ms_stdev'])}",
        "",
        "3. KY SO (Signing) — theo kich thuoc du lieu",
        SEP_THIN,
    ]

    for label, sdata in result["sign"].items():
        lines += [
            f"  [{label}]",
            f"    Kich thuoc du lieu : {sdata['data_size_bytes']:>10} bytes",
            f"    Kich thuoc chu ky  : {sdata['signature_size_bytes']:>10} bytes",
            f"    Avg: {fmt_ms(sdata['sign_ms_avg'])}  "
            f"Min: {fmt_ms(sdata['sign_ms_min'])}  "
            f"Max: {fmt_ms(sdata['sign_ms_max'])}  "
            f"Stdev: {fmt_ms(sdata['sign_ms_stdev'])}",
            "",
        ]

    lines += [
        "4. XAC THUC (Verification) — theo kich thuoc du lieu",
        SEP_THIN,
    ]

    for label, vdata in result["verify"].items():
        lines += [
            f"  [{label}]",
            f"    Avg: {fmt_ms(vdata['verify_ms_avg'])}  "
            f"Min: {fmt_ms(vdata['verify_ms_min'])}  "
            f"Max: {fmt_ms(vdata['verify_ms_max'])}  "
            f"Stdev: {fmt_ms(vdata['verify_ms_stdev'])}",
            "",
        ]

    lines += [SEPARATOR, "Ket thuc bao cao."]
    return "\n".join(lines)


# ──────────────────────────────────────────── Main

def run_benchmark(rounds: int, output_dir: str):
    print(SEPARATOR)
    print("  DO LUONG HIEU NANG ML-DSA-65 — PQC-FileSigner")
    print(SEPARATOR)
    print(f"  So vong lap : {rounds}")
    print(f"  Thu muc xuat: {output_dir}")
    print(SEPARATOR)

    # Sinh khóa
    print("\n[1/3] DO SINH KHOA")
    keygen_result = measure_keygen(rounds)
    pk = keygen_result.pop("_pk")
    sk = keygen_result.pop("_sk")

    # Ký
    print("\n[2/3] DO KY SO")
    sign_result_raw = measure_sign(pk, sk, rounds)

    # Chuẩn bị dữ liệu ký sạch (bỏ _sig, _data để JSON-safe) + giữ lại để verify
    sign_result_clean = {}
    sign_result_for_verify = {}
    for label, sdata in sign_result_raw.items():
        sig  = sdata.pop("_sig")
        data = sdata.pop("_data")
        sign_result_clean[label] = dict(sdata)
        sign_result_for_verify[label] = {"_sig": sig, "_data": data}

    # Xác thực
    print("\n[3/3] DO XAC THUC")
    verify_result = measure_verify(pk, sign_result_for_verify, rounds)

    # Lấy thông tin kích thước chữ ký chuẩn (dùng 1KB)
    sig_size_standard = sign_result_clean.get("1 KB", {}).get("signature_size_bytes", None)

    # Thông tin thuật toán từ module
    pk_size_module = getattr(ml_dsa_65, "PUBLIC_KEY_SIZE",  None)
    sk_size_module = getattr(ml_dsa_65, "SECRET_KEY_SIZE",  None)
    sig_size_module = getattr(ml_dsa_65, "SIGNATURE_SIZE",  None)

    # Tổng hợp
    now_utc = datetime.now(timezone.utc)
    result = {
        "generated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "algorithm": "ML-DSA-65",
        "rounds": rounds,
        "system": {
            "os":               f"{platform.system()} {platform.version()}",
            "machine":          platform.machine(),
            "processor":        platform.processor(),
            "python":           sys.version,
            "pqcrypto_version": _pqcrypto_version(),
        },
        "algorithm_constants": {
            "PUBLIC_KEY_SIZE_bytes":  pk_size_module,
            "SECRET_KEY_SIZE_bytes":  sk_size_module,
            "SIGNATURE_SIZE_bytes":   sig_size_module,
        },
        "keygen": keygen_result,
        "sign":   sign_result_clean,
        "verify": verify_result,
        "summary": {
            "keygen_avg_ms":              keygen_result["keygen_ms_avg"],
            "sign_avg_ms_1kb":            sign_result_clean.get("1 KB", {}).get("sign_ms_avg"),
            "sign_avg_ms_1mb":            sign_result_clean.get("1 MB", {}).get("sign_ms_avg"),
            "sign_avg_ms_1gb":            sign_result_clean.get("1 GB", {}).get("sign_ms_avg"),
            "verify_avg_ms_1kb":          verify_result.get("1 KB", {}).get("verify_ms_avg"),
            "verify_avg_ms_1mb":          verify_result.get("1 MB", {}).get("verify_ms_avg"),
            "verify_avg_ms_1gb":          verify_result.get("1 GB", {}).get("verify_ms_avg"),
            "signature_size_bytes":       sig_size_standard,
            "public_key_size_bytes":      keygen_result["public_key_size_bytes"],
            "private_key_size_bytes":     keygen_result["private_key_size_bytes"],
        },
    }

    # Xuất file
    os.makedirs(output_dir, exist_ok=True)
    timestamp = now_utc.strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join(output_dir, f"benchmark_{timestamp}.json")
    txt_path  = os.path.join(output_dir, f"benchmark_{timestamp}.txt")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    txt_content = build_txt_report(result)
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(txt_content)

    # In tóm tắt ra console
    print()
    print(SEPARATOR)
    print("  KET QUA TONG QUAN")
    print(SEPARATOR)
    s = result["summary"]
    print(f"  Sinh khoa (avg)  : {fmt_ms(s['keygen_avg_ms'])}")
    print(f"  Ky  1 KB   (avg) : {fmt_ms(s['sign_avg_ms_1kb'])}")
    print(f"  Ky  1 MB   (avg) : {fmt_ms(s['sign_avg_ms_1mb'])}")
    print(f"  Ky  1 GB   (avg) : {fmt_ms(s['sign_avg_ms_1gb'])}")
    print(f"  Xac thuc 1 KB    : {fmt_ms(s['verify_avg_ms_1kb'])}")
    print(f"  Xac thuc 1 MB    : {fmt_ms(s['verify_avg_ms_1mb'])}")
    print(f"  Xac thuc 1 GB    : {fmt_ms(s['verify_avg_ms_1gb'])}")
    print(f"  Kich thuoc chu ky: {s['signature_size_bytes']} bytes")
    print(f"  Khoa cong khai   : {s['public_key_size_bytes']} bytes")
    print(f"  Khoa bi mat      : {s['private_key_size_bytes']} bytes")
    print(SEPARATOR)
    print(f"\n  [OK] Da xuat JSON : {json_path}")
    print(f"  [OK] Da xuat TXT  : {txt_path}")
    print()


def parse_args():
    parser = argparse.ArgumentParser(
        description="Benchmark ML-DSA-65 — PQC-FileSigner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--rounds", "-r",
        type=int,
        default=10,
        help="So vong lap do luong (mac dinh: 10)",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "results"),
        help="Thu muc xuat ket qua (mac dinh: results/)",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run_benchmark(rounds=args.rounds, output_dir=args.output)
