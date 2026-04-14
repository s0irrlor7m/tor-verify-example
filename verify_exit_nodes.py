#!/usr/bin/env python3
"""
Verify Tor exit nodes from exit_ip.txt.

Three independent verifiers:
  1. Onionoo — batch-fetch relay metadata from the Tor Metrics API
               (fingerprint, or_addresses, flags, running, platform, last_seen, country, AS)
  2. TCP scan — probe advertised OR ports for reachability + banner grab
  3. Circuit  — attempt to build a 1-hop Tor circuit through the relay
                (requires stem library + a running Tor daemon with control port enabled)

Usage:
  python3 verify_exit_nodes.py [--input exit_ip.txt] [--output results.csv]
                               [--workers 50] [--timeout 5] [--batch 100]
                               [--tor-host 127.0.0.1] [--tor-port 9051]
                               [--tor-password ""] [--skip-circuit]
"""

import argparse
import csv
import json
import socket
import sys
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, fields
from datetime import datetime
from pathlib import Path

try:
    from stem.control import Controller as StemController
    import stem
    HAS_STEM = True
except ImportError:
    HAS_STEM = False

ONIONOO_URL    = "https://onionoo.torproject.org/details"
ONIONOO_FIELDS = "fingerprint,or_addresses,flags,running,platform,last_seen,country,as_name,as"
BANNER_BYTES   = 256
FALLBACK_PORTS = (9001,)   # used when Onionoo has no record for a relay


# ── Data models ───────────────────────────────────────────────────────────────

@dataclass
class ExitRecord:
    fingerprint: str
    published: str
    last_status: str
    exit_address: str
    exit_time: str


@dataclass
class OnionooInfo:
    found: bool
    running: bool         = False
    flags: str            = ""
    platform: str         = ""
    last_seen: str        = ""
    country: str          = ""
    as_name: str          = ""
    or_ports: list        = None
    raw_or_addresses: str = ""


@dataclass
class VerifyResult:
    # ── Identity ──────────────────────────────────────────────────────────────
    fingerprint: str
    ip: str
    published: str
    last_status: str
    exit_time: str

    # ── Verifier 1: Onionoo ───────────────────────────────────────────────────
    v1_found: bool
    v1_running: bool
    v1_flags: str
    v1_platform: str
    v1_last_seen: str
    v1_country: str
    v1_as: str
    v1_or_addresses: str  # raw string e.g. "1.2.3.4:9001"

    # ── Verifier 2: TCP scan ──────────────────────────────────────────────────
    v2_probed_ports: str  # JSON list — ports tested
    v2_open_ports: str    # JSON list — ports that responded
    v2_banners: str       # JSON dict port→snippet
    v2_reachable: bool

    # ── Verifier 3: Circuit build ─────────────────────────────────────────────
    v3_circuit_built: bool
    v3_circuit_error: str

    # ── Meta ──────────────────────────────────────────────────────────────────
    errors: str


# ── Parsing ───────────────────────────────────────────────────────────────────

def parse_exit_file(path: Path) -> list[ExitRecord]:
    records: list[ExitRecord] = []
    with open(path) as f:
        first_line = f.readline().strip()

    if first_line.startswith("ExitNode "):
        current: dict[str, str] = {}
        with open(path) as f:
            for raw in f:
                line = raw.strip()
                if line.startswith("ExitNode "):
                    current = {"fingerprint": line.split(None, 1)[1]}
                elif line.startswith("Published "):
                    current["published"] = line.split(None, 1)[1]
                elif line.startswith("LastStatus "):
                    current["last_status"] = line.split(None, 1)[1]
                elif line.startswith("ExitAddress "):
                    parts = line.split()
                    current["exit_address"] = parts[1]
                    current["exit_time"] = " ".join(parts[2:]) if len(parts) > 2 else ""
                    if "fingerprint" in current:
                        records.append(ExitRecord(
                            fingerprint=current.get("fingerprint", ""),
                            published=current.get("published", ""),
                            last_status=current.get("last_status", ""),
                            exit_address=current["exit_address"],
                            exit_time=current["exit_time"],
                        ))
    else:
        with open(path) as f:
            for raw in f:
                ip = raw.strip()
                if ip and not ip.startswith("#"):
                    records.append(ExitRecord(
                        fingerprint="", published="", last_status="",
                        exit_address=ip, exit_time="",
                    ))
    return records


# ── Onionoo helpers ───────────────────────────────────────────────────────────

def _extract_port(addr: str) -> int | None:
    """Parse port from 'IP:port' or '[IPv6]:port'."""
    try:
        return int(addr.rsplit(":", 1)[-1])
    except (ValueError, IndexError):
        return None


def fetch_onionoo_batch(fingerprints: list[str], timeout: float) -> dict[str, OnionooInfo]:
    """
    Fetch Onionoo details for a batch of fingerprints.
    Returns a dict keyed by uppercase fingerprint.
    """
    lookup = ",".join(fingerprints)
    url = f"{ONIONOO_URL}?lookup={lookup}&fields={ONIONOO_FIELDS}"
    result: dict[str, OnionooInfo] = {}

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "tor-measure/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
    except (urllib.error.URLError, json.JSONDecodeError):
        for fp in fingerprints:
            result[fp.upper()] = OnionooInfo(found=False)
        return result

    for relay in data.get("relays", []):
        fp = relay.get("fingerprint", "").upper()

        or_addresses = relay.get("or_addresses", [])
        or_ports = []
        for addr in or_addresses:
            p = _extract_port(addr)
            if p and p not in or_ports:
                or_ports.append(p)

        result[fp] = OnionooInfo(
            found=True,
            running=relay.get("running", False),
            flags=",".join(relay.get("flags", [])),
            platform=relay.get("platform", ""),
            last_seen=relay.get("last_seen", ""),
            country=relay.get("country", ""),
            as_name=relay.get("as_name", relay.get("as", "")),
            or_ports=or_ports,
            raw_or_addresses="; ".join(or_addresses),
        )

    for fp in fingerprints:
        if fp.upper() not in result:
            result[fp.upper()] = OnionooInfo(found=False)

    return result


def fetch_onionoo_all(fingerprints: list[str], batch_size: int, timeout: float) -> dict[str, OnionooInfo]:
    """Fetch Onionoo info for all fingerprints in batches."""
    combined: dict[str, OnionooInfo] = {}
    batches = [fingerprints[i:i+batch_size] for i in range(0, len(fingerprints), batch_size)]
    print(f"Fetching Onionoo data in {len(batches)} batches of up to {batch_size} …")
    for i, batch in enumerate(batches, 1):
        combined.update(fetch_onionoo_batch(batch, timeout))
        print(f"  batch {i}/{len(batches)} done ({len(combined)} relays fetched)")
        if i < len(batches):
            time.sleep(0.5)
    return combined


# ── TCP helpers ───────────────────────────────────────────────────────────────

def tcp_connect(ip: str, port: int, timeout: float) -> socket.socket | None:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        return s
    except OSError:
        return None


def grab_banner(ip: str, port: int, timeout: float) -> bytes:
    s = tcp_connect(ip, port, timeout)
    if s is None:
        return b""
    try:
        return s.recv(BANNER_BYTES)
    except OSError:
        return b""
    finally:
        s.close()


# ── TCP verifier ──────────────────────────────────────────────────────────────

def verify_tcp(record: ExitRecord, info: OnionooInfo, timeout: float) -> tuple[list[int], list[int], dict[str, str]]:
    """
    Returns (probed_ports, open_ports, banners).
    """
    ip = record.exit_address

    probe_ports = list(info.or_ports) if (info.found and info.or_ports) else list(FALLBACK_PORTS)

    open_ports: list[int] = []
    for port in probe_ports:
        s = tcp_connect(ip, port, timeout)
        if s:
            open_ports.append(port)
            s.close()

    banners: dict[str, str] = {}
    for port in open_ports:
        raw = grab_banner(ip, port, timeout)
        if raw:
            try:
                banners[str(port)] = raw.decode("utf-8", errors="strict").strip()[:120]
            except UnicodeDecodeError:
                banners[str(port)] = raw[:64].hex()

    return probe_ports, open_ports, banners


# ── Circuit verifier ──────────────────────────────────────────────────────────

def build_circuit(controller, fingerprint: str, timeout: float) -> tuple[bool, str]:
    """
    Attempt to build a 1-hop Tor circuit to the relay identified by fingerprint.
    Returns (success, error_message).
    stem's Controller is internally thread-safe; no external lock needed.
    """
    if not fingerprint:
        return False, "no fingerprint"
    try:
        cid = controller.new_circuit(
            [fingerprint],
            await_build=True,
            timeout=timeout,
        )
        controller.close_circuit(cid)
        return True, ""
    except stem.Timeout:
        return False, "timeout"
    except stem.CircuitExtensionFailed as e:
        return False, f"extension failed: {e}"
    except Exception as e:
        return False, str(e)


def run_circuit_verifier(
    records: list[ExitRecord],
    timeout: float,
    workers: int,
    tor_host: str,
    tor_port: int,
    tor_password: str,
) -> dict[str, tuple[bool, str]]:
    """
    Build circuits for all records that have a fingerprint.
    Returns dict keyed by uppercase fingerprint -> (success, error).
    """
    results: dict[str, tuple[bool, str]] = {}

    if not HAS_STEM:
        msg = "stem not installed (pip install stem)"
        for r in records:
            results[r.fingerprint.upper() or r.exit_address] = (False, msg)
        return results

    try:
        controller = StemController.from_port(address=tor_host, port=tor_port)
        controller.authenticate(password=tor_password)
    except Exception as e:
        msg = f"controller connect failed: {e}"
        for r in records:
            results[r.fingerprint.upper() or r.exit_address] = (False, msg)
        return results

    completed = 0
    total = len(records)

    def task(record: ExitRecord) -> tuple[str, bool, str]:
        key = record.fingerprint.upper() if record.fingerprint else record.exit_address
        ok, err = build_circuit(controller, record.fingerprint, timeout)
        return key, ok, err

    print(f"\nBuilding circuits with {workers} workers, {timeout}s timeout …\n")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(task, r): r for r in records}
        for future in as_completed(futures):
            completed += 1
            key, ok, err = future.result()
            results[key] = (ok, err)
            status = "OK" if ok else f"FAIL ({err[:50]})"
            print(f"  [{completed:4d}/{total}] circuit {key[:16]} … {status}")

    controller.close()
    return results


# ── Main verification ─────────────────────────────────────────────────────────

def verify_one(record: ExitRecord, info: OnionooInfo, timeout: float) -> VerifyResult:
    probe_ports, open_ports, banners = verify_tcp(record, info, timeout)

    return VerifyResult(
        fingerprint=record.fingerprint,
        ip=record.exit_address,
        published=record.published,
        last_status=record.last_status,
        exit_time=record.exit_time,
        # Verifier 1
        v1_found=info.found,
        v1_running=info.running,
        v1_flags=info.flags,
        v1_platform=info.platform,
        v1_last_seen=info.last_seen,
        v1_country=info.country,
        v1_as=info.as_name,
        v1_or_addresses=info.raw_or_addresses,
        # Verifier 2
        v2_probed_ports=json.dumps(probe_ports),
        v2_open_ports=json.dumps(open_ports),
        v2_banners=json.dumps(banners),
        v2_reachable=bool(open_ports),
        # Verifier 3 — filled in later
        v3_circuit_built=False,
        v3_circuit_error="pending",
        errors="",
    )


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Verify Tor exit nodes via 3 independent verifiers")
    parser.add_argument("--input",        default="exit_ip.txt",  help="Input file (default: exit_ip.txt)")
    parser.add_argument("--output",       default="results.csv",  help="CSV output (default: results.csv)")
    parser.add_argument("--workers",      type=int,   default=50, help="Parallel workers (default: 50)")
    parser.add_argument("--timeout",      type=float, default=5,  help="TCP/Onionoo timeout seconds (default: 5)")
    parser.add_argument("--batch",        type=int,   default=100,help="Onionoo fingerprints per request (default: 100)")
    parser.add_argument("--tor-host",     default="127.0.0.1",    help="Tor control host (default: 127.0.0.1)")
    parser.add_argument("--tor-port",     type=int,   default=9051,help="Tor control port (default: 9051)")
    parser.add_argument("--tor-password", default="",             help="Tor control password (default: empty)")
    parser.add_argument("--circuit-timeout", type=float, default=10, help="Per-circuit build timeout (default: 10)")
    parser.add_argument("--skip-circuit",  action="store_true", help="Skip verifier 3 (circuit build)")
    parser.add_argument("--only-circuit",  action="store_true", help="Run verifier 3 only (skip Onionoo + TCP)")
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.exists():
        sys.exit(f"Error: '{input_path}' not found")

    print(f"Parsing {input_path} …")
    records = parse_exit_file(input_path)

    # Deduplicate by IP
    seen: set[str] = set()
    unique: list[ExitRecord] = []
    for r in records:
        if r.exit_address not in seen:
            seen.add(r.exit_address)
            unique.append(r)
    print(f"  {len(records)} records → {len(unique)} unique IPs\n")

    # ── Verifier 1: Onionoo ───────────────────────────────────────────────────
    onionoo_map: dict[str, OnionooInfo] = {}
    v1_found = v1_running = 0

    if args.only_circuit:
        print("━" * 44)
        print(" Verifier 1: Onionoo  [SKIPPED]")
        print("━" * 44 + "\n")
        for r in unique:
            key = r.fingerprint.upper() if r.fingerprint else r.exit_address
            onionoo_map[key] = OnionooInfo(found=False)
    else:
        print("━" * 44)
        print(" Verifier 1: Onionoo")
        print("━" * 44)
        fps_with_fp = [r.fingerprint for r in unique if r.fingerprint]
        if fps_with_fp:
            onionoo_map = fetch_onionoo_all(fps_with_fp, args.batch, args.timeout * 2)
        for r in unique:
            if not r.fingerprint:
                onionoo_map[r.exit_address] = OnionooInfo(found=False)
        v1_found   = sum(1 for v in onionoo_map.values() if v.found)
        v1_running = sum(1 for v in onionoo_map.values() if v.running)
        print(f"\n  Found   : {v1_found}/{len(unique)}")
        print(f"  Running : {v1_running}/{len(unique)}\n")

    # ── Verifier 2: TCP scan ──────────────────────────────────────────────────
    results: list[VerifyResult] = []
    v2_reachable = 0

    if args.only_circuit:
        print("━" * 44)
        print(" Verifier 2: TCP scan  [SKIPPED]")
        print("━" * 44 + "\n")
        for rec in unique:
            results.append(VerifyResult(
                fingerprint=rec.fingerprint, ip=rec.exit_address,
                published=rec.published, last_status=rec.last_status,
                exit_time=rec.exit_time,
                v1_found=False, v1_running=False, v1_flags="", v1_platform="",
                v1_last_seen="", v1_country="", v1_as="", v1_or_addresses="",
                v2_probed_ports="[]", v2_open_ports="[]", v2_banners="{}",
                v2_reachable=False,
                v3_circuit_built=False, v3_circuit_error="pending",
                errors="",
            ))
    else:
        print("━" * 44)
        print(" Verifier 2: TCP scan")
        print("━" * 44)
        print(f"\n  Starting with {args.workers} workers, {args.timeout}s timeout …\n")

        completed = 0
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {
                pool.submit(
                    verify_one, rec,
                    onionoo_map.get(rec.fingerprint.upper() if rec.fingerprint else rec.exit_address,
                                    OnionooInfo(found=False)),
                    args.timeout,
                ): rec
                for rec in unique
            }
            for future in as_completed(futures):
                completed += 1
                try:
                    result = future.result()
                except Exception as exc:
                    rec = futures[future]
                    info = onionoo_map.get(
                        rec.fingerprint.upper() if rec.fingerprint else rec.exit_address,
                        OnionooInfo(found=False),
                    )
                    result = VerifyResult(
                        fingerprint=rec.fingerprint, ip=rec.exit_address,
                        published=rec.published, last_status=rec.last_status,
                        exit_time=rec.exit_time,
                        v1_found=info.found, v1_running=info.running,
                        v1_flags=info.flags, v1_platform=info.platform,
                        v1_last_seen=info.last_seen, v1_country=info.country,
                        v1_as=info.as_name, v1_or_addresses=info.raw_or_addresses,
                        v2_probed_ports="[]", v2_open_ports="[]", v2_banners="{}",
                        v2_reachable=False,
                        v3_circuit_built=False, v3_circuit_error="pending",
                        errors=str(exc),
                    )
                results.append(result)

                open_ports = json.loads(result.v2_open_ports)
                loc = f"[{result.v1_country}]" if result.v1_found else "[?]"
                status = f"open:{open_ports}" if result.v2_reachable else "OFFLINE"
                print(f"  [{completed:4d}/{len(unique)}] {result.ip:<18} {status:<30} {loc}")

        v2_reachable = sum(1 for r in results if r.v2_reachable)
        port_counts: dict[int, int] = {}
        for r in results:
            for p in json.loads(r.v2_open_ports):
                port_counts[p] = port_counts.get(p, 0) + 1
        top_ports = sorted(port_counts.items(), key=lambda x: -x[1])[:5]

        print(f"\n  Reachable : {v2_reachable}/{len(results)}")
        print(f"  Offline   : {len(results) - v2_reachable}/{len(results)}")
        print(f"  Top ports : {', '.join(f':{p}×{c}' for p, c in top_ports)}\n")

    # ── Verifier 3: Circuit build ─────────────────────────────────────────────
    circuit_map: dict[str, tuple[bool, str]] = {}
    if args.skip_circuit:
        print("━" * 44)
        print(" Verifier 3: Circuit build  [SKIPPED]")
        print("━" * 44 + "\n")
        for r in unique:
            key = r.fingerprint.upper() if r.fingerprint else r.exit_address
            circuit_map[key] = (False, "skipped")
    else:
        print("━" * 44)
        print(" Verifier 3: Circuit build")
        print("━" * 44)
        if not HAS_STEM:
            print("\n  WARNING: stem not installed. Run: pip install stem")
            print("  Skipping circuit verifier.\n")
            for r in unique:
                key = r.fingerprint.upper() if r.fingerprint else r.exit_address
                circuit_map[key] = (False, "stem not installed")
        else:
            circuit_map = run_circuit_verifier(
                unique,
                timeout=args.circuit_timeout,
                workers=min(args.workers, 10),   # be conservative with the controller
                tor_host=args.tor_host,
                tor_port=args.tor_port,
                tor_password=args.tor_password,
            )
            v3_ok = sum(1 for ok, _ in circuit_map.values() if ok)
            print(f"\n  Circuit built : {v3_ok}/{len(unique)}\n")

    # Merge circuit results into VerifyResult objects
    for r in results:
        key = r.fingerprint.upper() if r.fingerprint else r.ip
        ok, err = circuit_map.get(key, (False, "no result"))
        r.v3_circuit_built = ok
        r.v3_circuit_error = err

    # ── Write CSV ─────────────────────────────────────────────────────────────
    output_path = Path(args.output)
    col_names = [f.name for f in fields(VerifyResult)]
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=col_names)
        writer.writeheader()
        for r in sorted(results, key=lambda x: (not x.v3_circuit_built, not x.v2_reachable, not x.v1_found, x.ip)):
            writer.writerow({f.name: getattr(r, f.name) for f in fields(VerifyResult)})

    # ── Final summary ─────────────────────────────────────────────────────────
    total = len(results)
    v3_ok = sum(1 for r in results if r.v3_circuit_built)

    print(f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Summary  ({datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')})
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Total unique IPs          : {total}

 Verifier 1 — Onionoo
   Found in Onionoo        : {v1_found} ({v1_found/total*100:.1f}%)
   Marked running          : {v1_running} ({v1_running/total*100:.1f}%)

 Verifier 2 — TCP scan
   TCP reachable           : {v2_reachable} ({v2_reachable/total*100:.1f}%)
   Offline                 : {total - v2_reachable} ({(total-v2_reachable)/total*100:.1f}%)

 Verifier 3 — Circuit build
   Circuit built           : {v3_ok} ({v3_ok/total*100:.1f}%)
   Circuit failed          : {total - v3_ok} ({(total-v3_ok)/total*100:.1f}%)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Results saved to: {output_path.resolve()}
""")


if __name__ == "__main__":
    main()
