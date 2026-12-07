"""Multi-threaded TCP port scanning engine with live progress and cancellation."""

import errno
import re
import socket
import ssl
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

from config import COMMON_SERVICES, HTTP_PROBE_PORTS, TLS_PROBE_PORTS
from scanner.insights import calculate_exposure_score, generate_security_insights

# Platform-agnostic socket errno sets for Closed vs Filtered classification
CLOSED_ERRNOS = {
    errno.ECONNREFUSED,
    10061,  # WSAECONNREFUSED on Windows
    errno.ECONNRESET,
    10054,  # WSAECONNRESET on Windows
}

FILTERED_ERRNOS = {
    errno.ETIMEDOUT,
    10060,  # WSAETIMEDOUT on Windows
    10035,  # WSAEWOULDBLOCK (returned by connect_ex on Windows timeout)
    10036,  # WSAEINPROGRESS
    getattr(errno, "EWOULDBLOCK", 10035),
    getattr(errno, "EINPROGRESS", 10036),
    errno.EHOSTUNREACH,
    10065,  # WSAEHOSTUNREACH on Windows
    errno.ENETUNREACH,
    10051,  # WSAENETUNREACH on Windows
}


def identify_service(port: int) -> Tuple[str, str]:
    """Identify the common service name and description for a TCP port."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        svc = socket.getservbyport(port, "tcp").upper()
        return svc, f"Standard TCP service ({svc})"
    except OSError:
        return "Unknown", "Unregistered or custom service"


def _extract_http_summary(raw_bytes: bytes) -> str:
    """Extract HTTP status line and Server header from an HTTP response."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return ""
    status_line = lines[0][:60]
    server = ""
    for ln in lines[1:]:
        if ln.lower().startswith("server:"):
            server = ln.split(":", 1)[1].strip()[:45]
            break
    return f"{status_line} ({server})" if server else status_line


def _format_cert_summary(cert: Dict[str, object]) -> str:
    """Format issuer and expiry days remaining from a verified X.509 peer certificate."""
    parts: List[str] = []
    issuer_tuples = cert.get("issuer") or ()
    issuer_name = ""
    for rdn in issuer_tuples:
        for key, val in rdn:
            if key in ("organizationName", "commonName"):
                issuer_name = str(val)[:28]
                break
        if issuer_name:
            break
    if issuer_name:
        parts.append(f"Issuer: {issuer_name}")

    not_after = cert.get("notAfter")
    if not_after:
        try:
            exp_dt = datetime.strptime(str(not_after), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
            if days_left < 0:
                parts.append(f"EXPIRED ({abs(days_left)}d ago)")
            elif days_left <= 14:
                parts.append(f"Expires soon ({days_left}d)")
            else:
                parts.append(f"Valid ({days_left}d left)")
        except ValueError:
            pass
    return " · ".join(parts)


def _inspect_tls_banner(sock: socket.socket, target_ip: str, port: int, server_name: Optional[str]) -> str:
    """Inspect TLS version, cipher, certificate issuer/expiry, and HTTPS Server header."""
    sni_host = server_name or target_ip
    cert_note = ""

    def _read_tls(ctx: ssl.SSLContext, s: socket.socket, include_cert: bool) -> str:
        with ctx.wrap_socket(s, server_hostname=sni_host) as ssock:
            tls_ver = ssock.version() or "TLS"
            cipher_info = ssock.cipher()
            cipher_name = cipher_info[0] if cipher_info else ""
            summary = f"{tls_ver} ({cipher_name})" if cipher_name else tls_ver
            if include_cert:
                c_txt = _format_cert_summary(ssock.getpeercert() or {})
                if c_txt:
                    summary = f"{summary} · {c_txt}"
            elif cert_note:
                summary = f"{summary} · {cert_note}"
            if port in (443, 8443):
                try:
                    req = f"HEAD / HTTP/1.0\r\nHost: {sni_host}\r\nConnection: close\r\n\r\n".encode("ascii")
                    ssock.sendall(req)
                    http_info = _extract_http_summary(ssock.recv(512))
                    if http_info:
                        summary = f"{summary} · {http_info}"
                except OSError:
                    pass
            return summary[:150]

    try:
        verified_ctx = ssl.create_default_context()
        sock.settimeout(0.8)
        return _read_tls(verified_ctx, sock, include_cert=True)
    except ssl.SSLCertVerificationError as exc:
        cert_note = "Self-Signed / Unverified Cert"
        if "expired" in str(exc).lower():
            cert_note = "EXPIRED / Unverified Cert"
        unverified_ctx = ssl.create_default_context()
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        fallback = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        fallback.settimeout(0.8)
        try:
            fallback.connect((target_ip, port))
            return _read_tls(unverified_ctx, fallback, include_cert=False)
        except OSError:
            return cert_note
        finally:
            try:
                fallback.close()
            except OSError:
                pass
    except OSError:
        return ""


def _probe_open_banner(sock: socket.socket, target_ip: str, port: int, server_name: Optional[str] = None) -> str:
    """Safely peek passive banner or run lightweight HTTP/TLS metadata probe."""
    try:
        sock.settimeout(0.15)
        raw = sock.recv(128)
        if raw:
            return raw.decode("utf-8", errors="replace").replace("\x00", "").strip().replace("\r", " ").replace("\n", " ")[:100]
    except OSError:
        pass

    if port in HTTP_PROBE_PORTS:
        try:
            sock.settimeout(0.35)
            host_hdr = server_name or target_ip
            req = f"HEAD / HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n".encode("ascii")
            sock.sendall(req)
            resp = sock.recv(512)
            return _extract_http_summary(resp)
        except OSError:
            return ""

    if port in TLS_PROBE_PORTS:
        return _inspect_tls_banner(sock, target_ip, port, server_name)

    return ""


def scan_single_port(
    target_ip: str,
    port: int,
    timeout: float,
    server_name: Optional[str] = None,
) -> Dict[str, object]:
    """Probe a single TCP port using connect_ex and classify Open/Closed/Filtered/Unknown."""
    service_name, service_desc = identify_service(port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.perf_counter()

    try:
        err = sock.connect_ex((target_ip, port))
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

        if err == 0:
            banner = _probe_open_banner(sock, target_ip, port, server_name=server_name)
            extra = service_desc if not banner else f"{service_desc} | {banner}"
            return {
                "port": port,
                "protocol": "TCP",
                "status": "Open",
                "service": service_name,
                "response_time_ms": elapsed_ms,
                "info": extra,
            }

        if err in CLOSED_ERRNOS:
            return {
                "port": port,
                "protocol": "TCP",
                "status": "Closed",
                "service": service_name,
                "response_time_ms": elapsed_ms,
                "info": "Connection refused (RST/ACK received)",
            }

        if err in FILTERED_ERRNOS:
            return {
                "port": port,
                "protocol": "TCP",
                "status": "Filtered",
                "service": service_name,
                "response_time_ms": elapsed_ms,
                "info": "Connection timed out or unreachable (likely filtered by firewall)",
            }

        return {
            "port": port,
            "protocol": "TCP",
            "status": "Unknown",
            "service": service_name,
            "response_time_ms": elapsed_ms,
            "info": f"Socket error code {err}",
        }

    except socket.timeout:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "port": port,
            "protocol": "TCP",
            "status": "Filtered",
            "service": service_name,
            "response_time_ms": elapsed_ms,
            "info": "TCP handshake timed out (Filtered / dropped by firewall)",
        }
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        err_no = getattr(exc, "errno", None)
        if err_no in CLOSED_ERRNOS:
            status = "Closed"
            detail = "Connection refused"
        elif err_no in FILTERED_ERRNOS:
            status = "Filtered"
            detail = "Host or network unreachable / timed out"
        else:
            status = "Unknown"
            detail = str(exc)
        return {
            "port": port,
            "protocol": "TCP",
            "status": status,
            "service": service_name,
            "response_time_ms": elapsed_ms,
            "info": detail,
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _udp_probe_payload(port: int) -> bytes:
    """Return a minimal safe datagram payload tailored for common UDP services."""
    if port == 53:
        # Minimal DNS query header (transaction id 0x1234, standard query for '.')
        return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01"
    if port == 123:
        # NTP v3 client mode request packet (48 bytes)
        return b"\x1b" + b"\x00" * 47
    return b"\r\n"


def scan_single_udp_port(target_ip: str, port: int, timeout: float) -> Dict[str, object]:
    """Probe a single UDP port using a connected datagram socket."""
    service_name, service_desc = identify_service(port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.perf_counter()

    try:
        sock.connect((target_ip, port))
        sock.send(_udp_probe_payload(port))
        data = sock.recv(128)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        preview = data.decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " ")[:60]
        extra = f"{service_desc} | UDP reply ({len(data)} bytes)"
        if preview and re.search(r"[A-Za-z0-9]{2,}", preview):
            extra = f"{extra}: {preview}"
        return {
            "port": port,
            "protocol": "UDP",
            "status": "Open",
            "service": service_name,
            "response_time_ms": elapsed_ms,
            "info": extra,
        }
    except (ConnectionRefusedError, ConnectionResetError):
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "port": port,
            "protocol": "UDP",
            "status": "Closed",
            "service": service_name,
            "response_time_ms": elapsed_ms,
            "info": "ICMP Port Unreachable received",
        }
    except socket.timeout:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "port": port,
            "protocol": "UDP",
            "status": "Filtered",
            "service": service_name,
            "response_time_ms": elapsed_ms,
            "info": "No UDP reply or ICMP unreachable (Open|Filtered)",
        }
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        err_no = getattr(exc, "errno", None)
        if err_no in CLOSED_ERRNOS:
            return {
                "port": port,
                "protocol": "UDP",
                "status": "Closed",
                "service": service_name,
                "response_time_ms": elapsed_ms,
                "info": "ICMP Port Unreachable received",
            }
        return {
            "port": port,
            "protocol": "UDP",
            "status": "Unknown",
            "service": service_name,
            "response_time_ms": elapsed_ms,
            "info": str(exc),
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass


class ScanJob:
    """Represents a single asynchronous TCP/UDP port scan with thread-safe progress state."""

    def __init__(
        self,
        target_info: Dict[str, object],
        ports: List[int],
        port_spec: str,
        speed: str,
        timeout: float,
        max_workers: int,
        protocol: str = "TCP",
        note: str = "",
        owner_user_id: Optional[int] = None,
        on_complete: Optional[Callable[[Dict[str, object]], Optional[int]]] = None,
    ) -> None:
        self.scan_id = str(uuid.uuid4())
        self.owner_user_id = owner_user_id
        self.input_target = str(target_info["input_target"])
        self.target_ip = str(target_info["target_ip"])
        self.hostname = str(target_info["hostname"])
        self.ports = ports
        self.port_spec = port_spec
        self.protocol = protocol.upper()
        self.note = note
        self.speed = speed
        self.timeout = timeout

        protos = ["TCP", "UDP"] if self.protocol == "BOTH" else [self.protocol]
        self.tasks: List[Tuple[int, str]] = [(p, pr) for p in ports for pr in protos]
        self.max_workers = min(max_workers, max(1, len(self.tasks)))
        self.on_complete = on_complete

        self.total_ports = len(self.tasks)
        self.scanned_ports = 0
        self.status = "running"  # running | completed | stopped | failed
        self.error_message: Optional[str] = None
        self.created_at = datetime.now(timezone.utc).isoformat()
        self.duration_sec = 0.0
        self.current_port: Optional[int] = None

        self.open_count = 0
        self.closed_count = 0
        self.filtered_count = 0
        self.unknown_count = 0

        self.results: List[Dict[str, object]] = []
        self.insights: List[Dict[str, str]] = []
        self.db_scan_id: Optional[int] = None

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._started_perf = time.perf_counter()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Start the scan in a background worker thread."""
        self._thread = threading.Thread(target=self._run, name=f"scan-{self.scan_id[:8]}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Signal the running scan to stop gracefully."""
        self._stop_event.set()

    def wait(self, timeout: Optional[float] = None) -> None:
        """Wait for the background scan thread to finish."""
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def _run(self) -> None:
        """Execute port probes using a bounded ThreadPoolExecutor."""
        try:
            executor = ThreadPoolExecutor(max_workers=self.max_workers)
            try:
                futures = {}
                for port, proto in self.tasks:
                    if self._stop_event.is_set():
                        break
                    if proto == "UDP":
                        fut = executor.submit(scan_single_udp_port, self.target_ip, port, self.timeout)
                    else:
                        fut = executor.submit(
                            scan_single_port,
                            self.target_ip,
                            port,
                            self.timeout,
                            self.hostname if self.hostname != self.target_ip else None,
                        )
                    futures[fut] = (port, proto)

                for fut in as_completed(futures):
                    if self._stop_event.is_set():
                        for pending in futures:
                            pending.cancel()
                        break

                    port, proto = futures[fut]
                    try:
                        res = fut.result()
                    except Exception as exc:
                        svc, _ = identify_service(port)
                        res = {
                            "port": port,
                            "protocol": proto,
                            "status": "Unknown",
                            "service": svc,
                            "response_time_ms": 0.0,
                            "info": f"Worker error: {exc}",
                        }

                    with self._lock:
                        self.results.append(res)
                        self.scanned_ports += 1
                        self.current_port = port
                        st = res["status"]
                        if st == "Open":
                            self.open_count += 1
                        elif st == "Closed":
                            self.closed_count += 1
                        elif st == "Filtered":
                            self.filtered_count += 1
                        else:
                            self.unknown_count += 1
                        self.duration_sec = round(time.perf_counter() - self._started_perf, 2)
            finally:
                executor.shutdown(wait=False, cancel_futures=True)

            with self._lock:
                self.results.sort(key=lambda item: (int(item["port"]), str(item["protocol"])))
                self.duration_sec = round(time.perf_counter() - self._started_perf, 2)
                self.insights = generate_security_insights(self.results)
                final_status = "stopped" if self._stop_event.is_set() else "completed"
                self.current_port = None

            if self.on_complete is not None:
                snap = self.snapshot(include_results=True)
                snap["status"] = final_status
                self.db_scan_id = self.on_complete(snap)

            with self._lock:
                self.status = final_status
        except Exception as exc:
            with self._lock:
                self.duration_sec = round(time.perf_counter() - self._started_perf, 2)
                self.error_message = str(exc)
            if self.on_complete is not None:
                snap = self.snapshot(include_results=True)
                snap["status"] = "failed"
                try:
                    self.db_scan_id = self.on_complete(snap)
                except Exception:
                    pass
            with self._lock:
                self.status = "failed"

    def snapshot(self, include_results: bool = False) -> Dict[str, object]:
        """Return a thread-safe dictionary of scan progress and optional results."""
        with self._lock:
            progress = round((self.scanned_ports / self.total_ports) * 100, 1) if self.total_ports else 100.0
            elapsed = (
                round(time.perf_counter() - self._started_perf, 2)
                if self.status == "running"
                else self.duration_sec
            )
            open_ports = [r for r in self.results if r["status"] == "Open"]

            data: Dict[str, object] = {
                "scan_id": self.scan_id,
                "db_scan_id": self.db_scan_id,
                "input_target": self.input_target,
                "target_ip": self.target_ip,
                "hostname": self.hostname,
                "port_spec": self.port_spec,
                "protocol": self.protocol,
                "note": self.note,
                "speed": self.speed,
                "timeout": self.timeout,
                "max_workers": self.max_workers,
                "status": self.status,
                "error_message": self.error_message,
                "total_ports": self.total_ports,
                "scanned_ports": self.scanned_ports,
                "progress_percent": progress,
                "current_port": self.current_port,
                "open_count": self.open_count,
                "closed_count": self.closed_count,
                "filtered_count": self.filtered_count,
                "unknown_count": self.unknown_count,
                "duration_sec": elapsed,
                "created_at": self.created_at,
                "open_ports_preview": sorted(open_ports, key=lambda item: int(item["port"]))[:50],
            }

            if include_results:
                data["ports"] = list(self.results)
                data["insights"] = list(self.insights)
                data["exposure"] = calculate_exposure_score(self.results)

            return data


class ScanManager:
    """Tracks active and recently completed scan jobs in memory."""

    def __init__(self) -> None:
        self._jobs: Dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def register(self, job: ScanJob) -> None:
        """Store and start a new ScanJob."""
        with self._lock:
            self._jobs[job.scan_id] = job
        job.start()

    def get(self, scan_id: str) -> Optional[ScanJob]:
        """Retrieve a ScanJob by ID."""
        with self._lock:
            return self._jobs.get(scan_id)

    def stop(self, scan_id: str) -> Optional[ScanJob]:
        """Stop a running ScanJob if it exists."""
        job = self.get(scan_id)
        if job is not None and job.status == "running":
            job.stop()
        return job

    def active_count(self) -> int:
        """Return the number of currently running scan jobs."""
        with self._lock:
            return sum(1 for j in self._jobs.values() if j.status == "running")
