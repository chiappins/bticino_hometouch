"""Async OpenWebNet and SIP client for BTicino HOMETOUCH."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import random
import re
import secrets
import socket
import ssl
import threading
import time
import uuid
from typing import Any, Callable

from .const import (
    DEFAULT_DOOR_ADDR,
    DEFAULT_GATE_ADDR,
    DEFAULT_PORT,
    DEFAULT_SIP_PORT,
    DEFAULT_SIP_SERVER,
    FRAME_DOOR_LOCK_OFF,
    FRAME_DOOR_LOCK_ON,
    FRAME_GATE_OFF,
    FRAME_GATE_ON,
    FRAME_STAIR_LIGHT,
    OWN_ACK,
    OWN_CALL_END_PATTERN,
    OWN_CALL_PATTERN,
    OWN_CMD_SESSION,
    OWN_MONITOR_SESSION,
    OWN_NACK,
)

_LOGGER = logging.getLogger(__name__)


def _decode_wire_hex(s: str) -> str:
    """Decode OpenWebNet 4-chars-per-byte format to lowercase hex string."""
    hex_str = ""
    for i in range(0, len(s), 4):
        chunk = s[i : i + 4]
        if len(chunk) == 4:
            try:
                high = int(chunk[0:2])
                low = int(chunk[2:4])
                val = (high << 4) | low
                hex_str += f"{val:02x}"
            except ValueError:
                pass
    return hex_str


def _encode_wire_hex(hex_str: str) -> str:
    """Encode lowercase hex string to OpenWebNet 4-chars-per-byte format."""
    wire = ""
    try:
        raw_bytes = bytes.fromhex(hex_str)
        for b in raw_bytes:
            high = b >> 4
            low = b & 0x0F
            wire += f"{high:02d}{low:02d}"
    except Exception:
        pass
    return wire


def _calc_hmac_sha256_response(ra_wire: str, password: str) -> tuple[str, str]:
    """Calculate HMAC-SHA256 authentication response according to Legrand OpenWebNet specification.
    Returns (rb_wire, hmac_wire).
    """
    ra_hex = _decode_wire_hex(ra_wire)
    rb_bytes = secrets.token_bytes(32)
    rb_hex = rb_bytes.hex()
    rb_wire = _encode_wire_hex(rb_hex)

    kab_hex = hashlib.sha256(password.encode("utf-8")).hexdigest()
    A = "736F70653E"  # Client identity (ASCII 'sopen>')
    B = "636F70653E"  # Server identity (ASCII 'copen>')

    data_to_hash = (ra_hex + rb_hex + A + B + kab_hex).encode("ascii")
    hmac_digest = hashlib.sha256(data_to_hash).hexdigest()
    hmac_wire = _encode_wire_hex(hmac_digest)

    return rb_wire, hmac_wire


def _parse_digest_challenge(response_text: str) -> dict[str, str]:
    """Parse HTTP/SIP Digest challenge header."""
    for line in response_text.split("\r\n"):
        lower = line.lower()
        if lower.startswith("proxy-authenticate:") or lower.startswith("www-authenticate:"):
            auth_val = line.split(":", 1)[1].strip()
            parts = {}
            for item in auth_val.replace("Digest ", "").split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    parts[k.strip()] = v.strip().strip('"')
            return parts
    return {}


def _compute_digest(method: str, uri: str, realm: str, nonce: str, username: str, password: str, qop: str | None = None, opaque: str | None = None) -> str:
    """Compute RFC 2617 Digest response with qop=auth support."""
    ha1 = hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    if qop and "auth" in qop:
        nc = "00000001"
        cnonce = uuid.uuid4().hex[:8]
        resp = hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode()).hexdigest()
        auth_hdr = (
            f'Digest username="{username}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", response="{resp}", algorithm=MD5, '
            f'cnonce="{cnonce}", nc={nc}, qop=auth'
        )
    else:
        resp = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
        auth_hdr = (
            f'Digest username="{username}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", response="{resp}", algorithm=MD5'
        )
    if opaque:
        auth_hdr += f', opaque="{opaque}"'
    return auth_hdr


def _read_sip_message(sock: ssl.SSLSocket, buf: bytearray) -> tuple[str | None, bytearray]:
    """Read one complete SIP message (headers + Content-Length body) from a TCP/TLS stream."""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return None, buf
        buf.extend(chunk)

    header_end = buf.index(b"\r\n\r\n") + 4
    headers_raw = bytes(buf[:header_end]).decode("utf-8", errors="replace")
    content_length = 0
    for line in headers_raw.split("\r\n"):
        low = line.lower()
        if low.startswith("content-length:") or low.startswith("l:"):
            try:
                content_length = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass

    total_len = header_end + content_length
    while len(buf) < total_len:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)

    msg = bytes(buf[:total_len]).decode("utf-8", errors="replace")
    del buf[:total_len]
    return msg, buf


def _parse_remote_sdp(data: str) -> dict[str, Any] | None:
    """Parse remote SDP parameters for video streaming."""
    try:
        sdp_idx = data.find("v=0")
        if sdp_idx == -1:
            return None
        sdp = data[sdp_idx:]
        remote_ip = None
        remote_port = None
        crypto_key = None
        payload_type = "96"

        for raw_line in sdp.splitlines():
            line = raw_line.strip()
            if line.startswith("c=IN IP4 "):
                remote_ip = line.split("c=IN IP4 ")[1].strip()
            elif line.startswith("m=video "):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        remote_port = int(parts[1])
                    except ValueError:
                        pass
                if len(parts) >= 4:
                    payload_type = parts[3]
            elif "a=crypto:1" in line and "inline:" in line:
                crypto_key = line.split("inline:")[1].strip().split()[0]

        if remote_ip and remote_port and crypto_key:
            return {
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "crypto_key": crypto_key,
                "payload_type": payload_type,
            }
    except Exception as exc:
        _LOGGER.debug("Errore parsing SDP: %s", exc)
    return None


class HometouchClient:
    """Client for communicating with BTicino HOMETOUCH via LAN and SIP TLS."""

    def __init__(
        self,
        host: str,
        port: int = DEFAULT_PORT,
        password: str | None = None,
        sip_user: str | None = None,
        sip_pass: str | None = None,
        sip_domain: str | None = None,
        sip_server: str = DEFAULT_SIP_SERVER,
        sip_port: int = DEFAULT_SIP_PORT,
        cert_file: str | None = None,
        key_file: str | None = None,
        gate_addr: str = DEFAULT_GATE_ADDR,
        door_addr: str = DEFAULT_DOOR_ADDR,
    ) -> None:
        self.host = host
        self.port = port
        self.password = password
        if sip_user and "@" in sip_user:
            user_part, domain_part = sip_user.split("@", 1)
            self.sip_user = user_part
            self.sip_domain = sip_domain or domain_part
        else:
            self.sip_user = sip_user
            self.sip_domain = sip_domain

        if self.sip_domain and "." not in self.sip_domain:
            self.sip_domain = f"{self.sip_domain}.bs.iotleg.com"

        self.sip_pass = sip_pass
        self.sip_server = sip_server
        self.sip_port = sip_port
        self.cert_file = cert_file
        self.key_file = key_file
        self.gate_addr = gate_addr
        self.door_addr = door_addr

        self._listeners: list[Callable[[str, bool], None]] = []
        self._is_call_active = False
        self._is_gate_call_active = False
        self._is_door_call_active = False
        self._last_call_address: str | None = None
        self._last_call_source: str | None = None
        self._last_call_frame: str | None = None
        self._running = False
        self._monitor_task: asyncio.Task | None = None

        self.is_video_active = False
        self.video_ready_event = asyncio.Event()
        self.last_sdp_path: str | None = None
        self.active_devaddr: str | None = None
        self._video_stop_event = threading.Event()
        self._video_lock = threading.Lock()
        self._last_video_end_ts: float = 0.0

    @property
    def is_call_active(self) -> bool:
        """Return True if any doorbell call is active."""
        return self._is_call_active

    @property
    def is_gate_call_active(self) -> bool:
        """Return True if gate doorbell call is active."""
        return self._is_gate_call_active

    @property
    def is_door_call_active(self) -> bool:
        """Return True if door doorbell call is active."""
        return self._is_door_call_active

    @property
    def last_call_address(self) -> str | None:
        """Return bus address of last incoming call."""
        return self._last_call_address

    @property
    def last_call_source(self) -> str | None:
        """Return source name of last incoming call (Portoncino o Cancelletto)."""
        return self._last_call_source

    @property
    def last_call_frame(self) -> str | None:
        """Return raw OpenWebNet frame of last call."""
        return self._last_call_frame

    def register_listener(self, cb: Callable[[str, bool], None]) -> Callable[[], None]:
        """Register callback for event updates."""
        self._listeners.append(cb)
        def unsubscribe():
            if cb in self._listeners:
                self._listeners.remove(cb)
        return unsubscribe

    def _notify_event(self, event_type: str, state: bool) -> None:
        """Notify registered listeners of an event."""
        for cb in self._listeners:
            try:
                cb(event_type, state)
            except Exception as err:
                _LOGGER.error("Error in listener callback: %s", err)

    def _sync_send_sip_command(self, body: str) -> bool:
        """Send command encapsulated in SIP MESSAGE over mTLS (Blocking)."""
        if not self.cert_file or not self.key_file or not os.path.exists(self.cert_file) or not os.path.exists(self.key_file):
            _LOGGER.error("Certificato o chiave SIP mancante (%s, %s)", self.cert_file, self.key_file)
            return False

        target_uri = f"sip:MHT@{self.sip_domain}"
        call_id = str(uuid.uuid4())
        cseq = 1

        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.load_cert_chain(certfile=self.cert_file, keyfile=self.key_file)

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            ssl_sock = ctx.wrap_socket(s, server_hostname=self.sip_server)
            ssl_sock.connect((self.sip_server, self.sip_port))

            # 1. Send SIP REGISTER
            branch = "z9hG4bK" + uuid.uuid4().hex[:12]
            tag = uuid.uuid4().hex[:8]
            reg_msg = (
                f"REGISTER sip:{self.sip_domain} SIP/2.0\r\n"
                f"Via: SIP/2.0/TLS 192.168.1.100:5061;branch={branch};rport\r\n"
                f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                f"Max-Forwards: 70\r\n"
                f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                f"To: <sip:{self.sip_user}@{self.sip_domain}>\r\n"
                f"Call-ID: {call_id}\r\n"
                f"CSeq: {cseq} REGISTER\r\n"
                f"Contact: <sip:{self.sip_user}@192.168.1.100:5061;transport=tls>\r\n"
                f"Expires: 300\r\n"
                f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                f"Content-Length: 0\r\n\r\n"
            )
            ssl_sock.sendall(reg_msg.encode())
            resp = ssl_sock.recv(4096).decode(errors="replace")

            if "401" in resp or "407" in resp:
                chal = _parse_digest_challenge(resp)
                auth_hdr = _compute_digest("REGISTER", f"sip:{self.sip_domain}", chal.get("realm", self.sip_domain), chal.get("nonce", ""), self.sip_user or "", self.sip_pass or "", qop=chal.get("qop"), opaque=chal.get("opaque"))
                cseq += 1
                branch = "z9hG4bK" + uuid.uuid4().hex[:12]
                reg_auth = (
                    f"REGISTER sip:{self.sip_domain} SIP/2.0\r\n"
                    f"Via: SIP/2.0/TLS 192.168.1.100:5061;branch={branch};rport\r\n"
                    f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                    f"Max-Forwards: 70\r\n"
                    f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                    f"To: <sip:{self.sip_user}@{self.sip_domain}>\r\n"
                    f"Call-ID: {call_id}\r\n"
                    f"CSeq: {cseq} REGISTER\r\n"
                    f"Authorization: {auth_hdr}\r\n"
                    f"Contact: <sip:{self.sip_user}@192.168.1.100:5061;transport=tls>\r\n"
                    f"Expires: 300\r\n"
                    f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                    f"Content-Length: 0\r\n\r\n"
                )
                ssl_sock.sendall(reg_auth.encode())
                ssl_sock.recv(4096)

            # 2. Send Initial MESSAGE
            cseq += 1
            branch = "z9hG4bK" + uuid.uuid4().hex[:12]
            tag = uuid.uuid4().hex[:8]
            body_bytes = body.encode("utf-8")
            msg = (
                f"MESSAGE {target_uri} SIP/2.0\r\n"
                f"Via: SIP/2.0/TLS 192.168.1.100:5061;branch={branch};rport\r\n"
                f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                f"Max-Forwards: 70\r\n"
                f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                f"To: <{target_uri}>\r\n"
                f"Call-ID: {call_id}\r\n"
                f"CSeq: {cseq} MESSAGE\r\n"
                f"Content-Type: text/plain\r\n"
                f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                f"Content-Length: {len(body_bytes)}\r\n\r\n"
                f"{body}"
            )
            ssl_sock.sendall(msg.encode())

            # Read response
            ssl_sock.settimeout(4.0)
            chal = {}
            while True:
                try:
                    m_resp = ssl_sock.recv(4096).decode(errors="replace")
                    if not m_resp:
                        break
                    if "407 Proxy Authentication Required" in m_resp or "401 Unauthorized" in m_resp:
                        chal = _parse_digest_challenge(m_resp)
                        break
                    elif "200 Ok" in m_resp or "200 OK" in m_resp:
                        ssl_sock.close()
                        return True
                except socket.timeout:
                    break

            if chal:
                realm = chal.get("realm", self.sip_domain)
                nonce = chal.get("nonce", "")
                qop = chal.get("qop")
                opaque = chal.get("opaque")
                auth_hdr = _compute_digest("MESSAGE", target_uri, realm, nonce, self.sip_user or "", self.sip_pass or "", qop=qop, opaque=opaque)

                cseq += 1
                branch = "z9hG4bK" + uuid.uuid4().hex[:12]
                auth_msg = (
                    f"MESSAGE {target_uri} SIP/2.0\r\n"
                    f"Via: SIP/2.0/TLS 192.168.1.100:5061;branch={branch};rport\r\n"
                    f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                    f"Max-Forwards: 70\r\n"
                    f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                    f"To: <{target_uri}>\r\n"
                    f"Call-ID: {call_id}\r\n"
                    f"CSeq: {cseq} MESSAGE\r\n"
                    f"Proxy-Authorization: {auth_hdr}\r\n"
                    f"Content-Type: text/plain\r\n"
                    f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                    f"Content-Length: {len(body_bytes)}\r\n\r\n"
                    f"{body}"
                )
                ssl_sock.sendall(auth_msg.encode())

                start_wait = time.time()
                while time.time() - start_wait < 5.0:
                    try:
                        final_resp = ssl_sock.recv(4096).decode(errors="replace")
                        if "200 Ok" in final_resp or "200 OK" in final_resp:
                            ssl_sock.close()
                            return True
                    except socket.timeout:
                        break

            ssl_sock.close()
            return True
        except Exception as err:
            _LOGGER.error("Errore invio SIP comando %s: %s", body, err)
            return False

    async def send_sip_command(self, body: str) -> bool:
        """Async wrapper for sending a SIP command."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._sync_send_sip_command, body)

    async def send_local_command(self, frame: str) -> bool:
        """Send an OpenWebNet command directly over local LAN port 20000."""
        try:
            _LOGGER.info("Invio comando locale OpenWebNet a %s:%s: %s", self.host, self.port, frame)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=5.0
            )
            # Leggi ACK iniziale
            await asyncio.wait_for(reader.read(100), timeout=3.0)

            # Richiedi sessione comandi (*99*0##)
            writer.write(OWN_CMD_SESSION.encode())
            await writer.drain()

            resp = await asyncio.wait_for(reader.read(100), timeout=3.0)
            resp_str = resp.decode("latin1", errors="replace")

            # Autenticazione HMAC-SHA256 se richiesta
            auth_ok = await self._authenticate_session(reader, writer, resp_str)
            if not auth_ok:
                _LOGGER.error("Autenticazione sessione comandi locale fallita.")
                writer.close()
                await writer.wait_closed()
                return False

            # Invia il frame di comando
            writer.write(frame.encode())
            await writer.drain()

            cmd_resp = await asyncio.wait_for(reader.read(100), timeout=3.0)
            cmd_resp_str = cmd_resp.decode("latin1", errors="replace")
            _LOGGER.info("Risposta citofono a comando locale '%s': %s", frame, cmd_resp_str)

            writer.close()
            await writer.wait_closed()
            return cmd_resp_str == OWN_ACK or OWN_ACK in cmd_resp_str
        except Exception as err:
            _LOGGER.warning("Invio comando locale OpenWebNet (%s) non riuscito: %s", frame, err)
            return False

    async def send_command(self, frame: str) -> bool:
        """Send command via local LAN OpenWebNet, fallback to SIP if offline."""
        ok = await self.send_local_command(frame)
        if ok:
            return True
        if self.sip_server and self.sip_user:
            _LOGGER.info("Fallback a comando SIP remoto per frame: %s", frame)
            return await self.send_sip_command(frame)
        return False

    async def open_gate(self) -> bool:
        """Open the primary gate (Cancello Primario, WHERE=20)."""
        _LOGGER.info("Opening Primary Gate (addr: %s)", self.gate_addr)
        f_on = FRAME_DOOR_LOCK_ON.format(addr=self.gate_addr)
        f_off = FRAME_DOOR_LOCK_OFF.format(addr=self.gate_addr)
        r1 = await self.send_command(f_on)
        await asyncio.sleep(0.3)
        r2 = await self.send_command(f_off)
        return r1 and r2

    async def open_door(self) -> bool:
        """Open the secondary pedestrian door (Portoncino Secondario, WHERE=21)."""
        _LOGGER.info("Opening Secondary Portoncino (addr: %s)", self.door_addr)
        f_on = FRAME_DOOR_LOCK_ON.format(addr=self.door_addr)
        f_off = FRAME_DOOR_LOCK_OFF.format(addr=self.door_addr)
        r1 = await self.send_command(f_on)
        await asyncio.sleep(0.3)
        r2 = await self.send_command(f_off)
        return r1 and r2

    async def trigger_staircase_light(self) -> bool:
        """Trigger staircase / auxiliary light."""
        _LOGGER.info("Triggering staircase light")
        f = FRAME_STAIR_LIGHT.format(addr=self.gate_addr)
        return await self.send_command(f)

    def stop_camera(self) -> None:
        """Signal an active SIP camera session to terminate cleanly with BYE."""
        self._video_stop_event.set()

    async def async_trigger_camera(self, duration: int = 10, devaddr: str = "20") -> bool:
        """Trigger outdoor camera streaming via SIP INVITE session."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._sync_trigger_camera, duration, devaddr, loop)

    def _sync_trigger_camera(
        self,
        duration: int = 10,
        devaddr: str = "20",
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> bool:
        """Connect to SIP TLS, perform REGISTER and send INVITE with SRTP to wake up camera."""
        if not self.cert_file or not self.key_file or not os.path.exists(self.cert_file) or not os.path.exists(self.key_file):
            _LOGGER.error("Certificato o chiave SIP mancante per autoaccensione camera (%s, %s)", self.cert_file, self.key_file)
            return False

        if not self._video_lock.acquire(blocking=False):
            _LOGGER.debug("Sessione video SIP già in corso, salto avvio duplicato")
            return self.is_video_active

        # Anti-chatter cooldown: prevent rapid relay click loops on the physical intercom
        since_last = time.monotonic() - self._last_video_end_ts
        if self._last_video_end_ts > 0 and since_last < 4.0:
            _LOGGER.debug("Cooldown anti-rimbalzo SIP attivo (%.1fs < 4.0s), salto avvio", since_last)
            self._video_lock.release()
            return False

        self._video_stop_event.clear()
        target_uri = f"sip:MHT@{self.sip_domain}"
        call_id = str(uuid.uuid4())
        cseq = 1
        ssl_sock: ssl.SSLSocket | None = None
        call_answered = False
        remote_contact = target_uri
        remote_to_header = f"<{target_uri}>"
        record_routes: list[str] = []
        local_ip = "0.0.0.0"
        tag = uuid.uuid4().hex[:8]

        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.load_cert_chain(certfile=self.cert_file, keyfile=self.key_file)

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            ssl_sock = ctx.wrap_socket(s, server_hostname=self.sip_server)
            ssl_sock.connect((self.sip_server, self.sip_port))
            local_ip = ssl_sock.getsockname()[0]
            buf = bytearray()

            # 1. REGISTER
            branch = "z9hG4bK" + uuid.uuid4().hex[:12]
            reg_tag = uuid.uuid4().hex[:8]
            reg_msg = (
                f"REGISTER sip:{self.sip_domain} SIP/2.0\r\n"
                f"Via: SIP/2.0/TLS {local_ip}:5061;branch={branch};rport\r\n"
                f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                f"Max-Forwards: 70\r\n"
                f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={reg_tag}\r\n"
                f"To: <sip:{self.sip_user}@{self.sip_domain}>\r\n"
                f"Call-ID: {call_id}\r\n"
                f"CSeq: {cseq} REGISTER\r\n"
                f"Contact: <sip:{self.sip_user}@{local_ip}:5061;transport=tls>\r\n"
                f"Expires: 300\r\n"
                f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                f"Content-Length: 0\r\n\r\n"
            )
            ssl_sock.sendall(reg_msg.encode())
            resp, buf = _read_sip_message(ssl_sock, buf)
            if resp and ("401" in resp.splitlines()[0] or "407" in resp.splitlines()[0]):
                chal = _parse_digest_challenge(resp)
                auth_hdr = _compute_digest(
                    "REGISTER",
                    f"sip:{self.sip_domain}",
                    chal.get("realm", self.sip_domain),
                    chal.get("nonce", ""),
                    self.sip_user or "",
                    self.sip_pass or "",
                    qop=chal.get("qop"),
                    opaque=chal.get("opaque"),
                )
                cseq += 1
                branch = "z9hG4bK" + uuid.uuid4().hex[:12]
                reg_auth = (
                    f"REGISTER sip:{self.sip_domain} SIP/2.0\r\n"
                    f"Via: SIP/2.0/TLS {local_ip}:5061;branch={branch};rport\r\n"
                    f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                    f"Max-Forwards: 70\r\n"
                    f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={reg_tag}\r\n"
                    f"To: <sip:{self.sip_user}@{self.sip_domain}>\r\n"
                    f"Call-ID: {call_id}\r\n"
                    f"CSeq: {cseq} REGISTER\r\n"
                    f"Authorization: {auth_hdr}\r\n"
                    f"Contact: <sip:{self.sip_user}@{local_ip}:5061;transport=tls>\r\n"
                    f"Expires: 300\r\n"
                    f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                    f"Content-Length: 0\r\n\r\n"
                )
                ssl_sock.sendall(reg_auth.encode())
                _, buf = _read_sip_message(ssl_sock, buf)

            # 2. INVITE with Autoaccensione SDP (DEVADDR e TVCC a livello di sessione)
            cseq += 1
            branch = "z9hG4bK" + uuid.uuid4().hex[:12]
            crypto_key = "W190ZXN0X2tleV9mb3Jfc3J0cF9saW5waG9uZTF="
            sdp_body = (
                "v=0\r\n"
                f"o={self.sip_user} 123456 654321 IN IP4 {local_ip}\r\n"
                "s=Talk\r\n"
                f"c=IN IP4 {local_ip}\r\n"
                "t=0 0\r\n"
                f"a=DEVADDR:{devaddr}\r\n"
                "a=TVCC:1\r\n"
                "m=audio 7078 RTP/SAVP 8 0 96\r\n"
                "a=rtpmap:8 PCMA/8000\r\n"
                "a=rtpmap:0 PCMU/8000\r\n"
                "a=rtpmap:96 opus/48000/2\r\n"
                f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{crypto_key}\r\n"
                "a=inactive\r\n"
                "m=video 9078 RTP/SAVP 96 97\r\n"
                "a=rtpmap:96 H264/90000\r\n"
                "a=fmtp:96 profile-level-id=42801F\r\n"
                "a=rtpmap:97 H264/90000\r\n"
                "a=fmtp:97 profile-level-id=42801F\r\n"
                f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{crypto_key}\r\n"
                "a=recvonly\r\n"
            )
            sdp_bytes = sdp_body.encode("utf-8")
            invite_msg = (
                f"INVITE {target_uri} SIP/2.0\r\n"
                f"Via: SIP/2.0/TLS {local_ip}:5061;branch={branch};rport\r\n"
                f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                f"Max-Forwards: 70\r\n"
                f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                f"To: <{target_uri}>\r\n"
                f"Call-ID: {call_id}\r\n"
                f"CSeq: {cseq} INVITE\r\n"
                f"Contact: <sip:{self.sip_user}@{local_ip}:5061;transport=tls>\r\n"
                f"Content-Type: application/sdp\r\n"
                f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                f"Content-Length: {len(sdp_bytes)}\r\n\r\n"
                f"{sdp_body}"
            )
            ssl_sock.sendall(invite_msg.encode())

            ssl_sock.settimeout(1.5)
            last_branch = branch
            start_t = time.time()
            camera_woken = False
            ringing_start = None

            while time.time() - start_t < 15:
                if self._video_stop_event.is_set():
                    break
                try:
                    data, buf = _read_sip_message(ssl_sock, buf)
                    if not data:
                        break
                except socket.timeout:
                    if ringing_start and (time.time() - ringing_start >= 10):
                        _LOGGER.warning("Timeout in attesa di 200 Ok dopo Ringing, invio CANCEL")
                        cancel_msg = (
                            f"CANCEL {target_uri} SIP/2.0\r\n"
                            f"Via: SIP/2.0/TLS {local_ip}:5061;branch={last_branch};rport\r\n"
                            f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                            f"Max-Forwards: 70\r\n"
                            f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                            f"To: <{target_uri}>\r\n"
                            f"Call-ID: {call_id}\r\n"
                            f"CSeq: {cseq} CANCEL\r\n"
                            f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                            f"Content-Length: 0\r\n\r\n"
                        )
                        ssl_sock.sendall(cancel_msg.encode())
                        break
                    continue

                status_line = data.splitlines()[0]
                _LOGGER.debug("SIP Camera response: %s", status_line)

                msg_routes: list[str] = []
                for line in data.splitlines():
                    lower = line.lower()
                    if lower.startswith("record-route:"):
                        msg_routes.append(line.split(":", 1)[1].strip())
                    elif lower.startswith("to:") or lower.startswith("t:"):
                        remote_to_header = line.split(":", 1)[1].strip()
                    elif lower.startswith("contact:") or lower.startswith("m:"):
                        cval = line.split(":", 1)[1].strip()
                        m = re.search(r"<([^>]+)>", cval)
                        if m:
                            remote_contact = m.group(1)
                if msg_routes:
                    record_routes = msg_routes

                if " 407 " in status_line or " 401 " in status_line:
                    chal = _parse_digest_challenge(data)
                    auth_hdr = _compute_digest(
                        "INVITE",
                        target_uri,
                        chal.get("realm", self.sip_domain),
                        chal.get("nonce", ""),
                        self.sip_user or "",
                        self.sip_pass or "",
                        qop=chal.get("qop"),
                        opaque=chal.get("opaque"),
                    )
                    cseq += 1
                    last_branch = "z9hG4bK" + uuid.uuid4().hex[:12]
                    invite_auth = (
                        f"INVITE {target_uri} SIP/2.0\r\n"
                        f"Via: SIP/2.0/TLS {local_ip}:5061;branch={last_branch};rport\r\n"
                        f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                        f"Max-Forwards: 70\r\n"
                        f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                        f"To: <{target_uri}>\r\n"
                        f"Call-ID: {call_id}\r\n"
                        f"CSeq: {cseq} INVITE\r\n"
                        f"Proxy-Authorization: {auth_hdr}\r\n"
                        f"Contact: <sip:{self.sip_user}@{local_ip}:5061;transport=tls>\r\n"
                        f"Content-Type: application/sdp\r\n"
                        f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                        f"Content-Length: {len(sdp_bytes)}\r\n\r\n"
                        f"{sdp_body}"
                    )
                    ssl_sock.sendall(invite_auth.encode())

                elif " 180 " in status_line:
                    camera_woken = True
                    if ringing_start is None:
                        ringing_start = time.time()
                    _LOGGER.info("Ricevuto 180 Ringing per autoaccensione camera (DEVADDR: %s)", devaddr)

                elif " 200 " in status_line:
                    _LOGGER.info("Telecamera svegliata con successo via SIP INVITE (DEVADDR: %s)", devaddr)
                    camera_woken = True
                    call_answered = True
                    route_hdrs = "".join(f"Route: {rr}\r\n" for rr in reversed(record_routes))
                    if not route_hdrs:
                        route_hdrs = f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"

                    ack_msg = (
                        f"ACK {remote_contact} SIP/2.0\r\n"
                        f"Via: SIP/2.0/TLS {local_ip}:5061;branch=z9hG4bK{uuid.uuid4().hex[:12]};rport\r\n"
                        f"{route_hdrs}"
                        f"Max-Forwards: 70\r\n"
                        f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                        f"To: {remote_to_header}\r\n"
                        f"Call-ID: {call_id}\r\n"
                        f"CSeq: {cseq} ACK\r\n"
                        f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                        f"Content-Length: 0\r\n\r\n"
                    )
                    ssl_sock.sendall(ack_msg.encode())

                    sdp_info = _parse_remote_sdp(data)
                    if sdp_info:
                        remote_ip = sdp_info["remote_ip"]
                        remote_port = sdp_info["remote_port"]
                        remote_crypto = sdp_info["crypto_key"]

                        # Punch NAT pinhole from local UDP 9078 -> Azure relay, then release port for FFmpeg
                        try:
                            punch_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            punch_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            punch_sock.bind(("0.0.0.0", 9078))
                            for _ in range(3):
                                punch_sock.sendto(
                                    b"\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                                    (remote_ip, remote_port),
                                )
                                time.sleep(0.03)
                            punch_sock.close()
                        except Exception as e:
                            _LOGGER.debug("Pinhole NAT send: %s", e)

                        sdp_content = (
                            "v=0\r\n"
                            "o=- 0 0 IN IP4 127.0.0.1\r\n"
                            "s=BTicino HOMETOUCH Video\r\n"
                            "c=IN IP4 0.0.0.0\r\n"
                            "t=0 0\r\n"
                            "m=video 9078 RTP/SAVP 96 97\r\n"
                            "a=rtpmap:96 H264/90000\r\n"
                            "a=fmtp:96 profile-level-id=42801F\r\n"
                            "a=rtpmap:97 H264/90000\r\n"
                            "a=fmtp:97 profile-level-id=42801F\r\n"
                            f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{remote_crypto}\r\n"
                        )
                        sdp_path = f"/tmp/bticino_camera_{devaddr}.sdp"
                        try:
                            with open(sdp_path, "w") as f:
                                f.write(sdp_content)
                            with open("/tmp/bticino_camera.sdp", "w") as f:
                                f.write(sdp_content)
                            self.last_sdp_path = sdp_path
                            _LOGGER.info("Creato file SDP video per Home Assistant: %s (relay %s:%s)", sdp_path, remote_ip, remote_port)
                        except Exception as err:
                            _LOGGER.error("Errore salvataggio file SDP: %s", err)
                    else:
                        _LOGGER.warning("200 Ok ricevuto ma SDP remoto non trovato o incompleto")

                    self.is_video_active = True
                    self.active_devaddr = devaddr
                    if loop and loop.is_running():
                        loop.call_soon_threadsafe(self.video_ready_event.set)

                    # Keep call alive up to duration seconds or until stop_camera() is called
                    self._video_stop_event.wait(timeout=duration)
                    break

                elif any(f" {code} " in status_line for code in ("403", "404", "480", "486", "487", "500", "503", "603")):
                    _LOGGER.warning("Chiamata video SIP rifiutata dal citofono: %s", status_line)
                    break

            return camera_woken
        except Exception as err:
            _LOGGER.error("Errore durante attivazione sessione SIP camera: %s", err)
            return False
        finally:
            if call_answered and ssl_sock:
                try:
                    cseq += 1
                    route_hdrs = "".join(f"Route: {rr}\r\n" for rr in reversed(record_routes))
                    if not route_hdrs:
                        route_hdrs = f"Route: <sip:{self.sip_server}:{self.sip_port};transport=tls;lr>\r\n"
                    bye_msg = (
                        f"BYE {remote_contact} SIP/2.0\r\n"
                        f"Via: SIP/2.0/TLS {local_ip}:5061;branch=z9hG4bK{uuid.uuid4().hex[:12]};rport\r\n"
                        f"{route_hdrs}"
                        f"Max-Forwards: 70\r\n"
                        f"From: <sip:{self.sip_user}@{self.sip_domain}>;tag={tag}\r\n"
                        f"To: {remote_to_header}\r\n"
                        f"Call-ID: {call_id}\r\n"
                        f"CSeq: {cseq} BYE\r\n"
                        f"User-Agent: DoorEntryTouch/1.9.2\r\n"
                        f"Content-Length: 0\r\n\r\n"
                    )
                    ssl_sock.sendall(bye_msg.encode())
                    _LOGGER.debug("Inviato BYE per chiusura pulita sessione video SIP")
                except Exception as bye_err:
                    _LOGGER.debug("Errore invio BYE: %s", bye_err)
            if ssl_sock:
                try:
                    ssl_sock.close()
                except Exception:
                    pass
            self.is_video_active = False
            self.active_devaddr = None
            if call_answered:
                self._last_video_end_ts = time.monotonic()
            if loop and loop.is_running():
                loop.call_soon_threadsafe(self.video_ready_event.clear)
            self._video_lock.release()

    async def async_record_video(
        self,
        filename: str,
        duration: int = 20,
        devaddr: str = "20",
        max_retries: int = 6,
    ) -> bool:
        """Record an MP4 clip directly from the SIP SRTP H.264 stream with automatic busy retry."""
        duration = max(5, min(int(duration), 30))
        devaddr = str(devaddr)

        parent_dir = os.path.dirname(filename)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        sdp_path: str | None = None
        sip_task: asyncio.Task | None = None

        for attempt in range(1, max_retries + 1):
            if self.is_video_active and self.active_devaddr == devaddr:
                candidate = f"/tmp/bticino_camera_{devaddr}.sdp"
                if os.path.exists(candidate):
                    sdp_path = candidate
                    break

            self.video_ready_event.clear()
            sip_task = asyncio.create_task(
                self.async_trigger_camera(duration=duration + 5, devaddr=devaddr)
            )
            ready_task = asyncio.create_task(self.video_ready_event.wait())
            done, _ = await asyncio.wait(
                {sip_task, ready_task},
                timeout=12.0,
                return_when=asyncio.FIRST_COMPLETED,
            )

            if ready_task in done:
                candidate = f"/tmp/bticino_camera_{devaddr}.sdp"
                if os.path.exists(candidate):
                    sdp_path = candidate
                    break
                if os.path.exists("/tmp/bticino_camera.sdp"):
                    sdp_path = "/tmp/bticino_camera.sdp"
                    break
            else:
                ready_task.cancel()

            _LOGGER.info(
                "Tentativo %d/%d registrazione video (DEVADDR %s): citofono occupato o non pronto, riprovo tra 4s...",
                attempt,
                max_retries,
                devaddr,
            )
            self.stop_camera()
            if not sip_task.done():
                try:
                    await asyncio.wait_for(sip_task, timeout=5.0)
                except Exception:
                    pass
            if attempt < max_retries:
                await asyncio.sleep(4.0)

        if not sdp_path:
            _LOGGER.warning(
                "Impossibile avviare registrazione video su %s dopo %d tentativi (DEVADDR %s)",
                filename,
                max_retries,
                devaddr,
            )
            return False

        cmd = [
            "ffmpeg",
            "-y",
            "-loglevel", "error",
            "-fflags", "+genpts+nobuffer",
            "-flags", "low_delay",
            "-analyzeduration", "1500000",
            "-probesize", "500000",
            "-protocol_whitelist", "file,udp,rtp,crypto,srtp",
            "-i", sdp_path,
            "-t", str(duration),
            "-c:v", "copy",
            "-f", "mp4",
            "-movflags", "+faststart",
            filename,
        ]
        proc = None
        try:
            _LOGGER.info(
                "Avvio registrazione video %s (%ds, DEVADDR %s)...",
                filename,
                duration,
                devaddr,
            )
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=duration + 12)
            if proc.returncode == 0 and os.path.exists(filename) and os.path.getsize(filename) > 0:
                size_kb = os.path.getsize(filename) / 1024
                _LOGGER.info(
                    "Registrazione video completata: %s (%.1f KB)",
                    filename,
                    size_kb,
                )
                return True
            err_msg = stderr.decode(errors="replace")[-500:] if stderr else ""
            _LOGGER.warning(
                "Registrazione video fallita (exit=%s) per %s: %s",
                proc.returncode,
                filename,
                err_msg,
            )
            return False
        except asyncio.TimeoutError:
            _LOGGER.warning("Timeout FFmpeg durante registrazione video %s", filename)
            if proc:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            return os.path.exists(filename) and os.path.getsize(filename) > 0
        except Exception as exc:
            _LOGGER.error("Errore durante registrazione video %s: %s", filename, exc)
            return False
        finally:
            self.stop_camera()

    async def start_monitoring(self) -> None:
        """Start background task to monitor doorbell events via local OpenWebNet connection."""
        if self._running:
            return
        self._running = True
        self._monitor_task = asyncio.create_task(self._monitor_loop())

    async def stop_monitoring(self) -> None:
        """Stop background monitor tasks."""
        self._running = False
        if self._monitor_task and not self._monitor_task.done():
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError:
                pass

    async def _authenticate_session(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, resp_str: str) -> bool:
        """Perform HMAC-SHA256 authentication on OpenWebNet port 20000."""
        _LOGGER.info("Handshake sessione monitor: ricevuto '%s'", resp_str)
        if resp_str == OWN_ACK:
            _LOGGER.info("Sessione monitor aperta senza autenticazione necessaria (ACK diretto).")
            return True

        if "*98*2##" in resp_str:
            if not self.password:
                _LOGGER.error("Il citofono richiede autenticazione HMAC-SHA256 (*98*2##) ma nessuna password è configurata!")
                return False

            _LOGGER.info("Citofono richiede autenticazione HMAC-SHA256 (*98*2##). Invio ACK...")
            writer.write(OWN_ACK.encode())
            await writer.drain()

            ra_resp = await reader.read(256)
            ra_str = ra_resp.decode("latin1", errors="replace")
            _LOGGER.info("Ricevuto nonce RA dal citofono: %s", ra_str)

            if ra_str.startswith("*#") and ra_str.endswith("##"):
                ra_wire = ra_str[2:-2]
                rb_wire, hmac_wire = _calc_hmac_sha256_response(ra_wire, self.password)
                client_resp = f"*#{rb_wire}*{hmac_wire}##"
                _LOGGER.info("Invio risposta HMAC calcolata al citofono...")
                writer.write(client_resp.encode())
                await writer.drain()

                auth_result = await reader.read(256)
                res_str = auth_result.decode("latin1", errors="replace")
                _LOGGER.info("Esito autenticazione dal citofono: %s", res_str)
                if res_str.startswith("*#") and res_str.endswith("##") and res_str != OWN_NACK:
                    writer.write(OWN_ACK.encode())
                    await writer.drain()
                    _LOGGER.info("✅ Autenticazione monitor OpenWebNet RIUSCITA!")
                    return True
                else:
                    _LOGGER.error("❌ Autenticazione monitor FALLITA (ricevuto %s). Verificare la password OpenWebNet!", res_str)
        else:
            _LOGGER.warning("Risposta inattesa alla richiesta monitor: %s", resp_str)
        return False

    async def _monitor_loop(self) -> None:
        """Maintain persistent connection to monitor bus events on port 20000."""
        while self._running:
            try:
                _LOGGER.info("Connessione in corso a %s:%s per ascolto eventi bus citofono...", self.host, self.port)
                reader, writer = await asyncio.open_connection(self.host, self.port)
                init_ack = await reader.read(100)
                init_ack_str = init_ack.decode("latin1", errors="replace")
                _LOGGER.info("Connesso al citofono (ACK iniziale: %s). Richiesta sessione monitor (*99*1##)...", init_ack_str)

                writer.write(OWN_MONITOR_SESSION.encode())
                await writer.drain()
                resp = await reader.read(100)
                resp_str = resp.decode("latin1", errors="replace")

                auth_ok = await self._authenticate_session(reader, writer, resp_str)
                if not auth_ok:
                    _LOGGER.warning("Autenticazione sessione monitor non riuscita. Nuovo tentativo tra 15s...")
                    writer.close()
                    await writer.wait_closed()
                    await asyncio.sleep(15)
                    continue

                _LOGGER.info("🎉 Connesso alla sessione monitor! IN ASCOLTO DI TUTTI I FRAME DEL BUS CITOFONO...")
                buffer = ""
                while self._running:
                    chunk = await reader.read(256)
                    if not chunk:
                        _LOGGER.warning("Connessione monitor chiusa dal citofono.")
                        break
                    buffer += chunk.decode("latin1", errors="replace")
                    while "##" in buffer:
                        idx = buffer.find("##") + 2
                        frame = buffer[:idx]
                        buffer = buffer[idx:]
                        self._process_monitor_frame(frame)

                writer.close()
                await writer.wait_closed()
            except asyncio.CancelledError:
                break
            except Exception as err:
                _LOGGER.warning("Connessione monitor persa (%s). Riconnessione tra 10s...", err)
                await asyncio.sleep(10)

    def _process_monitor_frame(self, frame: str) -> None:
        """Process incoming OpenWebNet frame from monitor session."""
        _LOGGER.info("📩 [BUS CITOFONO FRAME]: %s", frame)

        is_call_start = False
        is_call_end = False
        target_addr: str | None = None

        if frame.startswith("*8*") and frame.endswith("##"):
            body = frame[3:-2]
            if "*" in body:
                parts = body.split("*")
                what = parts[0]
                where = parts[1] if len(parts) > 1 else None

                # Chiamate reali da posto esterno (es. *8*9#1#2*21## o *8*9#1#4*20## o *8*40*20##)
                # Nota: i codici 1/2 sono attivazioni audio/video (autoaccensione), NON squilli del campanello
                if what.startswith("9#") or what == "40":
                    is_call_start = True
                    target_addr = where
                elif what == "41" or what in ("0", "0#") or what.startswith("0#"):
                    is_call_end = True
                    target_addr = where
            elif body == "91":
                is_call_start = True
            elif body in ("92", "0"):
                is_call_end = True
            elif OWN_CALL_PATTERN in frame:
                is_call_start = True
            elif OWN_CALL_END_PATTERN in frame:
                is_call_end = True

        if is_call_start and (self.is_video_active or self._video_lock.locked()):
            _LOGGER.debug(
                "Ignoro evento bus %s durante autoaccensione video SIP attiva", frame
            )
            return

        if is_call_start:
            source = "Citofono"
            if target_addr == str(self.door_addr) or target_addr == "21":
                source = "Portoncino"
                self._is_door_call_active = True
                self._notify_event("doorbell_door", True)
            elif target_addr == str(self.gate_addr) or target_addr == "20":
                source = "Cancelletto"
                self._is_gate_call_active = True
                self._notify_event("doorbell_gate", True)
            else:
                self._is_door_call_active = True
                self._is_gate_call_active = True
                self._notify_event("doorbell_door", True)
                self._notify_event("doorbell_gate", True)

            self._last_call_address = target_addr
            self._last_call_source = source
            self._last_call_frame = frame
            self._is_call_active = True

            _LOGGER.info(
                "🔔🔔🔔 CAMPANELLO ATTIVO [%s]! Rilevata chiamata citofonica (indirizzo: %s, frame: %s) 🔔🔔🔔",
                source, target_addr, frame
            )
            self._notify_event("doorbell", True)
            asyncio.create_task(self._auto_reset_doorbell(target_addr, 25))

        elif is_call_end:
            _LOGGER.info("🔕 Chiamata citofono terminata (frame: %s)", frame)
            if target_addr == str(self.door_addr) or target_addr == "21":
                self._is_door_call_active = False
                self._notify_event("doorbell_door", False)
            elif target_addr == str(self.gate_addr) or target_addr == "20":
                self._is_gate_call_active = False
                self._notify_event("doorbell_gate", False)
            else:
                self._is_door_call_active = False
                self._is_gate_call_active = False
                self._notify_event("doorbell_door", False)
                self._notify_event("doorbell_gate", False)

            if not self._is_door_call_active and not self._is_gate_call_active:
                self._is_call_active = False
                self._notify_event("doorbell", False)

    async def _auto_reset_doorbell(self, target_addr: str | None, timeout: int = 25) -> None:
        """Auto reset doorbell state after timeout if no end frame is received."""
        await asyncio.sleep(timeout)
        if target_addr == str(self.door_addr) or target_addr == "21":
            if self._is_door_call_active:
                _LOGGER.info("Auto-reset stato campanello Portoncino dopo %ds", timeout)
                self._is_door_call_active = False
                self._notify_event("doorbell_door", False)
        elif target_addr == str(self.gate_addr) or target_addr == "20":
            if self._is_gate_call_active:
                _LOGGER.info("Auto-reset stato campanello Cancelletto dopo %ds", timeout)
                self._is_gate_call_active = False
                self._notify_event("doorbell_gate", False)
        else:
            self._is_door_call_active = False
            self._is_gate_call_active = False
            self._notify_event("doorbell_door", False)
            self._notify_event("doorbell_gate", False)

        if not self._is_door_call_active and not self._is_gate_call_active:
            self._is_call_active = False
            self._notify_event("doorbell", False)


