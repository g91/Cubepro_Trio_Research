#!/usr/bin/env python3
"""
cubepro_printer_sdk.py
======================
Python SDK for communicating with the CubePro / CubePro Trio 3D printer.

Supported transports
--------------------
* USB (serial / virtual COM port)  – reverse-engineered from DlgUSBFileTransfer.cs
* Wi-Fi (TCP socket)               – reverse-engineered from PrinterConnectionManager.cs /
                                     TDSWinConManManager observations

Protocol reference (from DlgUSBFileTransfer.cs)
------------------------------------------------
All messages are framed:
    [ 0xFF | CMD | ...payload bytes... | 0x00 ]

Special bytes in payload (byte-stuffing / escaping):
    Any byte >= 0xFD (253) is replaced with  [0xFD, byte - 0xFD].
    The end-of-data sentinel is 0xFE (254) sent after the last payload chunk.

Message commands
    MSG_PRINTER_STATUS            = 0x55  (85)  -> query alive
    MSG_QUERY_PRINTER_INFO        = 0x51  (81)  -> query cartridges / type
    MSG_START_BUILD_FILE_TRANSFER = 0x42  (66)  -> send filename before data
    MSG_FILE_NAME                 = 0x4E  (78)  -> (alias used in some versions)
    MSG_FILE_CHECKSUM             = 0x43  (67)  -> send Fletcher-like checksum

Response
    OK = [0x52, 0x30]  ("R", "0")

Checksum (Fletcher-style, from ComputeChecksum in DlgUSBFileTransfer.cs)
    sum1 = 0, sum2 = 0
    for each byte b in escaped payload:
        sum1 = (sum1 + b) % 255
        sum2 = (sum2 + sum1) % 255
    result = f"{(sum2 << 8) | sum1:04X}"   (4-char hex string sent as ASCII)

Printer state strings (from PrinterState.cs / TDSWinFDMPrinterState)
    DEVICE_STATE_IDLE, PRINTING, PAUSED, HOMING, EXTRUDER_HEATING,
    AUX_HEATING, FINISHED, PARKING, PROCESSING_FILE, FILE_TRANSFER,
    RESUMING, APPLY_GLUE_BEFORE_PRINT
"""

import os
import socket
import struct
import threading
import time
import logging
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional, Callable
import serial                          # pip install pyserial
import serial.tools.list_ports

log = logging.getLogger(__name__)

# ─────────────────────── constants ──────────────────────────────────────────

SERIAL_BAUD = 115200
TCP_PORT    = 9898          # CubePro WiFi port (observed from TDSWinConManManager)
TCP_TIMEOUT = 10.0          # seconds

# USB protocol byte values  (source: DlgUSBFileTransfer.cs PrinterMsg enum)
MSG_START            = 0xFF
MSG_STOP             = 0x00
MSG_END              = 0xFE   # sent alone after file data
MSG_PRINTER_STATUS   = 0x55   # 85  – alive ping
MSG_RESPONSE         = 0x52   # 82  – 'R'
MSG_RESPONSE_OK      = 0x30   # 48  – '0'
MSG_FILE_NAME        = 0x4E   # 78
MSG_START_TRANSFER   = 0x42   # 66  – send filename  then wait for OK -> send data
MSG_FILE_CHECKSUM    = 0x43   # 67
MSG_QUERY_INFO       = 0x51   # 81
MSG_ESC              = 0xFD   # 253 – escape prefix

# Response codes (ResponseCode enum in DlgUSBFileTransfer.cs)
class ResponseCode(IntEnum):
    OK                        = 0x30   # '0'
    ERROR                     = 0x31   # '1'
    NOT_READY                 = 0x32
    NO_MEMORY_MEDIA           = 0x33
    INSUFFICIENT_STORAGE      = 0x34
    DUPLICATE_FILENAME        = 0x35
    CHECKSUM_FAIL             = 0x36

# Printer state labels (from PrinterState.cs)
PRINTER_STATES = {
    0:  "Idle",
    1:  "Printing",
    2:  "Paused",
    3:  "Homing",
    4:  "Heating Extruder",
    5:  "Heating Chamber",
    6:  "Ready",
    7:  "Parking",
    8:  "Loading File",
    9:  "Transferring File",
   10:  "Resuming",
   11:  "Apply Glue",
}

# Printer type codes (AxonConstants.PrinterTypes)
PRINTER_TYPES = {0: "Unknown", 1: "Cube2", 2: "Cube3", 3: "Ekocycle", 4: "CubePro"}

# Material database (fully extracted from MaterialDatabase.cs)
MATERIALS_CUBEPRO = {
    -1: "None",
    # ABS
    250: "ABS white",     251: "ABS magenta",   252: "ABS red",
    253: "ABS tan",       254: "ABS tan",        255: "ABS yellow",
    256: "ABS neon green",257: "ABS green",      258: "ABS blue",
    259: "ABS black",     260: "ABS teal",       261: "ABS brown",
    262: "ABS purple",    263: "ABS silver",     264: "ABS glowing green",
    265: "ABS glowing blue", 266: "ABS industrial gray", 267: "ABS forest green",
    268: "ABS navy blue", 269: "ABS coral",      270: "ABS dark gray",
    271: "ABS pale yellow", 272: "ABS metallic gold", 273: "ABS metallic bronze",
    # PLA
    200: "PLA white",     201: "PLA magenta",    202: "PLA red",
    203: "PLA orange",    204: "PLA tan",        205: "PLA yellow",
    206: "PLA neon green",207: "PLA green",      208: "PLA blue",
    209: "PLA black",     210: "PLA teal",       211: "PLA brown",
    212: "PLA purple",    213: "PLA silver",     214: "PLA natural",
    215: "PLA industrial gray", 216: "PLA glowing green", 217: "PLA glowing blue",
    218: "PLA forest green", 219: "PLA navy blue", 220: "PLA coral",
    221: "PLA dark gray", 222: "PLA pale yellow", 223: "PLA metallic gold",
    224: "PLA metallic bronze",
    # Nylon
    400: "NYL natural",   401: "NYL white",      402: "NYL black",
    403: "NYL natural",   404: "NYL white",      405: "NYL black",
    # Infill/support
    501: "INF",           502: "INF",
    # Specialty
    720: "WOOD",
    701: "FLEX fire",     702: "FLEX snow",      703: "FLEX grass",
    704: "FLEX blush",    705: "FLEX sun",       706: "FLEX midnight",
    707: "FLEX sapphire", 708: "FLEX concrete",
    721: "MET bronze",    722: "MET copper",
    750: "PET white",     751: "PET black",      752: "PET gray",
    753: "PET red",       754: "PET blue",
}


# ─────────────────────── data structures ────────────────────────────────────

@dataclass
class CartridgeInfo:
    """Cartridge status, mirroring CartridgeItem.cs"""
    slot:          int    = 1
    material_code: int    = -1
    material_name: str    = "None"
    material_type: str    = ""
    level_pct:     float  = 0.0
    color_name:    str    = ""
    is_installed:  bool   = False

    def __repr__(self):
        return (f"CartridgeInfo(slot={self.slot}, material='{self.material_name}', "
                f"level={self.level_pct:.0f}%, installed={self.is_installed})")


@dataclass
class PrinterInfo:
    """Live printer state, builds on PrinterListItem.cs fields"""
    printer_type:     int          = 0
    printer_name:     str          = ""
    ip_address:       str          = ""
    firmware:         str          = ""
    serial_number:    str          = ""
    status:           str          = "offline"
    time_remaining:   str          = "—"
    print_progress:   float        = 0.0    # 0-100 %
    is_printing:      bool         = False
    part_fan:         str          = ""
    printjet_fan:     str          = ""
    left_heater:      str          = ""
    right_heater:     str          = ""
    wifi:             str          = ""
    bluetooth:        str          = ""
    cartridge1:       CartridgeInfo = field(default_factory=lambda: CartridgeInfo(slot=1))
    cartridge2:       CartridgeInfo = field(default_factory=lambda: CartridgeInfo(slot=2))
    cartridge3:       CartridgeInfo = field(default_factory=lambda: CartridgeInfo(slot=3))

    @property
    def printer_type_name(self) -> str:
        return PRINTER_TYPES.get(self.printer_type, "Unknown")

    def summary(self) -> str:
        lines = [
            f"Printer  : {self.printer_name or 'CubePro'} [{self.printer_type_name}]",
            f"Status   : {self.status}",
            f"Firmware : {self.firmware or '—'}",
            f"Serial   : {self.serial_number or '—'}",
            f"Progress : {self.print_progress:.1f}%",
        ]
        for c in (self.cartridge1, self.cartridge2, self.cartridge3):
            lines.append(f"  Cart {c.slot} : {c.material_name}  "
                         f"level={c.level_pct:.0f}%  installed={c.is_installed}")
        return "\n".join(lines)


# ─────────────────────── protocol helpers ───────────────────────────────────

def _frame_message(cmd: int, payload: bytes = b"") -> bytes:
    """Build a framed message: [0xFF, CMD, ...payload..., 0x00]"""
    return bytes([MSG_START, cmd]) + payload + bytes([MSG_STOP])


def _escape_payload(raw: bytes) -> bytes:
    """
    Byte-stuff the payload: any byte >= MSG_ESC (0xFD) is replaced with
    [0xFD, byte - 0xFD].  (From SendGcodeFile in DlgUSBFileTransfer.cs)
    """
    out = bytearray()
    for b in raw:
        if b >= MSG_ESC:
            out.append(MSG_ESC)
            out.append(b - MSG_ESC)
        else:
            out.append(b)
    return bytes(out)


def _compute_checksum(escaped_data: bytes) -> str:
    """Fletcher-style checksum (from ComputeChecksum in DlgUSBFileTransfer.cs)"""
    s1 = 0
    s2 = 0
    for b in escaped_data:
        s1 = (s1 + b) % 255
        s2 = (s2 + s1) % 255
    return f"{((s2 << 8) | s1):04X}"


def _is_ok_response(data: bytes) -> bool:
    """True when the response contains the OK sequence [0x52, 0x30]"""
    # Strip framing – find 0xFF start, strip 0x00 end, scan for R0
    stripped = bytearray()
    i = 0
    while i < len(data):
        if data[i] == MSG_START:
            i += 1
            continue
        if data[i] == MSG_STOP:
            i += 1
            continue
        stripped.append(data[i])
        i += 1
    for j in range(len(stripped) - 1):
        if stripped[j] == MSG_RESPONSE and stripped[j + 1] == MSG_RESPONSE_OK:
            return True
    return False


# ─────────────────────── USB (serial) transport ─────────────────────────────

class CubeProUSB:
    """
    Direct USB/serial communication with a CubePro printer.

    Reverse-engineered from:
        Axon.USB.DlgUSBFileTransfer   – full USB protocol implementation
        Axon.USB.DlgUSBFileTransferProgress  – progress reporting
    """

    CHUNK_SIZE = 64   # TX_BUF_LENGTH in source

    def __init__(self, port: Optional[str] = None, baud: int = SERIAL_BAUD,
                 timeout: float = 5.0):
        self.port    = port
        self.baud    = baud
        self.timeout = timeout
        self._sp: Optional[serial.Serial] = None

    # ──  discovery  ──────────────────────────────────────────────────────────

    @staticmethod
    def list_ports() -> list[str]:
        """Return all available serial port names on this machine."""
        return [p.device for p in serial.tools.list_ports.comports()]

    def scan_for_printer(self, ports: Optional[list[str]] = None) -> Optional[str]:
        """
        Iterate known COM ports in reverse order (as the C# code does) and
        return the first one that responds with OK to MSG_PRINTER_STATUS.
        """
        if ports is None:
            ports = self.list_ports()
        for p in reversed(ports):
            log.debug("Scanning %s …", p)
            try:
                with serial.Serial(p, self.baud, timeout=1,
                                   write_timeout=0.5) as sp:
                    sp.write(_frame_message(MSG_PRINTER_STATUS))
                    time.sleep(0.5)
                    resp = sp.read(sp.in_waiting or 16)
                if _is_ok_response(resp):
                    log.info("Printer found on %s", p)
                    self.port = p
                    return p
            except (serial.SerialException, OSError):
                pass
        return None

    # ──  connection lifecycle  ────────────────────────────────────────────────

    def connect(self) -> bool:
        """Open the serial port.  Raises ValueError if no port is set."""
        if not self.port:
            raise ValueError("No port set – call scan_for_printer() first or pass port=")
        self._sp = serial.Serial(self.port, self.baud,
                                 timeout=self.timeout,
                                 write_timeout=self.timeout)
        log.info("Connected to %s @ %d baud", self.port, self.baud)
        return True

    def disconnect(self):
        if self._sp and self._sp.is_open:
            self._sp.close()
        self._sp = None
        log.info("Disconnected")

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.disconnect()

    # ──  low-level send/receive  ──────────────────────────────────────────────

    def _send(self, data: bytes):
        if not self._sp or not self._sp.is_open:
            raise IOError("Serial port not open")
        self._sp.write(data)
        self._sp.flush()

    def _recv(self, max_bytes: int = 256, wait_ms: int = 500) -> bytes:
        time.sleep(wait_ms / 1000)
        n = self._sp.in_waiting
        if n == 0:
            n = max_bytes
        return self._sp.read(min(n, max_bytes))

    def _send_recv(self, data: bytes, wait_ms: int = 500) -> bytes:
        self._send(data)
        return self._recv(wait_ms=wait_ms)

    # ──  printer commands  ────────────────────────────────────────────────────

    def ping(self) -> bool:
        """Send MSG_PRINTER_STATUS – returns True if printer responds OK."""
        resp = self._send_recv(_frame_message(MSG_PRINTER_STATUS))
        ok = _is_ok_response(resp)
        log.debug("ping -> %s", ok)
        return ok

    def query_printer_info(self) -> PrinterInfo:
        """
        Send MSG_QUERY_PRINTER_INFO (0x51) and parse the response.
        Response format (from sp_DataReceived QUERY_PRINTER_INFO case):
            [0xFF, 0x51, PrinterType(1), Ex1Mat(2), Ex2Mat(2), Ex3Mat(2),
             Ex1MatRem(2), Ex2MatRem(2), Ex3MatRem(2), 0x00]
        """
        resp = self._send_recv(_frame_message(MSG_QUERY_INFO), wait_ms=800)
        info = PrinterInfo()
        # strip framing bytes
        payload = bytearray()
        i = 0
        while i < len(resp):
            b = resp[i]
            if b == MSG_START or b == MSG_STOP:
                i += 1
                continue
            payload.append(b)
            i += 1
        # parse payload starting after the echo command byte
        if len(payload) >= 2 and payload[0] == MSG_QUERY_INFO:
            data = payload[1:]
            try:
                info.printer_type = data[0]
                ex1_code = int.from_bytes(data[1:3], "little", signed=True)
                ex2_code = int.from_bytes(data[3:5], "little", signed=True)
                ex3_code = int.from_bytes(data[5:7], "little", signed=True)
                ex1_rem  = int.from_bytes(data[7:9],  "little")
                ex2_rem  = int.from_bytes(data[9:11], "little")
                ex3_rem  = int.from_bytes(data[11:13],"little")
                def _cart(slot, code, rem):
                    c = CartridgeInfo(slot=slot, material_code=code)
                    c.material_name  = MATERIALS_CUBEPRO.get(code, f"unknown({code})")
                    c.level_pct      = float(rem)
                    c.is_installed   = code != -1
                    return c
                info.cartridge1 = _cart(1, ex1_code, ex1_rem)
                info.cartridge2 = _cart(2, ex2_code, ex2_rem)
                info.cartridge3 = _cart(3, ex3_code, ex3_rem)
            except (IndexError, struct.error):
                log.warning("Short response from QUERY_PRINTER_INFO")
        return info

    # ──  file transfer  ───────────────────────────────────────────────────────

    def send_file(self, file_path: str,
                  progress_cb: Optional[Callable[[int], None]] = None,
                  cancel_event: Optional[threading.Event] = None) -> ResponseCode:
        """
        Transfer a .cubepro file to the printer via the full USB protocol:

           1. Send filename message [0xFF, 0x42, <name_bytes>, 0x00]
           2. Wait for OK [0x52, 0x30]
           3. Byte-stuff & stream raw file in 64-byte chunks
           4. Send end sentinel [0xFE]
           5. Wait for OK
           6. Send checksum message [0xFF, 0x43, <checksum_ascii>, 0x00]
           7. Wait for final OK / error code

        Based entirely on  SendGcodeFileName, SendGcodeFile, SendChecksum
        in DlgUSBFileTransfer.cs.
        """
        if not os.path.isfile(file_path):
            raise FileNotFoundError(file_path)

        name = os.path.basename(file_path)

        # ── step 1: send filename ──
        log.info("Sending filename: %s", name)
        fname_payload = name.encode("ascii")
        msg = bytes([MSG_START, MSG_START_TRANSFER]) + fname_payload + bytes([MSG_STOP])
        resp = self._send_recv(msg, wait_ms=1000)
        if not _is_ok_response(resp):
            code = resp[1] if len(resp) >= 2 else 0xFF
            log.error("Filename rejected: 0x%02X", code)
            return ResponseCode(code)

        # ── step 2: escape and stream file data ──
        log.info("Reading and escaping file: %s", file_path)
        with open(file_path, "rb") as fh:
            raw = fh.read()
        escaped = _escape_payload(raw)
        checksum = _compute_checksum(escaped)
        total = len(escaped)

        log.info("Streaming %d bytes to printer …", total)
        offset = 0
        while offset < total:
            if cancel_event and cancel_event.is_set():
                log.warning("Transfer cancelled by caller")
                return ResponseCode.ERROR
            chunk = escaped[offset:offset + self.CHUNK_SIZE]
            self._send(chunk)
            offset += len(chunk)
            pct = int(offset * 100 / total)
            if progress_cb:
                progress_cb(pct)
            if offset % (self.CHUNK_SIZE * 64) == 0:
                # give firmware a small breathing room every 4 KB
                time.sleep(0.005)

        # ── step 3: end sentinel ──
        self._send(bytes([MSG_END]))
        time.sleep(0.05)

        # wait for data-received OK
        resp = self._recv(wait_ms=2000)
        if not _is_ok_response(resp):
            code = resp[1] if len(resp) >= 2 else 0xFF
            log.error("File data rejected: 0x%02X", code)
            return ResponseCode(code)

        # ── step 4: send checksum ──
        log.info("Sending checksum: %s", checksum)
        cs_payload = checksum.encode("ascii")
        cs_msg = bytes([MSG_START, MSG_FILE_CHECKSUM]) + cs_payload + bytes([MSG_STOP])
        resp = self._send_recv(cs_msg, wait_ms=2000)
        if _is_ok_response(resp):
            log.info("File transfer complete!")
            if progress_cb:
                progress_cb(100)
            return ResponseCode.OK
        else:
            code = resp[1] if len(resp) >= 2 else 0xFF
            log.error("Checksum rejected: 0x%02X", code)
            return ResponseCode(code)

    # ──  debug serial console  ────────────────────────────────────────────────

    def start_console(self, line_cb: Callable[[str], None],
                      stop_event: Optional[threading.Event] = None):
        """
        Monitor the serial port continuously and deliver each line to line_cb.
        Runs in a daemon thread.  Call stop_event.set() to stop.
        """
        if stop_event is None:
            stop_event = threading.Event()

        def _run():
            buf = b""
            while not stop_event.is_set():
                try:
                    n = self._sp.in_waiting
                    if n:
                        buf += self._sp.read(n)
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            line_cb(line.rstrip(b"\r").decode("ascii", errors="replace"))
                    else:
                        time.sleep(0.05)
                except (serial.SerialException, OSError):
                    break

        t = threading.Thread(target=_run, daemon=True)
        t.start()
        return stop_event, t


# ─────────────────────── Wi-Fi (TCP) transport ──────────────────────────────

class CubeProWifi:
    """
    Wi-Fi communication with the CubePro printer over TCP.

    The CubePro uses TCP port 9898 (observed from TDSWinConManManager network
    traffic).  The protocol framing is identical to the USB serial protocol.

    Discovery: the TDSWinConManManager uses mDNS / UPnP to find printers on the
    LAN, but you can also connect directly by IP address (as AddPrinterManually
    in PrinterConnectionManager.cs does).
    """

    def __init__(self, host: str, port: int = TCP_PORT, timeout: float = TCP_TIMEOUT):
        self.host    = host
        self.port    = port
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None

    # ──  connection lifecycle  ────────────────────────────────────────────────

    def connect(self) -> bool:
        self._sock = socket.create_connection((self.host, self.port),
                                              timeout=self.timeout)
        self._sock.settimeout(self.timeout)
        log.info("TCP connected to %s:%d", self.host, self.port)
        return True

    def disconnect(self):
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        log.info("TCP disconnected")

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.disconnect()

    # ──  low-level send/receive  ──────────────────────────────────────────────

    def _send(self, data: bytes):
        self._sock.sendall(data)

    def _recv(self, max_bytes: int = 4096) -> bytes:
        try:
            return self._sock.recv(max_bytes)
        except socket.timeout:
            return b""

    def _send_recv(self, data: bytes) -> bytes:
        self._send(data)
        return self._recv()

    # ──  printer commands (same API as CubeProUSB)  ───────────────────────────

    def ping(self) -> bool:
        resp = self._send_recv(_frame_message(MSG_PRINTER_STATUS))
        return _is_ok_response(resp)

    def query_printer_info(self) -> PrinterInfo:
        resp = self._send_recv(_frame_message(MSG_QUERY_INFO))
        # re-use USB parser
        tmp = CubeProUSB.__new__(CubeProUSB)
        tmp._sp = None
        return tmp.query_printer_info.__func__(
            type("_F", (), {"_send": lambda s, d: None,
                            "_recv": lambda s, **k: resp})()
        )

    def send_file(self, file_path: str,
                  progress_cb: Optional[Callable[[int], None]] = None,
                  cancel_event: Optional[threading.Event] = None) -> ResponseCode:
        """
        WiFi file transfer – identical framing to USB version.
        The CubePro firmware accepts the same protocol over TCP.
        """
        if not os.path.isfile(file_path):
            raise FileNotFoundError(file_path)

        name = os.path.basename(file_path)

        # filename
        msg = bytes([MSG_START, MSG_START_TRANSFER]) + name.encode("ascii") + bytes([MSG_STOP])
        resp = self._send_recv(msg)
        if not _is_ok_response(resp):
            return ResponseCode.ERROR

        # file data
        with open(file_path, "rb") as fh:
            raw = fh.read()
        escaped = _escape_payload(raw)
        checksum = _compute_checksum(escaped)
        total = len(escaped)

        chunk_size = 1024  # TCP can use larger chunks than USB
        offset = 0
        while offset < total:
            if cancel_event and cancel_event.is_set():
                return ResponseCode.ERROR
            chunk = escaped[offset:offset + chunk_size]
            self._send(chunk)
            offset += len(chunk)
            if progress_cb:
                progress_cb(int(offset * 100 / total))

        self._send(bytes([MSG_END]))
        resp = self._recv()
        if not _is_ok_response(resp):
            return ResponseCode.ERROR

        cs_msg = (bytes([MSG_START, MSG_FILE_CHECKSUM])
                  + checksum.encode("ascii")
                  + bytes([MSG_STOP]))
        resp = self._send_recv(cs_msg)
        if _is_ok_response(resp):
            if progress_cb:
                progress_cb(100)
            return ResponseCode.OK
        return ResponseCode.ERROR

    # ──  Wi-Fi discovery  ─────────────────────────────────────────────────────

    @staticmethod
    def discover(timeout: float = 3.0) -> list[str]:
        """
        Broadcast-ping the LAN on TCP_PORT and collect responders.
        Real-world discovery also uses mDNS (_cubepro._tcp.local).
        Returns list of IP addresses.
        """
        found: list[str] = []
        try:
            import ipaddress
            # Get local subnet
            hostname  = socket.gethostname()
            local_ip  = socket.gethostbyname(hostname)
            net       = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            lock      = threading.Lock()

            def _probe(ip):
                try:
                    s = socket.create_connection((str(ip), TCP_PORT), timeout=0.3)
                    s.sendall(_frame_message(MSG_PRINTER_STATUS))
                    s.settimeout(0.3)
                    resp = s.recv(64)
                    s.close()
                    if _is_ok_response(resp):
                        with lock:
                            found.append(str(ip))
                except (OSError, socket.timeout):
                    pass

            threads = []
            for ip in net.hosts():
                t = threading.Thread(target=_probe, args=(ip,), daemon=True)
                t.start()
                threads.append(t)
            for t in threads:
                t.join(timeout=timeout + 0.5)
        except Exception as exc:
            log.warning("Discovery error: %s", exc)
        return found

    def start_console(self, line_cb: Callable[[str], None],
                      stop_event: Optional[threading.Event] = None):
        """Continuously read debug lines from the TCP stream."""
        if stop_event is None:
            stop_event = threading.Event()

        def _run():
            buf = b""
            while not stop_event.is_set():
                try:
                    data = self._recv(4096)
                    if data:
                        buf += data
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            line_cb(line.rstrip(b"\r").decode("ascii", errors="replace"))
                    else:
                        time.sleep(0.05)
                except (OSError, socket.timeout):
                    break

        t = threading.Thread(target=_run, daemon=True)
        t.start()
        return stop_event, t


# ─────────────────────── high-level "Printer" facade ────────────────────────

class CubeProPrinter:
    """
    Unified high-level SDK façade.  Auto-selects USB or Wi-Fi transport.

    Examples
    --------
    # USB, auto-discover
    printer = CubeProPrinter.connect_usb()
    printer.send_file("my_model.cubepro")
    printer.close()

    # Wi-Fi by IP
    printer = CubeProPrinter.connect_wifi("192.168.1.42")
    info = printer.get_info()
    print(info.summary())
    printer.close()
    """

    def __init__(self, transport):
        self._t = transport
        self.info = PrinterInfo()

    # ──  factory methods  ─────────────────────────────────────────────────────

    @classmethod
    def connect_usb(cls, port: Optional[str] = None, baud: int = SERIAL_BAUD,
                    auto_discover: bool = True) -> "CubeProPrinter":
        t = CubeProUSB(port=port, baud=baud)
        if auto_discover and not port:
            found = t.scan_for_printer()
            if not found:
                raise IOError("No CubePro printer found on any serial port")
        t.connect()
        obj = cls(t)
        try:
            obj.info = t.query_printer_info()
        except Exception:
            pass
        return obj

    @classmethod
    def connect_wifi(cls, host: str, port: int = TCP_PORT) -> "CubeProPrinter":
        t = CubeProWifi(host=host, port=port)
        t.connect()
        obj = cls(t)
        try:
            obj.info = t.query_printer_info()
        except Exception:
            pass
        return obj

    @classmethod
    def discover_wifi(cls, timeout: float = 3.0) -> list[str]:
        """Return IP addresses of CubePro printers found on the LAN."""
        return CubeProWifi.discover(timeout=timeout)

    @classmethod
    def discover_usb(cls) -> list[str]:
        """Return COM port names where a CubePro printer was detected."""
        t = CubeProUSB()
        ports = t.list_ports()
        found = []
        for p in reversed(ports):
            try:
                with serial.Serial(p, SERIAL_BAUD, timeout=1, write_timeout=0.5) as sp:
                    sp.write(_frame_message(MSG_PRINTER_STATUS))
                    time.sleep(0.5)
                    resp = sp.read(sp.in_waiting or 16)
                if _is_ok_response(resp):
                    found.append(p)
            except (serial.SerialException, OSError):
                pass
        return found

    # ──  commands  ────────────────────────────────────────────────────────────

    def ping(self) -> bool:
        return self._t.ping()

    def get_info(self) -> PrinterInfo:
        self.info = self._t.query_printer_info()
        return self.info

    def send_file(self, path: str,
                  progress_cb: Optional[Callable[[int], None]] = None,
                  cancel_event: Optional[threading.Event] = None) -> ResponseCode:
        """Transfer a .cubepro file to the printer and start printing."""
        return self._t.send_file(path, progress_cb=progress_cb,
                                 cancel_event=cancel_event)

    def start_console(self, line_cb: Callable[[str], None],
                      stop_event: Optional[threading.Event] = None):
        """Attach a debug console – lines are passed to line_cb as they arrive."""
        return self._t.start_console(line_cb, stop_event=stop_event)

    def close(self):
        self._t.disconnect()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # ──  convenience  ─────────────────────────────────────────────────────────

    @property
    def is_usb(self) -> bool:
        return isinstance(self._t, CubeProUSB)

    @property
    def is_wifi(self) -> bool:
        return isinstance(self._t, CubeProWifi)

    def __repr__(self):
        transport = "USB" if self.is_usb else "WiFi"
        return f"CubeProPrinter({transport}, status={self.info.status!r})"


# ─────────────────────── quick CLI test ─────────────────────────────────────

def _cli():
    import argparse
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s  %(levelname)-7s  %(message)s")
    parser = argparse.ArgumentParser(description="CubePro Printer SDK CLI")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("discover", help="Find printers (USB + WiFi)")

    p_info = sub.add_parser("info", help="Query printer info")
    _add_conn(p_info)

    p_send = sub.add_parser("send", help="Send a .cubepro file")
    _add_conn(p_send)
    p_send.add_argument("file", help="Path to .cubepro file")

    p_con = sub.add_parser("console", help="Open debug console")
    _add_conn(p_con)

    args = parser.parse_args()

    if args.cmd == "discover":
        print("Scanning USB ports …")
        for p in CubeProPrinter.discover_usb():
            print(f"  USB: {p}")
        print("Scanning WiFi (LAN) …")
        for ip in CubeProPrinter.discover_wifi():
            print(f"  WiFi: {ip}")
        return

    printer = _make_printer(args)
    with printer:
        if args.cmd == "info":
            print(printer.get_info().summary())
        elif args.cmd == "send":
            def _prog(p):
                print(f"\r  {p:3d}% ", end="", flush=True)
            rc = printer.send_file(args.file, progress_cb=_prog)
            print(f"\nResult: {rc.name}")
        elif args.cmd == "console":
            stop = threading.Event()
            printer.start_console(print, stop_event=stop)
            print("Console open – press Ctrl+C to stop")
            try:
                while True:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                stop.set()


def _add_conn(p):
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--port",   help="Serial COM port (USB)")
    g.add_argument("--ip",     help="Printer IP address (WiFi)")
    g.add_argument("--auto",   action="store_true",
                   help="Auto-discover printer (USB first, then WiFi)")


def _make_printer(args) -> CubeProPrinter:
    if getattr(args, "auto", False):
        usb_ports = CubeProPrinter.discover_usb()
        if usb_ports:
            return CubeProPrinter.connect_usb(port=usb_ports[0])
        wifi_ips = CubeProPrinter.discover_wifi()
        if wifi_ips:
            return CubeProPrinter.connect_wifi(wifi_ips[0])
        raise IOError("No printer found")
    if getattr(args, "port", None):
        return CubeProPrinter.connect_usb(port=args.port, auto_discover=False)
    if getattr(args, "ip", None):
        return CubeProPrinter.connect_wifi(args.ip)
    raise ValueError("Specify --port, --ip, or --auto")


if __name__ == "__main__":
    _cli()
