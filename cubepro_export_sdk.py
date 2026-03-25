#!/usr/bin/env python3
"""
cubepro_export_sdk.py
=====================
Python SDK for reading and writing CubePro / CubePro Trio .cubepro files.

File format (reverse-engineered from Axon source code)
-------------------------------------------------------

64-byte binary header (little-endian)
  Offset  Size  Type      Field
  ------  ----  --------  -----
   0      4     uint8[4]  Magic = [0x03, 0x9C, 0x03, 0x97]
   4      1     uint8     FileVersionId
   5      1     uint8     HeaderVersionId
   6      1     uint8     ObfuscationId
   7      1     uint8     FillerByte (0x00)
   8      4     float32   OneStepInMM   (coordinate → mm scale factor)
  12      4     int32     CommandCount
  16      4     float32   LayerHeight (mm)
  20      2     int16     EstimatedPrintMinutes
  22      1     uint8     PrinterModel  (6 = CubePro, see CUBETYPE)
  23      1     uint8     NumExtruders
  24     12     float32[3] MaterialLength_mm [ext1, ext2, ext3]
  36      6     int16[3]  MaterialCode [ext1, ext2, ext3]  see MATERIALS_CUBEPRO
  42     22     uint8[22] Filler (zeroes)

MCode commands (1-byte opcode + variable payload)
  0x00  Noop
  0x01  StartExtruder1
  0x02  StartExtruder2
  0x03  StartExtruder3
  0x04  StopExtruders
  0x05  GotoXY         int16 x, int16 y   (divide by OneStepInMM for mm)
  0x06  GotoDeltaXY    int8 dx, int8 dy
  0x07  GotoXYZ        int16 x, int16 y, float32 z
  0x08  LayerEnd       float32 z
  0x09  VectorType     uint8 vectorId
  0x0F  EOF

Encryption (from GcodeFile.cs / MainWindow.cs DllImports)
  Key   = "eXbfXoDj^e\\>?/12"   (16-byte; same key used for encrypt + decrypt)
  Algo  = 3DES-ECB (two 8-byte halves of the key), PKCS5/PKCS7 padding.
          File data is padded to 8-byte boundary before encrypt and the header
          is left UNENCRYPTED (only the command stream is encrypted).

Note: the native DLL "3DSystemsCubeBuildIt.dll" handles encryption in the
original software.  We re-implement it here using the 'pycryptodome' package.

Build settings (from UserSettings.cs / Constants.cs)
----------------------------------------------------
  DENSITY : hollow, strong, solid, fullsolid
  HATCH   : hex, lines, diamond, cross
  MODES   : standard, premium, draft, custom
  SUPPORT : curtain, finepoint
  LayerThicknesses (mm): 0.075, 0.10, 0.125, 0.20, 0.25, 0.30
"""

import os
import struct
import logging
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional

log = logging.getLogger(__name__)

# ─────────────────────── constants ──────────────────────────────────────────

MAGIC_BYTES     = bytes([0x03, 0x9C, 0x03, 0x97])
FILE_VERSION    = 1
HEADER_VERSION  = 1
OBFUSCATION_ID  = 0
HEADER_SIZE     = 64

# Encryption key from GcodeFile.cs / DecryptPoints
_ENC_KEY = b"eXbfXoDj^e\\>?/12"   # 16 bytes

# CUBETYPE enum (Constants.cs)
class CubeType(IntEnum):
    UNKNOWN    = 0
    CUBE       = 1
    CUBE2      = 2
    CUBE3      = 3
    EKOCYCLE   = 4
    CUBEX      = 5
    CUBEPRO    = 6
    COCOAJET   = 7
    CUBEPROCOLOR = 8

# MCode opcode enum (MCodeCommandId.cs)
class MCmd(IntEnum):
    NOOP            = 0x00
    START_EXT1      = 0x01
    START_EXT2      = 0x02
    START_EXT3      = 0x03
    STOP_EXTRUDERS  = 0x04
    GOTO_XY         = 0x05
    GOTO_DELTA_XY   = 0x06
    GOTO_XYZ        = 0x07
    LAYER_END       = 0x08
    VECTOR_TYPE     = 0x09
    EOF             = 0x0F

# VectorType IDs (from GcodeFileLoader / build patterns)
class VectorType(IntEnum):
    TRAVEL         = 0   # non-extruding move
    OUTER_SHELL    = 1   # outer perimeter
    INNER_SHELL    = 2   # inner perimeter
    INFILL         = 3   # fill pattern
    SUPPORT        = 4   # support structure
    RAFT           = 5   # first-layer raft
    BRIM           = 6   # brim

# Density / Hatch / Mode enums (UserSettings.cs / Constants.cs)
class Density(str):
    HOLLOW   = "hollow"
    STRONG   = "strong"
    SOLID    = "solid"
    FULLSOLID = "fullsolid"

class Hatch(str):
    HEX     = "hex"
    LINES   = "lines"
    DIAMOND = "diamond"
    CROSS   = "cross"

class PrintMode(str):
    STANDARD = "standard"
    PREMIUM  = "premium"
    DRAFT    = "draft"
    CUSTOM   = "custom"

class SupportType(str):
    CURTAIN    = "curtain"
    FINEPOINT  = "finepoint"

# Valid layer-height values (mm)
VALID_LAYER_HEIGHTS = (0.075, 0.10, 0.125, 0.20, 0.25, 0.30)

# Material database – name → material code (from MaterialDatabase.cs)
MATERIAL_CODES: dict[str, int] = {
    "none":               -1,
    # ABS
    "abs white":          250,  "abs magenta":       251,  "abs red":           252,
    "abs tan":            253,  "abs yellow":        255,  "abs neon green":    256,
    "abs green":          257,  "abs blue":          258,  "abs black":         259,
    "abs teal":           260,  "abs brown":         261,  "abs purple":        262,
    "abs silver":         263,  "abs glowing green": 264,  "abs glowing blue":  265,
    "abs industrial gray":266,  "abs forest green":  267,  "abs navy blue":     268,
    "abs coral":          269,  "abs dark gray":     270,  "abs pale yellow":   271,
    "abs metallic gold":  272,  "abs metallic bronze":273,
    # PLA
    "pla white":          200,  "pla magenta":       201,  "pla red":           202,
    "pla orange":         203,  "pla tan":           204,  "pla yellow":        205,
    "pla neon green":     206,  "pla green":         207,  "pla blue":          208,
    "pla black":          209,  "pla teal":          210,  "pla brown":         211,
    "pla purple":         212,  "pla silver":        213,  "pla natural":       214,
    "pla industrial gray":215,  "pla glowing green": 216,  "pla glowing blue":  217,
    "pla forest green":   218,  "pla navy blue":     219,  "pla coral":         220,
    "pla dark gray":      221,  "pla pale yellow":   222,  "pla metallic gold": 223,
    "pla metallic bronze":224,
    # Nylon
    "nyl natural":        400,  "nyl white":         401,  "nyl black":         402,
    # Infill / support
    "inf":                501,
    # Specialty
    "wood":               720,
    "flex fire":          701,  "flex snow":         702,  "flex grass":        703,
    "flex blush":         704,  "flex sun":          705,  "flex midnight":     706,
    "flex sapphire":      707,  "flex concrete":     708,
    "met bronze":         721,  "met copper":        722,
    "pet white":          750,  "pet black":         751,  "pet gray":          752,
    "pet red":            753,  "pet blue":          754,
}

# Reverse map: code → name
MATERIAL_NAMES: dict[int, str] = {v: k.title() for k, v in MATERIAL_CODES.items()}
MATERIAL_NAMES[-1] = "None"


# ─────────────────────── build settings ─────────────────────────────────────

@dataclass
class BuildSettings:
    """
    All configurable build parameters.
    Mirrors UserSettings.cs and the fields used in CubeHeader.cs.
    """
    layer_height:      float       = 0.20       # mm
    density:           str         = Density.SOLID
    hatch:             str         = Hatch.HEX
    print_mode:        str         = PrintMode.STANDARD
    support_type:      str         = SupportType.FINEPOINT
    one_step_mm:       float       = 0.025      # coordinate unit → mm
    num_extruders:     int         = 1          # 1, 2, or 3
    printer_model:     int         = CubeType.CUBEPRO
    material_codes:    list[int]   = field(default_factory=lambda: [-1, -1, -1])
    material_lengths:  list[float] = field(default_factory=lambda: [0.0, 0.0, 0.0])
    use_raft:          bool        = True
    use_support:       bool        = False
    support_angle:     float       = 68.0       # degrees
    use_wss:           bool        = False      # water-soluble support
    use_sidewalk:      bool        = False
    fill_percent:      float       = 100.0
    estimated_minutes: int         = 0

    def material_name(self, extruder: int = 0) -> str:
        return MATERIAL_NAMES.get(self.material_codes[extruder], "Unknown")

    @staticmethod
    def nearest_layer_height(h: float) -> float:
        return min(VALID_LAYER_HEIGHTS, key=lambda v: abs(v - h))


# ─────────────────────── file header I/O ────────────────────────────────────

@dataclass
class MCodeHeader:
    """In-memory representation of the 64-byte .cubepro header."""
    file_version_id:   int   = FILE_VERSION
    header_version_id: int   = HEADER_VERSION
    obfuscation_id:    int   = OBFUSCATION_ID
    filler_byte:       int   = 0
    one_step_mm:       float = 0.025
    command_count:     int   = 0
    layer_height:      float = 0.20
    estimated_minutes: int   = 0
    printer_model:     int   = CubeType.CUBEPRO
    num_extruders:     int   = 1
    material_length:   list[float] = field(default_factory=lambda: [0.0, 0.0, 0.0])
    material_code:     list[int]   = field(default_factory=lambda: [-1, -1, -1])

    # struct definition: all fields in order, 64 bytes total
    #   '<' = little-endian
    #   '4s' magic, B B B B, f, i, f, h, B B, 3f, 3h, 22s
    _STRUCT = struct.Struct("<4sBBBBfifhBB3f3h22s")
    assert _STRUCT.size == 64, f"Header struct size must be 64, got {_STRUCT.size}"

    def to_bytes(self) -> bytes:
        mat_l = list(self.material_length) + [0.0] * (3 - len(self.material_length))
        mat_c = list(self.material_code)   + [-1]  * (3 - len(self.material_code))
        return self._STRUCT.pack(
            MAGIC_BYTES,
            self.file_version_id,
            self.header_version_id,
            self.obfuscation_id,
            self.filler_byte,
            self.one_step_mm,
            self.command_count,
            self.layer_height,
            self.estimated_minutes,
            self.printer_model,
            self.num_extruders,
            mat_l[0], mat_l[1], mat_l[2],
            mat_c[0], mat_c[1], mat_c[2],
            b"\x00" * 22,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "MCodeHeader":
        if len(data) < 64:
            raise ValueError(f"Header too short: {len(data)} bytes")
        (magic, fver, hver, obf, fill, step, cmds, lh, mins,
         pmodel, nextruders,
         ml0, ml1, ml2, mc0, mc1, mc2, _filler) = cls._STRUCT.unpack(data[:64])
        if magic != MAGIC_BYTES:
            raise ValueError(f"Bad magic: {magic.hex()}")
        h = cls()
        h.file_version_id   = fver
        h.header_version_id = hver
        h.obfuscation_id    = obf
        h.one_step_mm       = step
        h.command_count     = cmds
        h.layer_height      = lh
        h.estimated_minutes = mins
        h.printer_model     = pmodel
        h.num_extruders     = nextruders
        h.material_length   = [ml0, ml1, ml2]
        h.material_code     = [mc0, mc1, mc2]
        return h

    def from_settings(self, s: BuildSettings) -> "MCodeHeader":
        self.one_step_mm       = s.one_step_mm
        self.layer_height      = s.layer_height
        self.printer_model     = s.printer_model
        self.num_extruders     = s.num_extruders
        self.material_length   = list(s.material_lengths)
        self.material_code     = list(s.material_codes)
        self.estimated_minutes = s.estimated_minutes
        return self


# ─────────────────────── MCode command stream writer ────────────────────────

class MCodeWriter:
    """
    Builds the binary MCode command stream for a .cubepro file.

    Coordinates are stored as int16 values representing steps.
    To convert mm → steps:  steps = round(mm / one_step_mm)
    """

    def __init__(self, one_step_mm: float = 0.025):
        self._buf          = bytearray()
        self._one_step     = one_step_mm
        self._cmd_count    = 0
        self._mat_length   = [0.0, 0.0, 0.0]
        self._current_ext  = 0     # 0 = none, 1/2/3 = extruder index
        self._last_xy      = (0.0, 0.0)
        self._last_z       = 0.0

    # ──  internal helpers  ────────────────────────────────────────────────────

    def _mm_to_steps(self, mm: float) -> int:
        return round(mm / self._one_step)

    def _emit(self, *b):
        self._buf.extend(bytes(b))
        self._cmd_count += 1

    # ──  commands  ────────────────────────────────────────────────────────────

    def noop(self):
        self._emit(MCmd.NOOP)

    def start_extruder(self, n: int = 1):
        """n = 1, 2, or 3"""
        op = {1: MCmd.START_EXT1, 2: MCmd.START_EXT2, 3: MCmd.START_EXT3}[n]
        self._emit(op)
        self._current_ext = n

    def stop_extruders(self):
        self._emit(MCmd.STOP_EXTRUDERS)
        self._current_ext = 0

    def vector_type(self, vt: int):
        self._buf.extend(bytes([MCmd.VECTOR_TYPE, vt]))
        self._cmd_count += 1

    def goto_xy(self, x_mm: float, y_mm: float):
        xs = self._mm_to_steps(x_mm)
        ys = self._mm_to_steps(y_mm)
        self._buf.extend(bytes([MCmd.GOTO_XY])
                         + struct.pack("<hh", xs, ys))
        self._cmd_count += 1
        self._last_xy = (x_mm, y_mm)

    def goto_delta_xy(self, dx_mm: float, dy_mm: float):
        dx = round(dx_mm / self._one_step)
        dy = round(dy_mm / self._one_step)
        if -128 <= dx <= 127 and -128 <= dy <= 127:
            self._buf.extend(bytes([MCmd.GOTO_DELTA_XY])
                             + struct.pack("<bb", dx, dy))
            self._cmd_count += 1
            self._last_xy = (self._last_xy[0] + dx_mm, self._last_xy[1] + dy_mm)
            return True
        # fall back to absolute
        self.goto_xy(self._last_xy[0] + dx_mm, self._last_xy[1] + dy_mm)
        return False

    def goto_xyz(self, x_mm: float, y_mm: float, z_mm: float):
        xs = self._mm_to_steps(x_mm)
        ys = self._mm_to_steps(y_mm)
        self._buf.extend(bytes([MCmd.GOTO_XYZ])
                         + struct.pack("<hhf", xs, ys, z_mm))
        self._cmd_count += 1
        self._last_xy = (x_mm, y_mm)
        self._last_z  = z_mm

    def layer_end(self, z_mm: float):
        self._buf.extend(bytes([MCmd.LAYER_END]) + struct.pack("<f", z_mm))
        self._cmd_count += 1
        self._last_z = z_mm

    def eof(self):
        self._emit(MCmd.EOF)

    # ──  helper: extrude line segment ─────────────────────────────────────────

    def extrude_segment(self, x0: float, y0: float,
                        x1: float, y1: float, z: float,
                        extruder: int = 1,
                        filament_mm_per_mm: float = 0.05):
        """
        Travel from (x0,y0) to (x1,y1) while extruding.
        filament_mm_per_mm: filament consumed per mm of XY travel.
        """
        import math
        dist = math.hypot(x1 - x0, y1 - y0)
        self.goto_xy(x0, y0)           # position
        self.start_extruder(extruder)
        self.goto_xy(x1, y1)           # extrude
        self.stop_extruders()
        self._mat_length[extruder - 1] += dist * filament_mm_per_mm

    # ──  accessors  ───────────────────────────────────────────────────────────

    @property
    def command_count(self) -> int:
        return self._cmd_count

    @property
    def material_lengths(self) -> list[float]:
        return self._mat_length

    def get_bytes(self) -> bytes:
        return bytes(self._buf)


# ─────────────────────── MCode command stream reader ────────────────────────

class MCodeReader:
    """
    Parse an (already-decrypted) binary MCode command stream.
    Yields (opcode, payload_bytes) tuples.
    """

    def __init__(self, data: bytes, header: MCodeHeader):
        self._data   = data
        self._header = header
        self._pos    = 0

    def __iter__(self):
        return self

    def __next__(self) -> tuple[int, bytes]:
        if self._pos >= len(self._data):
            raise StopIteration
        op = self._data[self._pos]
        self._pos += 1
        payload = self._read_payload(op)
        return op, payload

    def _read_payload(self, op: int) -> bytes:
        s = self._payload_size(op)
        if s < 0:
            raise ValueError(f"Unknown opcode 0x{op:02X} at offset {self._pos - 1}")
        data = self._data[self._pos:self._pos + s]
        self._pos += s
        return data

    @staticmethod
    def _payload_size(op: int) -> int:
        return {
            MCmd.NOOP:           0,
            MCmd.START_EXT1:     0,
            MCmd.START_EXT2:     0,
            MCmd.START_EXT3:     0,
            MCmd.STOP_EXTRUDERS: 0,
            MCmd.GOTO_XY:        4,   # int16 + int16
            MCmd.GOTO_DELTA_XY:  2,   # int8 + int8
            MCmd.GOTO_XYZ:       8,   # int16 + int16 + float32  (+ 2 pad)
            MCmd.LAYER_END:      4,   # float32
            MCmd.VECTOR_TYPE:    1,   # uint8
            MCmd.EOF:            0,
        }.get(op, -1)

    def decode_all(self, one_step_mm: Optional[float] = None) -> list[dict]:
        """Return a list of decoded command dicts with human-readable fields."""
        step = one_step_mm or self._header.one_step_mm
        cmds = []
        for op, payload in self:
            d = {"op": MCmd(op).name if op in MCmd._value2member_map_ else f"0x{op:02X}"}
            if op == MCmd.GOTO_XY:
                x, y = struct.unpack("<hh", payload)
                d.update(x_mm=x * step, y_mm=y * step)
            elif op == MCmd.GOTO_DELTA_XY:
                dx, dy = struct.unpack("<bb", payload)
                d.update(dx_mm=dx * step, dy_mm=dy * step)
            elif op == MCmd.GOTO_XYZ:
                x, y, z = struct.unpack("<hhf", payload[:8])
                d.update(x_mm=x * step, y_mm=y * step, z_mm=z)
            elif op == MCmd.LAYER_END:
                (z,) = struct.unpack("<f", payload)
                d["z_mm"] = z
            elif op == MCmd.VECTOR_TYPE:
                d["vector_id"] = payload[0]
            cmds.append(d)
            if op == MCmd.EOF:
                break
        return cmds


# ─────────────────────── encryption helpers ─────────────────────────────────

def _try_import_crypto():
    try:
        from Crypto.Cipher import DES3
        return DES3
    except ImportError:
        return None


def encrypt_command_stream(raw: bytes) -> bytes:
    """
    Encrypt the MCode command stream using 3DES-ECB with the 16-byte key.
    The data is PKCS7-padded to a multiple of 8 bytes before encryption.
    Mirrors the EncryptBuffer DLL call in MainWindow.cs.
    """
    DES3 = _try_import_crypto()
    if DES3 is None:
        log.warning("pycryptodome not installed – writing unencrypted stream. "
                    "Install it with: pip install pycryptodome")
        return _pad_to_8(raw)
    padded = _pad_to_8(raw)
    cipher = DES3.new(_ENC_KEY, DES3.MODE_ECB)
    return cipher.encrypt(padded)


def decrypt_command_stream(encrypted: bytes) -> bytes:
    """
    Decrypt the MCode command stream – inverse of encrypt_command_stream.
    Mirrors DecryptPoints / DecryptBuffer in 3DSystemsCubeBuildIt.dll.
    """
    DES3 = _try_import_crypto()
    if DES3 is None:
        log.warning("pycryptodome not installed – treating stream as unencrypted")
        return encrypted
    # file is padded to multiple of 8 already
    if len(encrypted) % 8 != 0:
        encrypted = _pad_to_8(encrypted)
    cipher = DES3.new(_ENC_KEY, DES3.MODE_ECB)
    return cipher.decrypt(encrypted)


def _pad_to_8(data: bytes) -> bytes:
    rem = len(data) % 8
    if rem:
        data = data + b"\x00" * (8 - rem)
    return data


# ─────────────────────── G-code importer ────────────────────────────────────

class GCodeImporter:
    """
    Convert standard RepRap G-code into an MCodeWriter command stream.

    Handles the G/M codes that the CubePro slicer generates:
      G0/G1 moves, G28 home, G4 dwell, M104/M109 temps, M82/M83 extrusion
      mode, T0/T1/T2 tool change, layer-comment detection.
    """

    def __init__(self, settings: BuildSettings):
        self.settings = settings
        self._writer: Optional[MCodeWriter] = None

    def convert(self, gcode_path: str) -> MCodeWriter:
        w = MCodeWriter(one_step_mm=self.settings.one_step_mm)
        self._writer = w

        cx, cy, cz     = 0.0, 0.0, 0.0
        e_prev         = 0.0
        extruder       = 1
        absolute_mode  = True
        abs_ext        = True
        layer_z        = -999.0

        w.vector_type(VectorType.TRAVEL)

        with open(gcode_path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.split(";")[0].strip()
                if not line:
                    continue
                tokens = line.upper().split()
                cmd = tokens[0] if tokens else ""

                if cmd in ("G0", "G1"):
                    params = self._parse_params(tokens[1:])
                    nx = params.get("X", cx)
                    ny = params.get("Y", cy)
                    nz = params.get("Z", cz)
                    e  = params.get("E", e_prev)

                    if nz != cz:
                        # new layer
                        if layer_z >= 0:
                            w.layer_end(layer_z)
                        layer_z = nz
                        w.vector_type(VectorType.TRAVEL)

                    if e > e_prev:       # extruding move
                        if cx != nx or cy != ny:
                            w.extrude_segment(cx, cy, nx, ny, nz,
                                              extruder=extruder)
                    else:                # travel move
                        if cx != nx or cy != ny or cz != nz:
                            w.goto_xyz(nx, ny, nz)

                    cx, cy, cz = nx, ny, nz
                    e_prev = e

                elif cmd == "G28":   # home
                    cx, cy, cz = 0.0, 0.0, 0.0
                    w.goto_xyz(0.0, 0.0, 0.0)

                elif cmd == "G90":   absolute_mode = True
                elif cmd == "G91":   absolute_mode = False
                elif cmd == "M82":   abs_ext = True
                elif cmd == "M83":   abs_ext = False

                elif cmd.startswith("T"):
                    try:
                        extruder = int(cmd[1:]) + 1
                    except ValueError:
                        pass

        if layer_z >= 0:
            w.layer_end(layer_z)
        w.eof()
        return w

    @staticmethod
    def _parse_params(tokens: list[str]) -> dict[str, float]:
        out = {}
        for t in tokens:
            if len(t) > 1 and t[0].isalpha():
                try:
                    out[t[0]] = float(t[1:])
                except ValueError:
                    pass
        return out


# ─────────────────────── mesh slicer ────────────────────────────────────────

class MeshSlicer:
    """
    Very simple layer-by-layer slicer using trimesh cross-sections.
    Produces perimeter toolpaths only (no infill).  For production use,
    feed proper G-code from a real slicer (Cura, Simplify3D) instead.
    """

    def __init__(self, settings: BuildSettings):
        self.settings = settings

    def slice_mesh(self, mesh: object) -> MCodeWriter:
        """
        mesh: a trimesh.Trimesh (or any object with a .section() method)
        Returns an MCodeWriter with the generated toolpaths.
        """
        import numpy as np
        try:
            import trimesh
        except ImportError:
            raise ImportError("trimesh is required for mesh slicing: pip install trimesh")

        w = MCodeWriter(one_step_mm=self.settings.one_step_mm)
        lh  = self.settings.layer_height
        ext = 1

        # Align bottom of model to Z=0
        if hasattr(mesh, "bounds"):
            z_min = mesh.bounds[0][2]
            z_max = mesh.bounds[1][2]
        else:
            raise ValueError("mesh must have a .bounds attribute")

        z = z_min + lh
        while z <= z_max + 1e-6:
            plane_origin = np.array([0, 0, z])
            plane_normal = np.array([0, 0, 1])
            section = mesh.section(plane_origin=plane_origin,
                                   plane_normal=plane_normal)
            if section is not None:
                path2d, _ = section.to_planar()
                for entity in path2d.entities:
                    pts = path2d.vertices[entity.points]
                    if len(pts) < 2:
                        continue
                    # travel to start
                    w.vector_type(VectorType.TRAVEL)
                    w.goto_xyz(float(pts[0][0]), float(pts[0][1]), z)
                    # extrude perimeter
                    w.vector_type(VectorType.OUTER_SHELL)
                    for p in pts[1:]:
                        w.extrude_segment(
                            float(pts[0][0]), float(pts[0][1]),
                            float(p[0]), float(p[1]), z,
                            extruder=ext
                        )
                        pts = [p] + list(pts[1:])
            w.layer_end(z)
            z = round(z + lh, 6)

        w.eof()
        return w


# ─────────────────────── high-level exporter ────────────────────────────────

class CubeProExporter:
    """
    Main entry point for creating .cubepro files.

    Typical use
    -----------
    settings = BuildSettings(layer_height=0.2, density=Density.SOLID,
                             material_codes=[250, -1, -1])
    exporter = CubeProExporter(settings)
    exporter.from_gcode("model.gcode")
    exporter.export("model.cubepro")
    """

    def __init__(self, settings: Optional[BuildSettings] = None):
        self.settings = settings or BuildSettings()
        self._writer: Optional[MCodeWriter] = None

    # ──  build sources  ───────────────────────────────────────────────────────

    def from_gcode(self, gcode_path: str) -> "CubeProExporter":
        """Load and convert a standard G-code file."""
        log.info("Importing G-code: %s", gcode_path)
        importer = GCodeImporter(self.settings)
        self._writer = importer.convert(gcode_path)
        self._update_material_lengths()
        return self

    def from_mesh(self, mesh: object) -> "CubeProExporter":
        """Slice a trimesh.Trimesh and build toolpaths."""
        log.info("Slicing mesh …")
        slicer = MeshSlicer(self.settings)
        self._writer = slicer.slice_mesh(mesh)
        self._update_material_lengths()
        return self

    def from_writer(self, writer: MCodeWriter) -> "CubeProExporter":
        """Use an existing MCodeWriter directly."""
        self._writer = writer
        return self

    # ──  export  ──────────────────────────────────────────────────────────────

    def export(self, output_path: str, encrypt: bool = True) -> str:
        """
        Write the .cubepro binary file to output_path.
        If encrypt=False the command stream is written unencrypted (useful for
        debugging; will not print but can be diff'd with a hex editor).
        Returns the absolute path of the written file.
        """
        if self._writer is None:
            raise RuntimeError("No source loaded – call from_gcode() or from_mesh() first")

        cmd_bytes = self._writer.get_bytes()
        if encrypt:
            cmd_bytes = encrypt_command_stream(cmd_bytes)
        else:
            cmd_bytes = _pad_to_8(cmd_bytes)

        hdr = MCodeHeader()
        hdr.from_settings(self.settings)
        hdr.command_count = self._writer.command_count
        for i in range(3):
            if i < len(self._writer.material_lengths):
                hdr.material_length[i] = self._writer.material_lengths[i]

        output_path = os.path.abspath(output_path)
        with open(output_path, "wb") as fh:
            fh.write(hdr.to_bytes())
            fh.write(cmd_bytes)

        log.info("Exported %d bytes → %s", os.path.getsize(output_path), output_path)
        return output_path

    # ──  import / inspect ─────────────────────────────────────────────────────

    @staticmethod
    def read_file(path: str, decrypt: bool = True) -> tuple[MCodeHeader, list[dict]]:
        """
        Read and decode a .cubepro file.
        Returns (header, list_of_command_dicts).
        """
        with open(path, "rb") as fh:
            raw = fh.read()
        header = MCodeHeader.from_bytes(raw[:HEADER_SIZE])
        payload = raw[HEADER_SIZE:]
        if decrypt:
            payload = decrypt_command_stream(payload)
        reader = MCodeReader(payload, header)
        commands = reader.decode_all()
        return header, commands

    @staticmethod
    def print_file_info(path: str):
        """Pretty-print header metadata for a .cubepro file."""
        hdr, cmds = CubeProExporter.read_file(path)
        print(f"File            : {os.path.basename(path)}")
        print(f"FileVersionId   : {hdr.file_version_id}")
        print(f"OneStepMM       : {hdr.one_step_mm}")
        print(f"LayerHeight     : {hdr.layer_height} mm")
        print(f"CommandCount    : {hdr.command_count}")
        print(f"EstPrintMinutes : {hdr.estimated_minutes}")
        print(f"PrinterModel    : {hdr.printer_model} ({CubeType(hdr.printer_model).name if hdr.printer_model in CubeType._value2member_map_ else '?'})")
        print(f"NumExtruders    : {hdr.num_extruders}")
        for i in range(3):
            code = hdr.material_code[i]
            name = MATERIAL_NAMES.get(code, "?")
            print(f"  Extruder {i+1}    : {name} (code={code}), length={hdr.material_length[i]:.1f} mm")
        print(f"Commands decoded: {len(cmds)}")
        # show first few commands
        for c in cmds[:20]:
            print(f"  {c}")
        if len(cmds) > 20:
            print(f"  … ({len(cmds) - 20} more)")

    # ──  private  ─────────────────────────────────────────────────────────────

    def _update_material_lengths(self):
        if self.settings.material_lengths == [0.0, 0.0, 0.0]:
            self.settings.material_lengths = list(self._writer.material_lengths)


# ─────────────────────── 3DB archive helper ─────────────────────────────────

class Archive3DB:
    """
    Create / extract .3db archive files (zip-based container used by CubePro).

    The native DLL exposes Archive3DBFile(path, xmlSetting) and
    ExtractCube3DBFile(archivePath, thumbnail, statusImage, buildFilePath).
    We replicate this with Python's zipfile module.

    .3db structure:
      print.cubepro     – the encrypted MCode file
      settings.xml      – CubeHeader XML metadata
      thumbnail.jpg     – optional preview image
    """

    CUBEPRO_ENTRY  = "print.cubepro"
    SETTINGS_ENTRY = "settings.xml"
    THUMBNAIL_ENTRY = "thumbnail.jpg"

    @staticmethod
    def create(archive_path: str, cubepro_path: str,
               settings_xml: Optional[str] = None,
               thumbnail_path: Optional[str] = None):
        """Pack a .cubepro file + optional metadata into a .3db archive."""
        import zipfile
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(cubepro_path, Archive3DB.CUBEPRO_ENTRY)
            if settings_xml:
                zf.writestr(Archive3DB.SETTINGS_ENTRY, settings_xml)
            if thumbnail_path and os.path.isfile(thumbnail_path):
                zf.write(thumbnail_path, Archive3DB.THUMBNAIL_ENTRY)
        log.info("Created .3db archive: %s", archive_path)

    @staticmethod
    def extract(archive_path: str, out_dir: str) -> dict[str, str]:
        """Extract a .3db archive and return dict of entry → extracted path."""
        import zipfile
        os.makedirs(out_dir, exist_ok=True)
        extracted = {}
        with zipfile.ZipFile(archive_path, "r") as zf:
            for name in zf.namelist():
                dest = os.path.join(out_dir, os.path.basename(name))
                with zf.open(name) as src, open(dest, "wb") as dst:
                    dst.write(src.read())
                extracted[name] = dest
        return extracted

    @staticmethod
    def build_settings_xml(settings: BuildSettings,
                           model_x: float = 0.0,
                           model_y: float = 0.0,
                           model_height: float = 0.0) -> str:
        """
        Generate the settings.xml content matching CubeHeader.cs fields.
        """
        codes = settings.material_codes
        lens  = settings.material_lengths
        xml = (
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
            "<CubeHeader>\n"
            f"  <density>{settings.density}</density>\n"
            f"  <layerHeight>{settings.layer_height}</layerHeight>\n"
            f"  <materialCodeE1>{codes[0]}</materialCodeE1>\n"
            f"  <materialCodeE2>{codes[1]}</materialCodeE2>\n"
            f"  <materialCodeE3>{codes[2]}</materialCodeE3>\n"
            f"  <materialLengthE1>{lens[0]:.2f}</materialLengthE1>\n"
            f"  <materialLengthE2>{lens[1]:.2f}</materialLengthE2>\n"
            f"  <materialLengthE3>{lens[2]:.2f}</materialLengthE3>\n"
            f"  <modelHeight>{model_height:.3f}</modelHeight>\n"
            f"  <xSize>{model_x:.3f}</xSize>\n"
            f"  <ySize>{model_y:.3f}</ySize>\n"
            f"  <printPattern>{settings.hatch}</printPattern>\n"
            f"  <rafts>{'1' if settings.use_raft else '0'}</rafts>\n"
            f"  <supports>{'1' if settings.use_support else '0'}</supports>\n"
            f"  <objectFillPercent>{settings.fill_percent:.0f}</objectFillPercent>\n"
            f"  <printerType>{settings.printer_model}</printerType>\n"
            f"  <printTime>{settings.estimated_minutes}</printTime>\n"
            f"  <printMode>{settings.print_mode}</printMode>\n"
            "</CubeHeader>\n"
        )
        return xml


# ─────────────────────── quick CLI ──────────────────────────────────────────

def _cli():
    import argparse
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s  %(levelname)-7s  %(message)s")
    parser = argparse.ArgumentParser(description="CubePro Export SDK CLI")
    sub = parser.add_subparsers(dest="cmd")

    p_info = sub.add_parser("info", help="Inspect a .cubepro file")
    p_info.add_argument("file")

    p_conv = sub.add_parser("convert", help="Convert G-code to .cubepro")
    p_conv.add_argument("gcode")
    p_conv.add_argument("output")
    p_conv.add_argument("--material", default="abs black",
                        help="Material name (default: 'abs black')")
    p_conv.add_argument("--layer",    type=float, default=0.2,
                        help="Layer height mm (default: 0.2)")
    p_conv.add_argument("--no-encrypt", action="store_true",
                        help="Skip encryption (debug mode)")

    p_dec = sub.add_parser("decode", help="Decode and dump commands from .cubepro")
    p_dec.add_argument("file")
    p_dec.add_argument("--raw", action="store_true",
                       help="Skip decryption (file is already plaintext)")

    args = parser.parse_args()

    if args.cmd == "info":
        CubeProExporter.print_file_info(args.file)

    elif args.cmd == "convert":
        code = MATERIAL_CODES.get(args.material.lower(), 259)
        s = BuildSettings(
            layer_height=BuildSettings.nearest_layer_height(args.layer),
            material_codes=[code, -1, -1],
        )
        exp = CubeProExporter(s)
        exp.from_gcode(args.gcode)
        out = exp.export(args.output, encrypt=not args.no_encrypt)
        print(f"Written: {out}")

    elif args.cmd == "decode":
        hdr, cmds = CubeProExporter.read_file(args.file, decrypt=not args.raw)
        for c in cmds:
            print(c)

    else:
        parser.print_help()


if __name__ == "__main__":
    _cli()
