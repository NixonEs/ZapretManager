from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication, QPainter, QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

# ---------------------------------------------------------------------------
# GF(256) arithmetic for QR Code Reed-Solomon (primitive poly 0x11D)
# ---------------------------------------------------------------------------

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256


def _init_gf256() -> None:
    x = 1
    for i in range(255):
        _GF_EXP[i] = x
        _GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _GF_EXP[i] = _GF_EXP[i - 255]


_init_gf256()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        root = _GF_EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, root)
        poly = next_poly
    return poly


def _rs_encode(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator_poly(ec_count)
    msg = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = msg[i]
        if coef != 0:
            for j in range(1, len(gen)):
                msg[i + j] ^= _gf_mul(gen[j], coef)
    return msg[len(data):]


# ---------------------------------------------------------------------------
# ISO-18004 tables (Versions 1-10, ECC levels L and M)
# ---------------------------------------------------------------------------

# Format: (ec_codewords_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw)
_EC_BLOCKS: dict[str, dict[int, tuple[int, int, int, int, int]]] = {
    "L": {
        1: (7, 1, 19, 0, 0),
        2: (10, 1, 34, 0, 0),
        3: (15, 1, 55, 0, 0),
        4: (20, 1, 80, 0, 0),
        5: (26, 1, 108, 0, 0),
        6: (18, 2, 68, 0, 0),
        7: (20, 2, 78, 0, 0),
        8: (24, 2, 97, 0, 0),
        9: (30, 2, 116, 0, 0),
        10: (18, 2, 68, 2, 69),
    },
    "M": {
        1: (10, 1, 16, 0, 0),
        2: (16, 1, 28, 0, 0),
        3: (26, 1, 44, 0, 0),
        4: (18, 2, 32, 0, 0),
        5: (24, 2, 43, 0, 0),
        6: (16, 4, 27, 0, 0),
        7: (18, 4, 31, 0, 0),
        8: (22, 2, 38, 2, 39),
        9: (22, 3, 36, 2, 37),
        10: (26, 4, 43, 1, 44),
    },
}

_ALIGNMENT_CENTERS: dict[int, list[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
}

_REMAINDER_BITS: dict[int, int] = {
    1: 0,
    2: 7,
    3: 7,
    4: 7,
    5: 7,
    6: 7,
    7: 0,
    8: 0,
    9: 0,
    10: 0,
}

_FORMAT_ECC_BITS: dict[str, int] = {
    "L": 0b01,
    "M": 0b00,
}

_FORMAT_MASK = 0b101010000010010
_FORMAT_POLY = 0b10100110111
_VERSION_POLY = 0b1111100100101


def _total_data_codewords(version: int, ecc: str) -> int:
    _, g1_b, g1_d, g2_b, g2_d = _EC_BLOCKS[ecc][version]
    return g1_b * g1_d + g2_b * g2_d


def _select_version(byte_len: int, ecc: str) -> int:
    for version in range(1, 11):
        count_bits = 8 if version <= 9 else 16
        needed_bits = 4 + count_bits + byte_len * 8
        capacity_bits = _total_data_codewords(version, ecc) * 8
        if needed_bits <= capacity_bits:
            return version
    max_cap = (_total_data_codewords(10, ecc) * 8 - 20) // 8
    raise ValueError(
        f"Данные слишком длинные для QR-кода версии 1–10 (ECC={ecc}): "
        f"{byte_len} байт, максимум {max_cap} байт."
    )


def _encode_data_codewords(payload: bytes, version: int, ecc: str) -> list[int]:
    count_bits = 8 if version <= 9 else 16
    total_cw = _total_data_codewords(version, ecc)
    capacity_bits = total_cw * 8

    bits: list[int] = []

    def _append_bits(value: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((value >> shift) & 1)

    # Byte mode indicator: 0100
    _append_bits(0b0100, 4)
    _append_bits(len(payload), count_bits)
    for b in payload:
        _append_bits(b, 8)

    # Terminator (up to 4 zero bits)
    term_len = min(4, capacity_bits - len(bits))
    bits.extend([0] * term_len)

    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        codewords.append(val)

    # Alternating pad bytes 0xEC, 0x11
    pad_toggle = 0
    while len(codewords) < total_cw:
        codewords.append(0xEC if pad_toggle == 0 else 0x11)
        pad_toggle ^= 1

    return codewords


def _interleave_blocks(data_cw: list[int], version: int, ecc: str) -> list[int]:
    ec_len, g1_b, g1_d, g2_b, g2_d = _EC_BLOCKS[ecc][version]
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []

    idx = 0
    for _ in range(g1_b):
        blk = data_cw[idx : idx + g1_d]
        idx += g1_d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    for _ in range(g2_b):
        blk = data_cw[idx : idx + g2_d]
        idx += g2_d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))

    result: list[int] = []
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for blk in data_blocks:
            if i < len(blk):
                result.append(blk[i])
    for i in range(ec_len):
        for eblk in ec_blocks:
            result.append(eblk[i])
    return result


def _bch_remainder(value: int, data_bits: int, poly: int, poly_bits: int) -> int:
    deg = poly_bits - 1
    reg = value << deg
    for shift in range(data_bits + deg - 1, deg - 1, -1):
        if (reg >> shift) & 1:
            reg ^= poly << (shift - deg)
    return reg & ((1 << deg) - 1)


def _format_bits(ecc: str, mask_id: int) -> int:
    data = (_FORMAT_ECC_BITS[ecc] << 3) | (mask_id & 0b111)
    rem = _bch_remainder(data, 5, _FORMAT_POLY, 11)
    return ((data << 10) | rem) ^ _FORMAT_MASK


def _version_bits(version: int) -> int:
    rem = _bch_remainder(version, 6, _VERSION_POLY, 13)
    return (version << 12) | rem


def _build_base_matrix(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = 17 + 4 * version
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set(r: int, c: int, dark: bool) -> None:
        modules[r][c] = dark
        is_func[r][c] = True

    # Three 7x7 finder patterns with 1-module white separators
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set(r, c, in_outer and (on_border or in_center))

    # Alignment patterns (5x5), skipping overlaps with finder patterns
    centers = _ALIGNMENT_CENTERS[version]
    for cr in centers:
        for cc in centers:
            if is_func[cr][cc]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dist = max(abs(dr), abs(dc))
                    _set(cr + dr, cc + dc, dist != 1)

    # Timing patterns (row 6 and col 6)
    for i in range(8, size - 8):
        dark = (i % 2) == 0
        if not is_func[6][i]:
            _set(6, i, dark)
        if not is_func[i][6]:
            _set(i, 6, dark)

    # Reserve format info areas around all three finder patterns
    for i in range(9):
        if not is_func[8][i]:
            _set(8, i, False)
        if not is_func[i][8]:
            _set(i, 8, False)
    for i in range(size - 8, size):
        if not is_func[8][i]:
            _set(8, i, False)
    for i in range(size - 7, size):
        if not is_func[i][8]:
            _set(i, 8, False)

    # Dark module (always dark at row = 4*V + 9, col = 8)
    _set(4 * version + 9, 8, True)

    # Reserve version info areas for V >= 7
    if version >= 7:
        for i in range(18):
            r = i // 3
            c = size - 11 + (i % 3)
            _set(r, c, False)
            _set(c, r, False)

    return modules, is_func


def _place_format_info(modules: list[list[bool]], ecc: str, mask_id: int) -> None:
    size = len(modules)
    bits = _format_bits(ecc, mask_id)

    # First copy around top-left finder
    for i in range(6):
        modules[8][i] = bool((bits >> (14 - i)) & 1)
    modules[8][7] = bool((bits >> 8) & 1)
    modules[8][8] = bool((bits >> 7) & 1)
    modules[7][8] = bool((bits >> 6) & 1)
    for i in range(6):
        modules[5 - i][8] = bool((bits >> (5 - i)) & 1)

    # Second copy: bottom-left vertical (bits 14..8) and top-right horizontal (bits 7..0)
    for i in range(7):
        modules[size - 1 - i][8] = bool((bits >> (14 - i)) & 1)
    for i in range(8):
        modules[8][size - 8 + i] = bool((bits >> (7 - i)) & 1)


def _place_version_info(modules: list[list[bool]], version: int) -> None:
    if version < 7:
        return
    size = len(modules)
    bits = _version_bits(version)
    for i in range(18):
        dark = bool((bits >> i) & 1)
        a = size - 11 + (i % 3)
        b = i // 3
        modules[a][b] = dark  # bottom-left 3x6
        modules[b][a] = dark  # top-right 6x3


def _place_data_bits(
    modules: list[list[bool]],
    is_func: list[list[bool]],
    data_bits: list[int],
) -> None:
    size = len(modules)
    bit_idx = 0
    total_bits = len(data_bits)
    col = size - 1
    upward = True

    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for c in (col, col - 1):
                if not is_func[row][c]:
                    modules[row][c] = bool(data_bits[bit_idx]) if bit_idx < total_bits else False
                    bit_idx += 1
        upward = not upward
        col -= 2


def _mask_condition(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    if mask_id == 7:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
    raise ValueError(f"Unknown mask id: {mask_id}")


def _penalty_score(matrix: list[list[bool]]) -> int:
    size = len(matrix)
    penalty = 0

    # Rule 1: 5+ consecutive same-color modules in rows and columns
    for r in range(size):
        run = 1
        prev = matrix[r][0]
        for c in range(1, size):
            cur = matrix[r][c]
            if cur == prev:
                run += 1
            else:
                if run >= 5:
                    penalty += 3 + (run - 5)
                run = 1
                prev = cur
        if run >= 5:
            penalty += 3 + (run - 5)

    for c in range(size):
        run = 1
        prev = matrix[0][c]
        for r in range(1, size):
            cur = matrix[r][c]
            if cur == prev:
                run += 1
            else:
                if run >= 5:
                    penalty += 3 + (run - 5)
                run = 1
                prev = cur
        if run >= 5:
            penalty += 3 + (run - 5)

    # Rule 2: 2x2 blocks of the same color
    for r in range(size - 1):
        row0 = matrix[r]
        row1 = matrix[r + 1]
        for c in range(size - 1):
            val = row0[c]
            if val == row0[c + 1] == row1[c] == row1[c + 1]:
                penalty += 3

    # Rule 3: Finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules
    pat_a = (True, False, True, True, True, False, True, False, False, False, False)
    pat_b = (False, False, False, False, True, False, True, True, True, False, True)
    if size >= 11:
        for r in range(size):
            row = tuple(matrix[r])
            for c in range(size - 10):
                seg = row[c : c + 11]
                if seg == pat_a or seg == pat_b:
                    penalty += 40
        for c in range(size):
            col = tuple(matrix[r][c] for r in range(size))
            for r in range(size - 10):
                seg = col[r : r + 11]
                if seg == pat_a or seg == pat_b:
                    penalty += 40

    # Rule 4: Deviation from 50% dark modules
    dark = sum(sum(1 for cell in row if cell) for row in matrix)
    total = size * size
    percent = (dark * 100.0) / total
    prev_mult5 = int(percent // 5) * 5
    next_mult5 = prev_mult5 + 5
    penalty += min(abs(prev_mult5 - 50), abs(next_mult5 - 50)) * 2

    return penalty


def encode_qr_matrix(data: str, ecc: str = "M") -> list[list[bool]]:
    """Encode a UTF-8 string into an ISO-18004 QR code matrix (Versions 1-10, ECC L/M).

    Returns a square ``N x N`` list of bools where ``True`` represents a dark module.
    Raises ``ValueError`` if ``data`` is empty, ``ecc`` is unsupported, or the payload
    exceeds Version 10 capacity.
    """
    if not isinstance(data, str) or not data:
        raise ValueError("Данные для QR-кода не могут быть пустыми.")

    ecc_norm = (ecc or "").strip().upper()
    if ecc_norm not in _EC_BLOCKS:
        raise ValueError(f"Неподдерживаемый уровень коррекции ошибок QR: {ecc!r} (допустимы 'L', 'M').")

    payload = data.encode("utf-8")
    version = _select_version(len(payload), ecc_norm)

    data_cw = _encode_data_codewords(payload, version, ecc_norm)
    stream_cw = _interleave_blocks(data_cw, version, ecc_norm)

    stream_bits: list[int] = []
    for cw in stream_cw:
        for shift in range(7, -1, -1):
            stream_bits.append((cw >> shift) & 1)
    stream_bits.extend([0] * _REMAINDER_BITS[version])

    base_modules, is_func = _build_base_matrix(version)
    _place_data_bits(base_modules, is_func, stream_bits)
    _place_version_info(base_modules, version)

    size = len(base_modules)
    best_matrix: Optional[list[list[bool]]] = None
    best_score = -1

    for mask_id in range(8):
        candidate = [row[:] for row in base_modules]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_condition(mask_id, r, c):
                    candidate[r][c] = not candidate[r][c]
        _place_format_info(candidate, ecc_norm, mask_id)
        score = _penalty_score(candidate)
        if best_matrix is None or score < best_score:
            best_score = score
            best_matrix = candidate

    assert best_matrix is not None
    return best_matrix


def render_qr_pixmap(data: str, size: int = 240, border: int = 4, ecc: str = "M") -> QPixmap:
    """Render a crisp pixel-aligned black-on-white QR code QPixmap of exact size ``size x size``."""
    matrix = encode_qr_matrix(data, ecc=ecc)
    px_size = max(1, int(size))
    quiet = max(0, int(border))
    mod_count = len(matrix)
    total_modules = mod_count + quiet * 2

    pixmap = QPixmap(px_size, px_size)
    white = QColor(255, 255, 255)
    black = QColor(0, 0, 0)
    pixmap.fill(white)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
    painter.setPen(Qt.PenStyle.NoPen)

    # Pixel-aligned boundaries eliminate gaps/blur between adjacent modules at any size
    bounds = [round(i * px_size / total_modules) for i in range(total_modules + 1)]
    for r, row in enumerate(matrix):
        y0 = bounds[r + quiet]
        y1 = bounds[r + quiet + 1]
        h = y1 - y0
        if h <= 0:
            continue
        for c, dark in enumerate(row):
            if not dark:
                continue
            x0 = bounds[c + quiet]
            x1 = bounds[c + quiet + 1]
            w = x1 - x0
            if w > 0:
                painter.fillRect(x0, y0, w, h, black)

    painter.end()
    return pixmap


class QrCodeDialog(QDialog):
    """Dark-themed dialog displaying a scannable QR code and copyable URI."""

    def __init__(
        self,
        uri: str,
        title: str = "QR-код",
        subtitle: str = "",
        qr_size: int = 240,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._uri = uri
        self.setWindowTitle(title)
        self.setMinimumWidth(380)
        self.setStyleSheet(
            """
            QDialog {
                background-color: #090B0E;
                color: #F3F6FA;
            }
            QLabel#QrTitle {
                font-size: 16px;
                font-weight: 700;
                color: #FFFFFF;
            }
            QLabel#QrSubtitle {
                font-size: 12px;
                color: #8B97A8;
            }
            QLabel#QrFrame {
                background-color: #FFFFFF;
                border: 2px solid #202733;
                border-radius: 12px;
                padding: 8px;
            }
            QLineEdit#QrUriEdit {
                background-color: #0D1016;
                border: 1px solid #252E3C;
                border-radius: 8px;
                padding: 7px 10px;
                color: #E2E8F0;
                font-family: "Cascadia Code", "Consolas", monospace;
                font-size: 12px;
            }
            QPushButton {
                background-color: #181E28;
                border: 1px solid #283242;
                border-radius: 9px;
                padding: 8px 14px;
                color: #EDF2F7;
                font-weight: 500;
            }
            QPushButton:hover {
                background-color: #202836;
                border-color: #39485E;
            }
            QPushButton#PrimaryBtn {
                background-color: #10B981;
                border: 1px solid #34D399;
                color: #04130D;
                font-weight: 700;
            }
            QPushButton#PrimaryBtn:hover {
                background-color: #18CC8F;
            }
            """
        )

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        lbl_title = QLabel(title)
        lbl_title.setObjectName("QrTitle")
        lbl_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(lbl_title)

        if subtitle:
            lbl_sub = QLabel(subtitle)
            lbl_sub.setObjectName("QrSubtitle")
            lbl_sub.setWordWrap(True)
            lbl_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lay.addWidget(lbl_sub)

        self.qr_label = QLabel()
        self.qr_label.setObjectName("QrFrame")
        self.qr_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.qr_label.setPixmap(render_qr_pixmap(uri, size=qr_size))
        self.qr_label.setFixedSize(qr_size + 20, qr_size + 20)
        qr_row = QHBoxLayout()
        qr_row.addStretch()
        qr_row.addWidget(self.qr_label)
        qr_row.addStretch()
        lay.addLayout(qr_row)

        self.uri_edit = QLineEdit(uri)
        self.uri_edit.setObjectName("QrUriEdit")
        self.uri_edit.setReadOnly(True)
        self.uri_edit.setCursorPosition(0)
        lay.addWidget(self.uri_edit)

        btns = QHBoxLayout()
        btns.setSpacing(8)
        self.btn_copy = QPushButton("Скопировать ссылку")
        self.btn_copy.setObjectName("PrimaryBtn")
        self.btn_copy.clicked.connect(self._copy_uri)
        self.btn_close = QPushButton("Закрыть")
        self.btn_close.clicked.connect(self.accept)
        btns.addWidget(self.btn_copy, 1)
        btns.addWidget(self.btn_close)
        lay.addLayout(btns)

    def _copy_uri(self) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(self._uri)
        self.btn_copy.setText("Скопировано")
