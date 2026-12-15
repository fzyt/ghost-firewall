"""
纯 Python 离线 QR Code SVG 生成器（零第三方依赖、零 CDN）。

支持 UTF-8 Byte mode，QR Version 1..20、纠错等级 L（可容纳 810 字节，
足够放下完整 WireGuard 客户端配置）。输出只含白底 <rect> 和单个黑色
<path>，不含 <script>、外链或内联事件，满足严格 CSP。
"""
import base64

MIN_VERSION = 1
MAX_VERSION = 20

# 各版本总码字数（数据 + 纠错），来自 ISO/IEC 18004 表。
_TOTAL_CODEWORDS = (
    0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346,
    404, 466, 532, 581, 655, 733, 815, 901, 991, 1085,
)
# 纠错等级 L：每块纠错码字数与块数。
_ECC_PER_BLOCK_L = (
    0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18,
    20, 24, 26, 30, 22, 24, 28, 30, 28, 34,
)
_NUM_BLOCKS_L = (
    0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4,
    4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
)
# 校正图形中心坐标表（Version 1 无校正图形）。
_ALIGNMENT_POS = (
    (),
    (),
    (6, 18),
    (6, 22),
    (6, 26),
    (6, 30),
    (6, 34),
    (6, 22, 38),
    (6, 24, 42),
    (6, 26, 46),
    (6, 28, 50),
    (6, 30, 54),
    (6, 32, 58),
    (6, 34, 62),
    (6, 26, 46, 66),
    (6, 26, 48, 70),
    (6, 26, 50, 74),
    (6, 30, 54, 78),
    (6, 30, 56, 82),
    (6, 30, 58, 86),
    (6, 34, 62, 90),
)

# GF(256) 指数/对数表，本原多项式 0x11D。
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_divisor(degree):
    """生成 RS 生成多项式去掉最高次项后的系数（高次在前）。"""
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        new = [0] * (len(poly) + 1)
        for k, c in enumerate(poly):
            new[k] ^= c
            new[k + 1] ^= _gf_mul(c, root)
        poly = new
    return poly[1:]


def _rs_ecc(data, degree):
    divisor = _rs_divisor(degree)
    rem = [0] * degree
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor:
            for i, coef in enumerate(divisor):
                rem[i] ^= _gf_mul(coef, factor)
    return rem


def _data_codewords(version):
    return (_TOTAL_CODEWORDS[version]
            - _ECC_PER_BLOCK_L[version] * _NUM_BLOCKS_L[version])


def _select_version(text, max_version=MAX_VERSION):
    raw_len = len(text.encode('utf-8'))
    for version in range(MIN_VERSION, min(MAX_VERSION, max_version) + 1):
        count_bits = 8 if version <= 9 else 16
        if raw_len >= (1 << count_bits):
            continue
        needed_bits = 4 + count_bits + raw_len * 8
        if needed_bits <= _data_codewords(version) * 8:
            return version, raw_len
    raise ValueError(
        '数据过长：UTF-8 字节数 %d 超过 QR Version %d 纠错 L 的容量'
        % (raw_len, min(MAX_VERSION, max_version)))


def _encode_codewords(text, version):
    data = text.encode('utf-8')
    bits = []

    def append(value, n):
        for i in range(n - 1, -1, -1):
            bits.append((value >> i) & 1)

    append(0b0100, 4)   # Byte mode
    append(len(data), 8 if version <= 9 else 16)
    for b in data:
        append(b, 8)

    capacity_bits = _data_codewords(version) * 8
    terminator = min(4, capacity_bits - len(bits))
    bits.extend([0] * terminator)
    while len(bits) % 8:
        bits.append(0)

    data_cw = []
    for i in range(0, len(bits), 8):
        val = 0
        for bit in bits[i:i + 8]:
            val = (val << 1) | bit
        data_cw.append(val)
    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(data_cw) < _data_codewords(version):
        data_cw.append(pad_bytes[pad_idx % 2])
        pad_idx += 1

    # 分块：短块在前，长块在后（同一版本的纠错块长度一致）。
    ecc_len = _ECC_PER_BLOCK_L[version]
    num_blocks = _NUM_BLOCKS_L[version]
    total = len(data_cw)
    short_len = total // num_blocks
    long_count = total % num_blocks
    blocks = []
    pos = 0
    for i in range(num_blocks):
        blen = short_len + (1 if i >= num_blocks - long_count else 0)
        blk = data_cw[pos:pos + blen]
        pos += blen
        blocks.append((blk, _rs_ecc(blk, ecc_len)))

    result = []
    max_data = max(len(b[0]) for b in blocks)
    for i in range(max_data):
        for blk, _ecc in blocks:
            if i < len(blk):
                result.append(blk[i])
    for i in range(ecc_len):
        for _blk, ecc in blocks:
            result.append(ecc[i])
    return result


class _Matrix:
    def __init__(self, version):
        self.version = version
        self.size = 17 + 4 * version
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.isfunc = [[False] * self.size for _ in range(self.size)]

    def set_func(self, x, y, dark):
        if 0 <= x < self.size and 0 <= y < self.size:
            self.modules[y][x] = bool(dark)
            self.isfunc[y][x] = True

    def draw_function_patterns(self):
        size = self.size
        # 时序图形（先画，后面定位图形会覆盖重叠部分）。
        for i in range(size):
            self.set_func(6, i, i % 2 == 0)
            self.set_func(i, 6, i % 2 == 0)
        # 三个定位图形（左上、右上、左下）。
        for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    dist = max(abs(dx), abs(dy))
                    self.set_func(cx + dx, cy + dy, dist != 2 and dist != 4)
        # 校正图形。
        positions = _ALIGNMENT_POS[self.version]
        n = len(positions)
        for i in range(n):
            for j in range(n):
                if (i == 0 and j == 0) or (i == 0 and j == n - 1) \
                        or (i == n - 1 and j == 0):
                    continue
                cx, cy = positions[j], positions[i]
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set_func(cx + dx, cy + dy,
                                      max(abs(dx), abs(dy)) != 1)
        self.draw_format_bits(0)
        if self.version >= 7:
            rem = self.version
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = (self.version << 12) | rem
            for i in range(18):
                bit = (bits >> i) & 1
                a = size - 11 + i % 3
                b = i // 3
                self.set_func(a, b, bit)
                self.set_func(b, a, bit)

    def draw_format_bits(self, mask):
        # 纠错等级 L 的格式位是 01。
        data = (0b01 << 3) | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = ((data << 10) | rem) ^ 0x5412
        size = self.size
        for i in range(6):
            self.set_func(8, i, (bits >> i) & 1)
        self.set_func(8, 7, (bits >> 6) & 1)
        self.set_func(8, 8, (bits >> 7) & 1)
        self.set_func(7, 8, (bits >> 8) & 1)
        for i in range(9, 15):
            self.set_func(14 - i, 8, (bits >> i) & 1)
        for i in range(8):
            self.set_func(size - 1 - i, 8, (bits >> i) & 1)
        for i in range(8, 15):
            self.set_func(8, size - 15 + i, (bits >> i) & 1)
        self.set_func(8, size - 8, True)

    def draw_codewords(self, codewords):
        size = self.size
        bit_index = 0
        total_bits = len(codewords) * 8
        right = size - 1
        upward = True
        while right >= 1:
            if right == 6:
                right = 5
            rows = range(size - 1, -1, -1) if upward else range(size)
            for y in rows:
                for x in (right, right - 1):
                    if self.isfunc[y][x]:
                        continue
                    dark = False
                    if bit_index < total_bits:
                        byte = codewords[bit_index >> 3]
                        dark = ((byte >> (7 - (bit_index & 7))) & 1) != 0
                        bit_index += 1
                    self.modules[y][x] = dark
            upward = not upward
            right -= 2

    def apply_mask(self, mask):
        size = self.size
        for y in range(size):
            for x in range(size):
                if self.isfunc[y][x]:
                    continue
                invert = False
                if mask == 0:
                    invert = (x + y) % 2 == 0
                elif mask == 1:
                    invert = y % 2 == 0
                elif mask == 2:
                    invert = x % 3 == 0
                elif mask == 3:
                    invert = (x + y) % 3 == 0
                elif mask == 4:
                    invert = (x // 3 + y // 2) % 2 == 0
                elif mask == 5:
                    invert = (x * y) % 2 + (x * y) % 3 == 0
                elif mask == 6:
                    invert = ((x * y) % 2 + (x * y) % 3) % 2 == 0
                elif mask == 7:
                    invert = ((x + y) % 2 + (x * y) % 3) % 2 == 0
                if invert:
                    self.modules[y][x] = not self.modules[y][x]

    def penalty_score(self):
        size = self.size
        score = 0
        # 规则 1：同色连续 5 个及以上。
        for y in range(size):
            run = 1
            for x in range(1, size):
                if self.modules[y][x] == self.modules[y][x - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += run - 3
                    run = 1
            if run >= 5:
                score += run - 3
        for x in range(size):
            run = 1
            for y in range(1, size):
                if self.modules[y][x] == self.modules[y - 1][x]:
                    run += 1
                else:
                    if run >= 5:
                        score += run - 3
                    run = 1
            if run >= 5:
                score += run - 3
        # 规则 2：2x2 同色块。
        for y in range(size - 1):
            for x in range(size - 1):
                c = self.modules[y][x]
                if (self.modules[y][x + 1] == c
                        and self.modules[y + 1][x] == c
                        and self.modules[y + 1][x + 1] == c):
                    score += 3
        # 规则 3：类似定位图形的 11 模块图案。
        patterns = ('00001011101', '10111010000')

        def _scan(seq):
            s = ''.join('1' if v else '0' for v in seq)
            sub = 0
            for pat in patterns:
                start = 0
                while True:
                    idx = s.find(pat, start)
                    if idx < 0:
                        break
                    sub += 40
                    start = idx + 1
            return sub

        for y in range(size):
            score += _scan(self.modules[y])
        for x in range(size):
            score += _scan([self.modules[y][x] for y in range(size)])
        # 规则 4：黑白比例偏离 50% 的惩罚。
        dark = sum(1 for row in self.modules for v in row if v)
        total = size * size
        score += (abs(dark * 20 - total * 10) // total) * 10
        return score


def encode_qr(text, max_version=MAX_VERSION):
    """编码文本并返回二维码模块矩阵（True = 黑块）。"""
    if not isinstance(text, str):
        raise TypeError('text 必须是 str')
    version, _raw_len = _select_version(text, max_version)
    codewords = _encode_codewords(text, version)
    base = _Matrix(version)
    base.draw_function_patterns()
    base.draw_codewords(codewords)

    best = None
    best_score = None
    for mask in range(8):
        m = _Matrix(version)
        m.modules = [row[:] for row in base.modules]
        m.isfunc = [row[:] for row in base.isfunc]
        m.apply_mask(mask)
        m.draw_format_bits(mask)
        score = m.penalty_score()
        if best_score is None or score < best_score:
            best_score = score
            best = m
    return best.modules


def make_qr_svg(text):
    """生成标准、自包含、CSP 安全的 SVG 二维码字符串。"""
    modules = encode_qr(text)
    size = len(modules)
    border = 4
    total = size + border * 2
    parts = []
    for y, row in enumerate(modules):
        x = 0
        while x < size:
            if row[x]:
                start = x
                while x < size and row[x]:
                    x += 1
                run = x - start
                parts.append('M%d,%dh%dv1h-%dz'
                             % (start + border, y + border, run, run))
            else:
                x += 1
    path_d = ''.join(parts)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
        'width="%d" height="%d" shape-rendering="crispEdges">'
        '<rect width="%d" height="%d" fill="#ffffff"/>'
        '<path d="%s" fill="#000000"/></svg>'
        % (total, total, total, total, total, total, path_d)
    )


def make_qr_data_uri(text):
    """生成 data:image/svg+xml;base64,... 可直接放入 <img src>。"""
    svg = make_qr_svg(text)
    return 'data:image/svg+xml;base64,' + base64.b64encode(
        svg.encode('utf-8')).decode('ascii')
