"""Minimal HPACK decoder for the response status of an HTTP/2 header block.

The exhaustion harness needs to read the server's answer to the HPACK bomb:
the status arrives HPACK-encoded in a response HEADERS frame, and a 431 means
the header-list budget stopped the block while a 2xx means it was served.
Decoding covers the representations Go's HTTP/2 server emits (indexed fields,
literals with and without indexing, dynamic table size updates) and the
RFC 7541 Appendix B Huffman code. The tables below are the RFC values.
"""

HUFFMAN_CODES = (
    8184, 8388568, 268435426, 268435427, 268435428, 268435429, 268435430, 268435431,
    268435432, 16777194, 1073741820, 268435433, 268435434, 1073741821, 268435435, 268435436,
    268435437, 268435438, 268435439, 268435440, 268435441, 268435442, 1073741822, 268435443,
    268435444, 268435445, 268435446, 268435447, 268435448, 268435449, 268435450, 268435451,
    20, 1016, 1017, 4090, 8185, 21, 248, 2042, 1018, 1019, 249, 2043, 250, 22, 23, 24,
    0, 1, 2, 25, 26, 27, 28, 29, 30, 31, 92, 251, 32764, 32, 4091, 1020,
    8186, 33, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106,
    107, 108, 109, 110, 111, 112, 113, 114, 252, 115, 253, 8187, 524272, 8188, 16380, 34,
    32765, 3, 35, 4, 36, 5, 37, 38, 39, 6, 116, 117, 40, 41, 42, 7,
    43, 118, 44, 8, 9, 45, 119, 120, 121, 122, 123, 32766, 2044, 16381, 8189, 268435452,
    1048550, 4194258, 1048551, 1048552, 4194259, 4194260, 4194261, 8388569, 4194262, 8388570,
    8388571, 8388572, 8388573, 8388574, 16777195, 8388575, 16777196, 16777197, 4194263, 8388576,
    16777198, 8388577, 8388578, 8388579, 8388580, 2097116, 4194264, 8388581, 4194265, 8388582,
    8388583, 16777199, 4194266, 2097117, 1048553, 4194267, 4194268, 8388584, 8388585, 2097118,
    8388586, 4194269, 4194270, 16777200, 2097119, 4194271, 8388587, 8388588, 2097120, 2097121,
    4194272, 2097122, 8388589, 4194273, 8388590, 8388591, 1048554, 4194274, 4194275, 4194276,
    8388592, 4194277, 4194278, 8388593, 67108832, 67108833, 1048555, 524273, 4194279, 8388594,
    4194280, 33554412, 67108834, 67108835, 67108836, 134217694, 134217695, 67108837, 16777201,
    33554413, 524274, 2097123, 67108838, 134217696, 134217697, 67108839, 134217698, 16777202,
    2097124, 2097125, 67108840, 67108841, 268435453, 134217699, 134217700, 134217701, 1048556,
    16777203, 1048557, 2097126, 4194281, 2097127, 2097128, 8388595, 4194282, 4194283, 33554414,
    33554415, 16777204, 16777205, 67108842, 8388596, 67108843, 134217702, 67108844, 67108845,
    134217703, 134217704, 134217705, 134217706, 134217707, 268435454, 134217708, 134217709,
    134217710, 134217711, 134217712, 67108846,
)

HUFFMAN_LENGTHS = (
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
)

STATIC_TABLE = (
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
)

HUFFMAN_TABLE = {(length, code): symbol for symbol, (code, length)
                 in enumerate(zip(HUFFMAN_CODES, HUFFMAN_LENGTHS))}


def huffman_decode(raw: bytes) -> bytes:
    """Decode an RFC 7541 Huffman string; raise ValueError when malformed."""
    out = bytearray()
    code = 0
    length = 0
    for byte in raw:
        for shift in range(7, -1, -1):
            code = (code << 1) | ((byte >> shift) & 1)
            length += 1
            symbol = HUFFMAN_TABLE.get((length, code))
            if symbol is not None:
                if symbol == 256:
                    raise ValueError("huffman EOS symbol inside string")
                out.append(symbol)
                code = 0
                length = 0
            elif length > 30:
                raise ValueError("huffman code longer than any symbol")
    if length > 7 or (length and code != (1 << length) - 1):
        raise ValueError("invalid huffman padding")
    return bytes(out)


def _decode_int(data: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    """Decode one HPACK integer with the given prefix width; return (value, next_pos)."""
    if pos >= len(data):
        raise ValueError("hpack integer out of bounds")
    mask = (1 << prefix_bits) - 1
    value = data[pos] & mask
    pos += 1
    if value < mask:
        return value, pos
    shift = 0
    while pos < len(data) and shift <= 28:
        byte = data[pos]
        pos += 1
        value += (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ValueError("hpack integer truncated")


def _decode_string(data: bytes, pos: int) -> tuple[bytes, int]:
    """Decode an HPACK string literal; return (bytes, next_pos)."""
    if pos >= len(data):
        raise ValueError("hpack string out of bounds")
    huffman = bool(data[pos] & 0x80)
    length, pos = _decode_int(data, pos, 7)
    end = pos + length
    if end > len(data):
        raise ValueError("hpack string truncated")
    raw = data[pos:end]
    return (huffman_decode(raw) if huffman else raw), end


def _table_lookup(index: int, dynamic: list[tuple[bytes, bytes]]) -> tuple[bytes, bytes]:
    """Resolve one HPACK table index against the static and dynamic tables."""
    if index <= 0:
        raise ValueError("hpack index 0")
    if index <= len(STATIC_TABLE):
        return STATIC_TABLE[index - 1]
    offset = index - len(STATIC_TABLE) - 1
    if offset >= len(dynamic):
        raise ValueError(f"hpack index {index} out of range")
    return dynamic[offset]


def _dynamic_size(dynamic: list[tuple[bytes, bytes]]) -> int:
    """Return the RFC 7541 size of every entry in the dynamic table."""
    return sum(len(name) + len(value) + 32 for name, value in dynamic)


def _add_dynamic(dynamic: list[tuple[bytes, bytes]], field: tuple[bytes, bytes],
                 max_size: int) -> None:
    """Insert one field at the head of the dynamic table and evict past max_size."""
    dynamic.insert(0, field)
    while dynamic and _dynamic_size(dynamic) > max_size:
        dynamic.pop()


def _decode_literal(data: bytes, pos: int, prefix_bits: int,
                    dynamic: list[tuple[bytes, bytes]]) -> tuple[tuple[bytes, bytes], int]:
    """Decode one literal header field whose name index uses prefix_bits."""
    index, pos = _decode_int(data, pos, prefix_bits)
    if index:
        name = _table_lookup(index, dynamic)[0]
    else:
        name, pos = _decode_string(data, pos)
    value, pos = _decode_string(data, pos)
    return (name, value), pos


def decode_header_block(block: bytes) -> list[tuple[bytes, bytes]]:
    """Decode one HPACK header block into (name, value) byte pairs."""
    fields: list[tuple[bytes, bytes]] = []
    dynamic: list[tuple[bytes, bytes]] = []
    max_size = 4096
    pos = 0
    while pos < len(block):
        byte = block[pos]
        if byte & 0x80:
            index, pos = _decode_int(block, pos, 7)
            fields.append(_table_lookup(index, dynamic))
        elif byte & 0x40:
            field, pos = _decode_literal(block, pos, 6, dynamic)
            fields.append(field)
            _add_dynamic(dynamic, field, max_size)
        elif byte & 0x20:
            max_size, pos = _decode_int(block, pos, 5)
            while dynamic and _dynamic_size(dynamic) > max_size:
                dynamic.pop()
        else:
            field, pos = _decode_literal(block, pos, 4, dynamic)
            fields.append(field)
    return fields


def response_status(blocks: list[bytes]) -> int:
    """Return the :status value from the first decodable header block, or 0."""
    for block in blocks:
        try:
            fields = decode_header_block(block)
        except ValueError:
            continue
        for name, value in fields:
            if name == b":status":
                try:
                    return int(value)
                except ValueError:
                    return 0
    return 0
