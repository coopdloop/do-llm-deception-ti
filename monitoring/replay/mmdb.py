"""Just enough of the MaxMind DB format to look up a country or network by IP address."""
import ipaddress, struct


class Mmdb:
    def __init__(self, path):
        with open(path, "rb") as file:
            self.data = file.read()
        marker = b"\xab\xcd\xefMaxMind.com"
        start = self.data.rindex(marker) + len(marker)
        self.base = start
        meta = self._decode(start)[0]
        self.nodes, self.bits, self.version = meta["node_count"], meta["record_size"], meta["ip_version"]
        self.base = self.nodes * self.bits // 4 + 16

    def get(self, ip):
        address = ipaddress.ip_address(ip)
        if address.version == 6 and self.version == 4:
            return {}
        size = 128 if self.version == 6 else 32
        node, number = 0, int(address)
        for shift in range(size - 1, -1, -1):
            node = self._record(node, number >> shift & 1)
            if node == self.nodes:
                return {}
            if node > self.nodes:
                return self._decode(self.base + node - self.nodes - 16)[0]
        return {}

    def _record(self, node, side):
        at, d = node * self.bits // 4, self.data
        if self.bits == 24:
            return int.from_bytes(d[at + 3 * side:at + 3 * side + 3], "big")
        if self.bits == 28:
            middle = d[at + 3]
            high = middle & 15 if side else middle >> 4
            return high << 24 | int.from_bytes(d[at + 4 * side:at + 4 * side + 3], "big")
        return int.from_bytes(d[at + 4 * side:at + 4 * side + 4], "big")

    def _decode(self, at):
        d, control = self.data, self.data[at]
        at, kind = at + 1, control >> 5
        if kind == 1:
            length = (control >> 3 & 3) + 1
            value = int.from_bytes(d[at:at + length], "big")
            if length < 4:
                value += (control & 7) << 8 * length
                value += (0, 2048, 526336)[length - 1]
            return self._decode(self.base + value)[0], at + length
        if kind == 0:
            kind, at = d[at] + 7, at + 1
        size = control & 31
        if size > 28:
            extra = size - 28
            size = (29, 285, 65821)[extra - 1] + int.from_bytes(d[at:at + extra], "big")
            at += extra
        if kind == 7:
            result = {}
            for _ in range(size):
                key, at = self._decode(at)
                result[key], at = self._decode(at)
            return result, at
        if kind == 11:
            items = []
            for _ in range(size):
                item, at = self._decode(at)
                items.append(item)
            return items, at
        if kind == 14:
            return bool(size), at
        raw = d[at:at + size]
        if kind == 2:
            return raw.decode("utf-8", "replace"), at + size
        if kind == 3:
            return struct.unpack(">d", raw)[0], at + size
        if kind == 15:
            return struct.unpack(">f", raw)[0], at + size
        return (raw if kind == 4 else int.from_bytes(raw, "big", signed=kind == 8)), at + size
