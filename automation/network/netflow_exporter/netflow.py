"""Template decoding for fixed-width NetFlow v9 records."""

from collections import OrderedDict
from dataclasses import dataclass
from struct import Struct
from time import monotonic

HEADER = Struct("!HHIIII")
PAIR = Struct("!HH")


class DecodeError(ValueError):
    pass


@dataclass(frozen=True)
class Template:
    width: int
    fields: dict[int, tuple[int, int]]

    def read(self, record: memoryview, field: int) -> int | None:
        location = self.fields.get(field)
        if location is None:
            return None
        offset, width = location
        return int.from_bytes(record[offset:offset + width], "big")


class Decoder:
    def __init__(self, template_ttl: float, capacity: int = 4096):
        self.template_ttl = template_ttl
        self.capacity = capacity
        self.templates = OrderedDict()

    def decode(self, packet: bytes, peer: tuple):
        """Return decoded data sets, missing-template sets, and template cache updates."""
        if len(packet) < HEADER.size:
            raise DecodeError("short header")
        version, _, _, _, _, domain = HEADER.unpack_from(packet)
        if version != 9:
            raise DecodeError("unsupported version")

        now = monotonic()
        packet_templates = {}
        data_sets = []
        missing = 0
        packet = memoryview(packet)
        offset = HEADER.size
        while offset < len(packet):
            if len(packet) - offset < PAIR.size:
                raise DecodeError("short flowset header")
            set_id, size = PAIR.unpack_from(packet, offset)
            if size < PAIR.size or offset + size > len(packet):
                raise DecodeError("invalid flowset size")
            body = packet[offset + PAIR.size:offset + size]
            offset += size
            if set_id == 0:
                for template_id, template in self.parse_templates(body):
                    packet_templates[(*peer[:2], domain, template_id)] = template
            elif set_id == 1:
                for template_id, template in self.parse_options(body):
                    packet_templates[(*peer[:2], domain, template_id)] = template
            elif set_id >= 256:
                key = (*peer[:2], domain, set_id)
                if key in packet_templates:
                    template = packet_templates[key]
                else:
                    expires, template = self.templates.get(key, (0, None))
                    if expires <= now:
                        template = None
                if template is None:
                    missing += 1
                    continue
                count, padding = divmod(len(body), template.width)
                if count == 0 or padding > 3:
                    raise DecodeError("invalid data flowset size")
                if template.fields:
                    data_sets.append((template, body, count))

        while self.templates and next(iter(self.templates.values()))[0] <= now:
            self.templates.popitem(last=False)
        for key, template in packet_templates.items():
            self.templates[key] = (now + self.template_ttl, template)
            self.templates.move_to_end(key)
            if len(self.templates) > self.capacity:
                self.templates.popitem(last=False)
        return data_sets, missing, len(packet_templates)

    @staticmethod
    def parse_templates(body):
        offset = 0
        while len(body) - offset >= PAIR.size:
            template_id, count = PAIR.unpack_from(body, offset)
            offset += PAIR.size
            end = offset + PAIR.size * count
            if template_id < 256 or count == 0 or end > len(body):
                raise DecodeError("invalid template")
            fields = {}
            width = 0
            for field, length in PAIR.iter_unpack(body[offset:end]):
                if length == 0:
                    raise DecodeError("zero-width field")
                fields.setdefault(field, (width, length))
                width += length
            yield template_id, Template(width, fields)
            offset = end

    @staticmethod
    def parse_options(body):
        offset = 0
        while len(body) - offset >= 4:
            if len(body) - offset < 6:
                raise DecodeError("short options template")
            template_id, scope_size = PAIR.unpack_from(body, offset)
            option_size = int.from_bytes(body[offset + 4:offset + 6], "big")
            offset += 6
            end = offset + scope_size + option_size
            if (template_id < 256 or not scope_size or not option_size
                    or scope_size % 4 or option_size % 4 or end > len(body)):
                raise DecodeError("invalid options template")
            width = sum(length for _, length in PAIR.iter_unpack(body[offset:end]))
            if not width:
                raise DecodeError("zero-width options record")
            yield template_id, Template(width, {})
            offset = end
