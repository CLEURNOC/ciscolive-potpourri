import argparse
import ipaddress
import json
import logging
import re
import signal
import socket
from http.server import HTTPServer
from pathlib import Path
from threading import Thread
from time import monotonic

from prometheus_client import CollectorRegistry, MetricsHandler

from .accounting import Collector
from .checkpoint import restore, save


def load_exporters(path):
    config = json.loads(path.read_text())
    if not isinstance(config, dict) or not config:
        raise ValueError("expected an object mapping sender IPs to exporter settings")
    exporters = {}
    names = set()
    for address, settings in config.items():
        address = str(ipaddress.ip_address(address))
        if not isinstance(settings, dict):
            raise ValueError(f"{address}: expected exporter settings")
        name = settings.get("name")
        outside = settings.get("outside_ifindexes")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise ValueError(f"{address}: invalid exporter name")
        if address in exporters or name in names:
            raise ValueError(f"{address}: duplicate address or exporter name")
        if not isinstance(outside, list) or not outside or any(
                type(index) is not int or not 0 < index <= 0xffffffff
                for index in outside):
            raise ValueError(f"{address}: expected positive outside_ifindexes")
        exporters[address] = (name, frozenset(outside))
        names.add(name)
    return exporters


def main():
    parser = argparse.ArgumentParser(description="Cisco NSEL NetFlow v9 Prometheus exporter")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--udp-address", default="127.0.0.1")
    parser.add_argument("--udp-port", type=int, default=2056)
    parser.add_argument("--http-address", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=9821)
    parser.add_argument("--template-ttl", type=int, default=7200, metavar="SECONDS")
    parser.add_argument("--udp-receive-buffer", type=int, default=262144, metavar="BYTES")
    parser.add_argument("--state-file", type=Path, help="persist counters and templates in this file")
    args = parser.parse_args()
    if args.template_ttl <= 0 or args.udp_receive_buffer <= 0:
        parser.error("template TTL and UDP receive buffer must be positive")
    try:
        collector = Collector(load_exporters(args.config), args.template_ttl)
        udp_ip = ipaddress.ip_address(args.udp_address)
        http_ip = ipaddress.ip_address(args.http_address)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    registry = CollectorRegistry(auto_describe=True)
    registry.register(collector)

    class NetFlowMetricsHandler(MetricsHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def do_GET(self):
            if self.path.partition("?")[0] != "/metrics":
                self.send_error(404)
                return
            super().do_GET()

        def log_request(self, code="-", size="-"):
            pass

    class MetricsServer(HTTPServer):
        address_family = socket.AF_INET6 if http_ip.version == 6 else socket.AF_INET

    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    udp_family = socket.AF_INET6 if udp_ip.version == 6 else socket.AF_INET
    with socket.socket(udp_family, socket.SOCK_DGRAM) as udp:
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.udp_receive_buffer)
        udp.bind((str(udp_ip), args.udp_port))
        udp.settimeout(1)
        if args.state_file:
            try:
                restore(args.state_file, collector)
            except (KeyError, TypeError, ValueError) as error:
                parser.error(f"invalid state file {args.state_file}: {error}")
        handler = NetFlowMetricsHandler.factory(registry)
        with MetricsServer((str(http_ip), args.http_port), handler) as http:
            if args.state_file:
                save(args.state_file, collector)
            thread = Thread(target=http.serve_forever)
            thread.start()
            logging.info("NetFlow UDP %s, Prometheus HTTP %s, UDP receive buffer %d bytes",
                         udp.getsockname(), http.server_address,
                         udp.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
            try:
                dirty = False
                next_save = monotonic() + 5
                while not stopping:
                    if args.state_file and dirty and monotonic() >= next_save:
                        try:
                            save(args.state_file, collector)
                            dirty = False
                        except OSError:
                            logging.exception("Could not checkpoint NetFlow state")
                        next_save = monotonic() + 5
                    try:
                        packet, peer = udp.recvfrom(65535)
                    except TimeoutError:
                        continue
                    collector.ingest(packet, peer)
                    dirty = True
            finally:
                try:
                    if args.state_file and dirty:
                        save(args.state_file, collector)
                finally:
                    http.shutdown()
                    thread.join()


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        raise SystemExit(f"netflow_exporter: {error}") from error
