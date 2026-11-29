"""Unprivileged UDP/TCP DNS ingress with only CAP_NET_BIND_SERVICE.

The privileged broker resolves and installs destination leases before releasing
answers. If it is unavailable, replies are SERVFAIL rather than unchecked DNS.
"""
import asyncio
import base64
import logging
import struct

import dns.message
import dns.rcode

from . import topology as topology_module
from .rpc import call_async


log = logging.getLogger('sluice.dns')
semaphore = None


async def resolve(packet, peer, tcp=False):
    if len(packet) > 8192:
        return None
    try:
        query = dns.message.from_wire(packet)
    except Exception:
        return None
    client = peer[0] if peer[0] != '127.0.0.1' else topology_module.gateway(topology_module.current())
    try:
        async with semaphore:
            result = await call_async('dns.resolve', {'wire': base64.b64encode(packet).decode(), 'client': client, 'tcp': tcp}, timeout=8)
        return base64.b64decode(result['wire'], validate=True)
    except Exception:
        response = dns.message.make_response(query)
        response.set_rcode(dns.rcode.SERVFAIL)
        return response.to_wire(max_size=512, prefer_truncation=True)


class UDP(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.active = 0

    def datagram_received(self, packet, peer):
        if self.active >= 64:
            return
        self.active += 1
        asyncio.create_task(self.respond(packet, peer))

    async def respond(self, packet, peer):
        try:
            response = await resolve(packet, peer)
            if response:
                self.transport.sendto(response, peer)
        finally:
            self.active -= 1


async def tcp_client(reader, writer):
    try:
        for _ in range(50):
            header = await asyncio.wait_for(reader.readexactly(2), 15)
            length = struct.unpack('!H', header)[0]
            if not 1 <= length <= 8192:
                break
            packet = await asyncio.wait_for(reader.readexactly(length), 5)
            response = await resolve(packet, writer.get_extra_info('peername'), tcp=True)
            if response is None:
                break
            writer.write(struct.pack('!H', len(response)) + response)
            await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        await writer.wait_closed()


async def serve():
    global semaphore
    semaphore = asyncio.Semaphore(32)
    loop = asyncio.get_running_loop()
    transports, servers = [], []
    for address in (topology_module.gateway(topology_module.current()), '127.0.0.1'):
        transport, _ = await loop.create_datagram_endpoint(UDP, local_addr=(address, 53))
        transports.append(transport)
        servers.append(await asyncio.start_server(tcp_client, address, 53, limit=8192))
    log.info('Sluice DNS ingress ready on client LAN and loopback')
    try:
        await asyncio.gather(*(server.serve_forever() for server in servers))
    finally:
        for transport in transports:
            transport.close()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve())
