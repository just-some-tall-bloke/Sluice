"""Local typed broker transport; no shell commands or arbitrary paths."""
import asyncio
import json
import socket


SOCKET = '/run/sluice/broker.sock'
MAX_MESSAGE = 24 * 1024 * 1024


class BrokerError(RuntimeError):
    pass


def call(operation, arguments=None, timeout=20, socket_path=SOCKET):
    request = json.dumps({'operation': operation, 'arguments': arguments or {}}, separators=(',', ':')).encode() + b'\n'
    if len(request) > MAX_MESSAGE:
        raise BrokerError('Request exceeds the size limit')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(socket_path)
        connection.sendall(request)
        with connection.makefile('rb') as handle:
            payload = handle.readline(MAX_MESSAGE + 1)
    if len(payload) > MAX_MESSAGE:
        raise BrokerError('Broker response exceeds the size limit')
    response = json.loads(payload)
    if not response.get('ok'):
        raise BrokerError(response.get('error', 'Privileged operation failed'))
    return response.get('result')


async def call_async(operation, arguments=None, timeout=10):
    return await asyncio.wait_for(asyncio.to_thread(call, operation, arguments, timeout), timeout + 1)
